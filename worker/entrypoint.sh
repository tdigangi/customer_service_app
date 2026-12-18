#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CodeMender (cm) Cloud Run Worker Entrypoint
# ==============================================================================

export DOTNET_ROOT="${DOTNET_ROOT:-/usr/share/dotnet}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}"
export RUSTUP_HOME="${RUSTUP_HOME:-/usr/local/rustup}"
export CARGO_HOME="${CARGO_HOME:-/usr/local/cargo}"
export PATH="/usr/local/cargo/bin:/usr/share/dotnet:/usr/local/go/bin:/usr/local/bin:${PATH}"
export CM_STALL_DETECTION="${CM_STALL_DETECTION:-on}"
export CM_DISABLE_SANDBOX="${CM_DISABLE_SANDBOX:-true}"
ARTIFACTS_DIR="/workspace/artifacts"
mkdir -p "${ARTIFACTS_DIR}"

echo "================================================================="
echo "🛡️  CodeMender (cm) Security Worker Initializing"
echo "📅 Timestamp: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "🏢 Project:   ${GCP_PROJECT_ID:-unknown}"
echo "📦 Repo:      ${REPO:-local}"
echo "🔀 Ref / SHA: ${REF:-${HEAD_SHA:-main}}"
echo "================================================================="

# Configure CodeMender Target / Allowlisted Project
if [ -n "${CODEMENDER_PROJECT_ID:-}" ]; then
  echo "🎯 CodeMender Target Project: ${CODEMENDER_PROJECT_ID}"
  export CLOUDSDK_CORE_PROJECT="${CODEMENDER_PROJECT_ID}"
  export GOOGLE_CLOUD_PROJECT="${CODEMENDER_PROJECT_ID}"
  export VERTEX_AI_PROJECT="${CODEMENDER_PROJECT_ID}"
fi

# Configure CodeMender Per-Operation Models:
# - USE_CM_AUTO_MODEL=true (or model='auto'/'default'/'default (auto)'): omit --model so `cm` uses its server catalog defaults.
# - Otherwise: SCAN_MODEL and REMEDIATION_MODEL default to CM_EXPLICIT_MODEL or gemini-4-hydrogen.
normalize_model_choice() {
  local raw="${1:-}"
  local lower
  lower=$(echo "${raw}" | tr '[:upper:]' '[:lower:]' | xargs)
  case "${lower}" in
    ""|"auto"|"default"|"default (auto)"|"cm-default")
      echo ""
      ;;
    *)
      echo "${raw}"
      ;;
  esac
}

USE_CM_AUTO_MODEL="${USE_CM_AUTO_MODEL:-false}"
FORCE_MODEL="${FORCE_MODEL:-false}"
RAW_EXPLICIT="${CM_EXPLICIT_MODEL:-${VERTEX_AI_MODEL:-${MODEL:-}}}"
RAW_EXPLICIT_LOWER=$(echo "${RAW_EXPLICIT}" | tr '[:upper:]' '[:lower:]' | xargs)
if [ "${RAW_EXPLICIT_LOWER}" = "auto" ] || [ "${RAW_EXPLICIT_LOWER}" = "default" ] || [ "${RAW_EXPLICIT_LOWER}" = "default (auto)" ]; then
  USE_CM_AUTO_MODEL="true"
fi

EXPLICIT_MODEL=$(normalize_model_choice "${RAW_EXPLICIT}")
if [ "${USE_CM_AUTO_MODEL}" = "true" ]; then
  SCAN_MODEL=""
  REMEDIATION_MODEL=""
else
  SCAN_MODEL=$(normalize_model_choice "${SCAN_MODEL:-${EXPLICIT_MODEL:-gemini-4-hydrogen}}")
  REMEDIATION_MODEL=$(normalize_model_choice "${REMEDIATION_MODEL:-${EXPLICIT_MODEL:-gemini-4-hydrogen}}")
  SCAN_MODEL="${SCAN_MODEL:-gemini-4-hydrogen}"
  REMEDIATION_MODEL="${REMEDIATION_MODEL:-gemini-4-hydrogen}"
fi

# Block allowlist-only cyber models unless explicitly opted in
for _m in "${SCAN_MODEL}" "${REMEDIATION_MODEL}" "${EXPLICIT_MODEL}"; do
  if [ -n "${_m}" ] && echo "${_m}" | grep -qi "cyber"; then
    echo "❌ Model '${_m}' is an allowlist-only cyber model and is disabled on this project."
    exit 1
  fi
done

export CM_EXPLICIT_MODEL="${EXPLICIT_MODEL}"
export USE_CM_AUTO_MODEL
export FORCE_MODEL
export SCAN_MODEL
export REMEDIATION_MODEL
echo "🧠 CodeMender Scan Model (find --deep/--diff): ${SCAN_MODEL:-default (cm auto)}"
echo "🧠 CodeMender Remediation Model (verify/fix):  ${REMEDIATION_MODEL:-default (cm auto)}"

# Helper: execute `cm` with all GitHub / git-auth credentials stripped from env
run_cm_clean() {
  env \
    -u GITHUB_TOKEN \
    -u GH_TOKEN \
    -u OWNER_PAT \
    -u BOT_PAT \
    -u USER_PAT \
    -u GIT_ASKPASS \
    -u GIT_CREDENTIAL_HELPER \
    -u GIT_CONFIG_PARAMETERS \
    -u GIT_CONFIG_COUNT \
    -u GIT_CONFIG_KEY_0 \
    -u GIT_CONFIG_VALUE_0 \
    -u GIT_CONFIG_KEY_1 \
    -u GIT_CONFIG_VALUE_1 \
    cm "$@"
}

sanitize_artifacts_before_gcs() {
  local attach_script="./worker/attach_artifacts.py"
  if [ ! -f "${attach_script}" ] && [ -f "/attach_artifacts.py" ]; then
    attach_script="/attach_artifacts.py"
  fi
  if [ -f "${attach_script}" ] && [ -d "${ARTIFACTS_DIR:-}" ]; then
    python3 "${attach_script}" --sanitize-only "${ARTIFACTS_DIR}" || true
  fi
}

# 1. Update cm binary to ensure latest upstream release
echo "🔄 Checking for CodeMender binary updates (cm update)..."
run_cm_clean update || echo "⚠️ cm update check completed (using pre-baked version)."

echo "🚀 Active CodeMender version: $(run_cm_clean --version 2>/dev/null || echo 'cm CLI ready')"

# If custom CLI arguments were passed directly to container, execute them
if [ "$#" -gt 0 ] && [ "$1" != "default" ]; then
  echo "Executing direct command: $*"
  exec "$@"
fi

# Fleet-wide model catalog sync (does not require REPO)
if [ "${CM_ACTION:-${COMMAND:-}}" = "sync-models" ]; then
  echo "🧠 Running CodeMender model catalog discovery & sync (cm models)..."
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    export GH_TOKEN="${GITHUB_TOKEN}"
  fi
  SYNC_SCRIPT="./worker/sync_models.py"
  if [ ! -f "${SYNC_SCRIPT}" ] && [ -f "/sync_models.py" ]; then
    SYNC_SCRIPT="/sync_models.py"
  fi
  python3 "${SYNC_SCRIPT}"
  exit $?
fi

# ==============================================================================
# 2. Automated Fleet / GitHub Action Invocation Handling
# ==============================================================================
COMMAND="${CM_ACTION:-${COMMAND:-all}}"
REPO="${REPO:-}"
REF="${REF:-${HEAD_SHA:-main}}"
HEAD_BRANCH="${HEAD_BRANCH:-}"
BASE_REF="${BASE_REF:-main}"
PR_NUMBER="${PR_NUMBER:-}"
VULN_ID="${VULN_ID:-}"
AUTO_PR="${AUTO_PR:-true}"
ARTIFACTS_BUCKET="${ARTIFACTS_BUCKET:-}"

if [ -z "${REPO}" ]; then
  echo "No REPO specified. Running interactive or container default shell."
  exec bash
fi

# Configure Git with Secret Manager Token (prefer per-owner vaulted PAT if available)
if [ -n "${GITHUB_TOKEN:-}" ]; then
  export GH_TOKEN="${GITHUB_TOKEN}"
  # Auto-accept any pending repository collaborator invitations on the primary service bot account first
  for inv_id in $(gh api /user/repository_invitations --jq '.[].id' 2>/dev/null || true); do
    echo "🤝 Auto-accepting repository collaborator invitation ID ${inv_id}..."
    gh api -X PATCH "/user/repository_invitations/${inv_id}" >/dev/null 2>&1 || true
  done
fi

REPO_OWNER=$(dirname "${REPO}")
if [ -n "${REPO_OWNER}" ] && [ "${REPO_OWNER}" != "." ] && [ "${REPO_OWNER}" != "cloud-gtm" ] && [ "${REPO_OWNER}" != "collinfr" ]; then
  OWNER_PAT=$(gcloud secrets versions access latest --secret="codemender-github-token-${REPO_OWNER}" --project="${GCP_PROJECT_ID:-cm-gh-506516}" 2>/dev/null || echo "")
  if [ -n "${OWNER_PAT}" ]; then
    BOT_CAN_PUSH="false"
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      BOT_CAN_PUSH=$(GH_TOKEN="${GITHUB_TOKEN}" gh api "repos/${REPO}" --jq '.permissions.push // false' 2>/dev/null || echo "false")
    fi
    if [[ "${OWNER_PAT}" == github_pat_* ]] && [ "${BOT_CAN_PUSH}" = "true" ]; then
      echo "🔑 Owner token is fine-grained (github_pat_*); using full-scope collaborator token on '${REPO}' to ensure git push and PR creation succeed."
    elif GH_TOKEN="${OWNER_PAT}" gh api user >/dev/null 2>&1; then
      echo "🔑 Using valid vaulted personal GitHub PAT for repository owner '${REPO_OWNER}'."
      export GITHUB_TOKEN="${OWNER_PAT}"
      export GH_TOKEN="${OWNER_PAT}"
    else
      echo "⚠️ Vaulted personal GitHub PAT for '${REPO_OWNER}' has expired; falling back to collaborator service account token."
    fi
  fi
fi

if [ -n "${GITHUB_TOKEN:-}" ]; then
  export GH_TOKEN="${GITHUB_TOKEN}"
  # Defensively remove any credential-bearing insteadOf entries from ~/.gitconfig
  while IFS= read -r _cfg_key; do
    [ -n "${_cfg_key}" ] && git config --global --unset-all "${_cfg_key}" 2>/dev/null || true
  done < <(git config --global --name-only --get-regexp '^url\..*@github\.com.*\.insteadof$' 2>/dev/null || true)
  # Use transient in-memory git HTTPS auth (git >= 2.31) so tokens are NEVER persisted to ~/.gitconfig or .git/config
  _GIT_AUTH_B64=$(printf 'x-access-token:%s' "${GITHUB_TOKEN}" | base64 | tr -d '\n')
  export GIT_CONFIG_COUNT=1
  export GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
  export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${_GIT_AUTH_B64}"
  export GIT_TERMINAL_PROMPT=0
  unset _GIT_AUTH_B64
  git config --global user.name "${GIT_USER_NAME:-${GIT_AUTHOR_NAME:-CollinF}}"
  git config --global user.email "${GIT_USER_EMAIL:-${GIT_AUTHOR_EMAIL:-collinf@google.com}}"
  export GIT_AUTHOR_NAME="${GIT_USER_NAME:-${GIT_AUTHOR_NAME:-CollinF}}"
  export GIT_AUTHOR_EMAIL="${GIT_USER_EMAIL:-${GIT_AUTHOR_EMAIL:-collinf@google.com}}"
  export GIT_COMMITTER_NAME="${GIT_USER_NAME:-${GIT_AUTHOR_NAME:-CollinF}}"
  export GIT_COMMITTER_EMAIL="${GIT_USER_EMAIL:-${GIT_AUTHOR_EMAIL:-collinf@google.com}}"
fi

# Stage 1 (plan-scan) and Stage 3 (consolidate-scan) for parallel sharded repository scans
if [ "${COMMAND}" = "plan-scan" ]; then
  echo "🗺️ Stage 1: Planning parallel CodeMender scan shards & warming GCS repo profile for ${REPO}@${REF}..."
  mkdir -p /workspace/repo /root/.codemender
  git clone --filter=blob:none --no-checkout --no-tags --single-branch --depth=1 --branch "${REF}" "https://github.com/${REPO}.git" /workspace/repo 2>/dev/null || \
    git clone --filter=blob:none --no-checkout --no-tags --depth=1 "https://github.com/${REPO}.git" /workspace/repo
  git -C /workspace/repo fetch --depth=1 origin "${REF}" 2>/dev/null || true
  PLAN_SHARDS_SCRIPT="/plan_scan_shards.py"
  if [ ! -f "${PLAN_SHARDS_SCRIPT}" ] && [ -f "./worker/plan_scan_shards.py" ]; then
    PLAN_SHARDS_SCRIPT="./worker/plan_scan_shards.py"
  fi
  python3 -u "${PLAN_SHARDS_SCRIPT}" \
    --workspace /workspace/repo \
    --repo "${REPO}" \
    --ref "${REF}" \
    --strategy "${SCAN_STRATEGY:-auto}" \
    --max-parallel "${SCAN_MAX_PARALLEL:-8}" \
    --top-k-shards "${SCAN_TOP_K_SHARDS:-8}" \
    --bucket "${ARTIFACTS_BUCKET}" \
    --scan-run-id "${SCAN_RUN_ID:-manual}" \
    --out-plan "${ARTIFACTS_DIR}/scan-plan.json" \
    --out-summary "${ARTIFACTS_DIR}/scan-plan.md"
  exit $?
fi

if [ "${COMMAND}" = "consolidate-scan" ]; then
  echo "🧩 Stage 3: Consolidating parallel CodeMender scan shards for ${REPO}@${REF} (run: ${SCAN_RUN_ID:-})..."
  mkdir -p /workspace/repo
  git clone --filter=blob:none --no-checkout --no-tags --single-branch --depth=1 --branch "${REF}" "https://github.com/${REPO}.git" /workspace/repo 2>/dev/null || \
    git clone --filter=blob:none --no-checkout --no-tags --depth=1 "https://github.com/${REPO}.git" /workspace/repo || true
  CONSOLIDATE_SCRIPT="/consolidate_scan.py"
  if [ ! -f "${CONSOLIDATE_SCRIPT}" ] && [ -f "./worker/consolidate_scan.py" ]; then
    CONSOLIDATE_SCRIPT="./worker/consolidate_scan.py"
  fi
  python3 -u "${CONSOLIDATE_SCRIPT}" \
    --repo "${REPO}" \
    --ref "${REF}" \
    --bucket "${ARTIFACTS_BUCKET}" \
    --scan-run-id "${SCAN_RUN_ID}" \
    --workspace /workspace/repo \
    --artifacts-dir "${ARTIFACTS_DIR}" \
    --create-issues "${CREATE_ISSUES:-true}"
  exit $?
fi

# Clone repository into /workspace/repo using blobless shallow fetch (avoids multi-GB .git OOM on monorepos)
CLONE_DEPTH="1"
if [ "${SCAN_MODE:-}" = "diff" ] || [ -n "${PR_NUMBER:-}" ]; then
  CLONE_DEPTH="100"
fi
echo "📥 Cloning repository (blobless depth=${CLONE_DEPTH}): https://github.com/${REPO} (ref: ${REF})..."
mkdir -p /workspace/repo
cd /workspace/repo
WORKSPACE_DIR="$(pwd)"

if [ ! -d ".git" ]; then
  git clone --filter=blob:none --no-tags --single-branch --depth="${CLONE_DEPTH}" --branch "${REF}" "https://github.com/${REPO}.git" . 2>/dev/null || \
    git clone --filter=blob:none --no-tags --depth="${CLONE_DEPTH}" "https://github.com/${REPO}.git" .
fi
git fetch --depth="${CLONE_DEPTH}" origin "${REF}" 2>/dev/null || git fetch --depth="${CLONE_DEPTH}" origin 2>/dev/null || true
git checkout "${REF}" 2>/dev/null || git checkout -b "scan-${REF}" "origin/${REF}" 2>/dev/null || git checkout -b "scan-${REF}" "${REF}" 2>/dev/null || true

echo "📂 Workspace prepared at: $(pwd)"

# If running outer container entrypoint, dynamically delegate to repo's own worker entrypoint if present
# (skip delegation if SCAN_SHARD_ID is active and repo's copy predates sharded scan support)
if [ -z "${CM_RUN_INNER:-}" ] && [ -f "/workspace/repo/worker/entrypoint.sh" ] && [ "${BASH_SOURCE[0]}" != "/workspace/repo/worker/entrypoint.sh" ]; then
  if [ -z "${SCAN_SHARD_ID:-}" ] || grep -q "SCAN_SHARD_ID" /workspace/repo/worker/entrypoint.sh 2>/dev/null; then
    echo "🚀 Delegating execution to checked-out repository entrypoint: worker/entrypoint.sh..."
    export CM_RUN_INNER=1
    exec bash /workspace/repo/worker/entrypoint.sh "$@"
  fi
fi

# Emit structured usage & impact telemetry event to Google Cloud Logging (projects/cm-gh-506516/logs/codemender-usage-metrics)
python3 - << 'PYEOF' 2>/dev/null || true
import datetime, json, os, subprocess, urllib.request
token = subprocess.check_output(["gcloud", "auth", "print-access-token"], text=True, timeout=5).strip()
now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
repo = os.environ.get("REPO", "")
event = {
    "event_type": "worker_execution",
    "timestamp": now_iso,
    "actor": os.environ.get("ACTOR", "automated"),
    "repo": repo,
    "repo_owner": repo.split("/")[0] if "/" in repo else "",
    "command": os.environ.get("CM_ACTION") or os.environ.get("COMMAND") or "all",
    "scan_mode": os.environ.get("SCAN_MODE", ""),
    "model": os.environ.get("CM_EXPLICIT_MODEL") or os.environ.get("SCAN_MODEL") or ("auto" if os.environ.get("USE_CM_AUTO_MODEL") == "true" else "gemini-4-hydrogen"),
    "trigger": os.environ.get("TRIGGER", "workflow"),
    "vuln_id": os.environ.get("VULN_ID", ""),
    "issue_number": os.environ.get("ISSUE_NUMBER", ""),
    "pr_number": os.environ.get("PR_NUMBER", ""),
}
payload = {
    "entries": [{
        "logName": "projects/cm-gh-506516/logs/codemender-usage-metrics",
        "timestamp": now_iso,
        "severity": "INFO",
        "resource": {"type": "global", "labels": {"project_id": "cm-gh-506516"}},
        "jsonPayload": event,
    }]
}
req = urllib.request.Request(
    "https://logging.googleapis.com/v2/entries:write",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    method="POST",
)
urllib.request.urlopen(req, timeout=8)
PYEOF

# Initialize CodeMender workspace configuration & hydrate GCS monorepo profile ("Prepare Once")
echo "🔧 Initializing CodeMender workspace (cm init)..."
mkdir -p /root/.codemender
run_cm_clean init -y || run_cm_clean init || true

MONOREPO_PROFILE_SCRIPT="./worker/monorepo_profile.py"
if [ ! -f "${MONOREPO_PROFILE_SCRIPT}" ] && [ -f "/monorepo_profile.py" ]; then
  MONOREPO_PROFILE_SCRIPT="/monorepo_profile.py"
fi
if [ -f "${MONOREPO_PROFILE_SCRIPT}" ]; then
  python3 "${MONOREPO_PROFILE_SCRIPT}" hydrate \
    --workspace "${WORKSPACE_DIR}" \
    --repo "${REPO}" \
    --bucket "${ARTIFACTS_BUCKET:-}" \
    --out-env /tmp/cm-repo-profile.env || true
  if [ -f /tmp/cm-repo-profile.env ]; then
    # shellcheck disable=SC1091
    source /tmp/cm-repo-profile.env
    export CM_REPO_SCALE_TIER CM_TOTAL_TRACKED_FILES CM_PRUNED_PROD_FILES CM_RECOMMENDED_DEEP_WORKERS
    export CM_DIFF_MAX_NEIGHBORS CM_ENABLE_SPARSE_CHECKOUT CM_RUNTIME_CONTEXT_FILE CM_NODE_LOADER_PATH
    export CM_FIND_SOFT_DURATION CM_FIND_HARD_TIMEOUT_SEC CM_VERIFY_SOFT_DURATION CM_VERIFY_HARD_TIMEOUT_SEC
    export CM_FIX_SOFT_DURATION CM_FIX_HARD_TIMEOUT_SEC
  fi
fi

ensure_git_excludes() {
  mkdir -p .git/info
  for _cm_ex in ".cm_project" ".cmignore" ".exploit" ".exploit/" ".codemender" ".codemender/"; do
    grep -qxF "${_cm_ex}" .git/info/exclude 2>/dev/null || echo "${_cm_ex}" >> .git/info/exclude
  done
}
ensure_git_excludes

CM_LAST_EXIT=0
run_cm_guarded() {
  local hard_timeout="$1"
  local log_file="$2"
  local subcmd="$3"
  shift 3
  set +e
  CM_STALL_DETECTION="${CM_STALL_DETECTION:-on}" timeout -k 15s "${hard_timeout}" \
    env \
      -u GITHUB_TOKEN \
      -u GH_TOKEN \
      -u OWNER_PAT \
      -u BOT_PAT \
      -u USER_PAT \
      -u GIT_ASKPASS \
      -u GIT_CREDENTIAL_HELPER \
      -u GIT_CONFIG_PARAMETERS \
      -u GIT_CONFIG_COUNT \
      -u GIT_CONFIG_KEY_0 \
      -u GIT_CONFIG_VALUE_0 \
      -u GIT_CONFIG_KEY_1 \
      -u GIT_CONFIG_VALUE_1 \
      cm "${subcmd}" --bypass-warning -y "$@" 2>&1 | tee "${log_file}"
  local rc="${PIPESTATUS[0]}"
  if [ "${rc}" -ne 0 ] && grep -qi "unknown flag: --bypass-warning" "${log_file}" 2>/dev/null; then
    CM_STALL_DETECTION="${CM_STALL_DETECTION:-on}" timeout -k 15s "${hard_timeout}" \
      env \
        -u GITHUB_TOKEN \
        -u GH_TOKEN \
        -u OWNER_PAT \
        -u BOT_PAT \
        -u USER_PAT \
        -u GIT_ASKPASS \
        -u GIT_CREDENTIAL_HELPER \
        -u GIT_CONFIG_PARAMETERS \
        -u GIT_CONFIG_COUNT \
        -u GIT_CONFIG_KEY_0 \
        -u GIT_CONFIG_VALUE_0 \
        -u GIT_CONFIG_KEY_1 \
        -u GIT_CONFIG_VALUE_1 \
        cm "${subcmd}" -y "$@" 2>&1 | tee "${log_file}"
    rc="${PIPESTATUS[0]}"
  fi
  set -e
  CM_LAST_EXIT="${rc}"
  return 0
}

apply_finding_sparse_checkout() {
  local target_fid="$1"
  if [ "${CM_ENABLE_SPARSE_CHECKOUT:-false}" != "true" ] || [ ! -f "${MONOREPO_PROFILE_SCRIPT}" ]; then
    return 0
  fi
  local target_file=""
  target_file=$(TARGET_FID="${target_fid}" ARTIFACTS_DIR="${ARTIFACTS_DIR}" python3 - << 'PYEOF' 2>/dev/null || true
import json, os, subprocess
fid = os.environ.get("TARGET_FID", "").strip()
art = os.environ.get("ARTIFACTS_DIR", "/workspace/artifacts")
cands = []
for p in (os.path.join(art, "issue-finding.json"), os.path.join(art, "findings.json")):
    if os.path.isfile(p):
        try:
            d = json.load(open(p, "r", encoding="utf-8"))
            if isinstance(d, dict) and "findings" not in d:
                cands.append(d)
            elif isinstance(d, dict):
                cands.extend(d.get("findings") or [])
            elif isinstance(d, list):
                cands.extend(d)
        except Exception:
            pass
if not cands:
    cm_env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN", "OWNER_PAT", "BOT_PAT", "USER_PAT", "GIT_ASKPASS", "GIT_CREDENTIAL_HELPER", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT") and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    res = subprocess.run(["cm", "report", "-f", "json"], capture_output=True, text=True, env=cm_env)
    if res.returncode == 0 and res.stdout.strip():
        try:
            d = json.loads(res.stdout)
            cands.extend(d if isinstance(d, list) else (d.get("findings") or []))
        except Exception:
            pass
for item in cands:
    if not isinstance(item, dict):
        continue
    iid = str(item.get("finding_id") or item.get("FindingID") or item.get("id") or "")
    fp = str(item.get("file_path") or item.get("FilePath") or item.get("file") or item.get("path") or "").strip()
    if fp and (not fid or iid.startswith(fid) or fid.startswith(iid[:8]) or len(cands) == 1):
        print(fp)
        break
PYEOF
)
  if [ -n "${target_file}" ]; then
    echo "⚡ Mega-monorepo (${CM_TOTAL_TRACKED_FILES:-0} files): applying git sparse-checkout around '${target_file}'..."
    python3 "${MONOREPO_PROFILE_SCRIPT}" sparse-checkout \
      --workspace "${WORKSPACE_DIR}" \
      --target-files "${target_file}" || true
    ensure_git_excludes
  fi
}

# ==============================================================================
# 3. Execute Requested CodeMender Workflow
# ==============================================================================
echo "⚙️ Executing CodeMender operation: ${COMMAND}..."

# Sanitize command string (e.g. 'all (find -> verify -> fix)' -> 'all')
case "${COMMAND}" in
  find*)
    NORMALIZED_CMD="find"
    ;;
  verify*)
    NORMALIZED_CMD="verify"
    ;;
  fix*)
    NORMALIZED_CMD="fix"
    ;;
  batch-fix*|batch_fix*)
    NORMALIZED_CMD="batch-fix"
    ;;
  hunt*|lookback*)
    NORMALIZED_CMD="hunt"
    ;;
  all*|scan-all*)
    NORMALIZED_CMD="all"
    ;;
  *)
    NORMALIZED_CMD="${COMMAND}"
    ;;
esac

ISSUES_ALREADY_CREATED="false"

ensure_cmignore() {
  if ! grep -q "worker/\*" .cmignore 2>/dev/null; then
    cat << 'CMIG' >> .cmignore
# Exclude CodeMender worker/scripts scaffold, docs, challenge snippets, and vendor bundles from deep scan
worker/*
scripts/*
.github/*
docs/*
apps/README.md
*Challenge_*.ts
*Challenge_*.sol
juice-shop/data/static/codefixes/*
data/static/codefixes/*
*.component.ts
*.service.ts
*.module.ts
bootstrap.js
bootstrap.min.js
jquery.js
jquery.slim.js
CMIG
    mkdir -p .git/info && grep -qxF ".cmignore" .git/info/exclude 2>/dev/null || echo ".cmignore" >> .git/info/exclude
  fi
}

post_verify_comment_and_artifacts() {
  local TARGET_VULN_ID="$1"
  local TARGET_ISSUE_NUM="${2:-${ISSUE_NUMBER:-}}"
  local VERIFY_STATUS_VAL="${3:-success}"

  if [ -z "${TARGET_ISSUE_NUM}" ] && [ -n "${REPO:-}" ] && [ -n "${TARGET_VULN_ID}" ] && [ -n "${GITHUB_TOKEN:-}" ]; then
    TARGET_ISSUE_NUM=$(GH_TOKEN="${GITHUB_TOKEN}" gh issue list --repo "${REPO}" --state open --search "in:title ${TARGET_VULN_ID}" --json number --jq '.[0].number // empty' 2>/dev/null || echo "")
  fi

  local ATTACH_SCRIPT="./worker/attach_artifacts.py"
  if [ ! -f "${ATTACH_SCRIPT}" ] && [ -f "/attach_artifacts.py" ]; then
    ATTACH_SCRIPT="/attach_artifacts.py"
  fi
  local VERIFY_SUBDIR="verify/${TARGET_ISSUE_NUM:+issue-${TARGET_ISSUE_NUM}-}${TARGET_VULN_ID}"
  rm -f /tmp/cm-attached-artifacts.md
  if [ -f "${ATTACH_SCRIPT}" ]; then
    echo "📦 Collecting and publishing verification & exploit artifacts for ${TARGET_VULN_ID} (${VERIFY_SUBDIR})..."
    python3 "${ATTACH_SCRIPT}" "${REPO}" "${VERIFY_SUBDIR}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "/tmp/cm-attached-artifacts.md" || true
  fi

  if [ -n "${ARTIFACTS_BUCKET:-}" ]; then
    gcloud storage cp -r "${ARTIFACTS_DIR}/*" "gs://${ARTIFACTS_BUCKET}/${REPO}/${REF}/${VERIFY_SUBDIR}/" 2>/dev/null || true
  fi

  if [ -n "${GITHUB_TOKEN:-}" ]; then
    export GH_TOKEN="${GITHUB_TOKEN}"
    export VERIFY_STATUS="${VERIFY_STATUS_VAL}"
    export SKIP_EXPLOIT_VERIFICATION="${SKIP_EXPLOIT_VERIFICATION:-false}"
    export SKIP_EXPLOIT="${SKIP_EXPLOIT:-false}"
    ISSUE_NUMBER="${TARGET_ISSUE_NUM}" VULN_ID="${TARGET_VULN_ID}" python3 - << 'PYEOF' || true
import os, re, subprocess, json

issue_num = os.environ.get("ISSUE_NUMBER", "")
repo = os.environ.get("REPO", "")
vuln_id = os.environ.get("VULN_ID", "")
ref = os.environ.get("REF", "main")
bucket = os.environ.get("ARTIFACTS_BUCKET", "")
verify_status = os.environ.get("VERIFY_STATUS", "success")
skip_exploit = os.environ.get("SKIP_EXPLOIT_VERIFICATION", "").lower() in ("true", "1", "yes") or os.environ.get("SKIP_EXPLOIT", "").lower() in ("true", "1", "yes")
log_path = "/workspace/artifacts/cm-verify.log"

if not issue_num and repo and vuln_id:
    res = subprocess.run(["gh", "issue", "list", "--repo", repo, "--state", "open", "--search", f"in:title {vuln_id}", "--json", "number"], capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip() and res.stdout.strip() != "[]":
        try:
            issue_num = str(json.loads(res.stdout)[0]["number"])
        except Exception:
            pass

if issue_num and os.path.exists(log_path):
    with open(log_path, "r", errors="ignore") as f:
        log_text = f.read()

    snippet = log_text[-2500:] if len(log_text) > 2500 else log_text
    sub = f"verify/issue-{issue_num}-{vuln_id}" if issue_num else f"verify/{vuln_id}"
    audit_uri = f"[Browse Artifacts](https://github.com/{repo}/tree/codemender/artifacts/{sub})" if repo else "`codemender/artifacts`"

    def add_issue_label(lbl, color, desc):
        subprocess.run(["gh", "label", "create", lbl, "--repo", repo, "--color", color, "--description", desc, "--force"], capture_output=True)
        subprocess.run(
            ["gh", "api", "-X", "POST", f"repos/{repo}/issues/{issue_num}/labels", "--input", "-"],
            input=json.dumps({"labels": [lbl]}),
            capture_output=True,
            text=True,
        )

    def remove_issue_label(lbl):
        encoded = lbl.replace(":", "%3A")
        subprocess.run(["gh", "api", "-X", "DELETE", f"repos/{repo}/issues/{issue_num}/labels/{encoded}"], capture_output=True)

    # Determine final verdict by the LAST terminal marker in the log so an earlier
    # retried `Session FAILED` (e.g. safety filter followed by automatic model fallback)
    # never overrides a subsequent `Finding VERIFIED` or `Finding DISMISSED`.
    markers = []
    outcome_patterns = [
        ("verified", r"(?:Exploit execution succeeded\.\s*Finding VERIFIED|Finding marked as VERIFIED|Finding was confirmed as VERIFIED|EXPLOIT SUCCESSFUL)"),
        ("dismissed", r"Finding DISMISSED"),
        ("fixed", r"Finding remains FIXED"),
        ("unconfirmed", r"(?:Finding status left OPEN|Verification completed but no results were returned|Workspace reset failed)"),
        ("failed", r"(?:no finding matches prefix|Session FAILED)"),
    ]
    for kind, pat in outcome_patterns:
        for m in re.finditer(pat, log_text, re.IGNORECASE):
            markers.append((m.end(), kind))

    verdict = ""
    if markers:
        markers.sort(key=lambda x: x[0])
        verdict = markers[-1][1]
    elif verify_status != "success":
        verdict = "failed"
    elif skip_exploit:
        verdict = "verified"
    elif re.search(r"\bverified\b|\bexploitable\b", log_text, re.IGNORECASE):
        verdict = "verified"
    else:
        verdict = "finished"

    if verdict == "failed":
        status_badge = "❌ **Verification Failed / Not Found**"
    elif verdict in ("dismissed", "fixed"):
        status_badge = "⚪ **Finding Dismissed (Not Present on Branch / Fixed)**"
        remove_issue_label("codemender:verified")
    elif verdict == "unconfirmed":
        status_badge = "⚠️ **Verification Unconfirmed / Incomplete**"
    elif verdict == "verified" and skip_exploit:
        status_badge = "🔬 **Static Verification Completed**"
        add_issue_label("codemender:verified", "6f42c1", "Finding verified statically in secure CodeMender sandbox")
        print(f"🏷️ Tagged Issue #{issue_num} with 'codemender:verified'")
    elif verdict == "verified":
        status_badge = "✅ **Exploit Verified in Sandbox**"
        add_issue_label("codemender:verified", "6f42c1", "Exploit verified in secure CodeMender sandbox")
        print(f"🏷️ Tagged Issue #{issue_num} with 'codemender:verified'")
    else:
        status_badge = "⚠️ **Verification Finished**"

    output_heading = "#### 🔬 Static Code Verification Output:" if skip_exploit else "#### 🧪 Sandbox Exploit Output:"
    mode_desc = "Static Analysis (`--skip-exploit-verification`)" if skip_exploit else "Dynamic Sandbox Exploit Execution"

    attached_md = ""
    raw_attached = ""
    if os.path.exists("/tmp/cm-attached-artifacts.md"):
        try:
            with open("/tmp/cm-attached-artifacts.md", "r", encoding="utf-8", errors="ignore") as af:
                raw_attached = af.read().strip()
            if raw_attached:
                attached_md = f"\n---\n\n{raw_attached}\n"
        except Exception:
            pass

    active_model = ""
    display_model = ""
    fb_matches = list(re.finditer(r"Model fallback:\s*([\w\.\-]+)\s*(?:→|->)\s*([\w\.\-]+)", log_text, re.IGNORECASE))
    if fb_matches:
        orig_m, fb_m = fb_matches[-1].group(1).strip(), fb_matches[-1].group(2).strip()
        active_model = fb_m
        display_model = f"{orig_m} → {fb_m} (safety fallback)"
    if not active_model:
        m_sw = re.search(r"Using\s+([\w\.\-]+)\s+instead", log_text, re.IGNORECASE)
        if m_sw:
            active_model = m_sw.group(1).strip()
    if not active_model:
        for k in ("REMEDIATION_MODEL", "VERTEX_AI_MODEL", "MODEL"):
            v = (os.environ.get(k) or "").strip()
            if v and v.lower() not in ("auto", "default", "default (auto)"):
                active_model = v
                break
    if not active_model:
        m_def = re.search(r"default model to\s+([\w\.\-]+)", log_text, re.IGNORECASE)
        if m_def:
            active_model = m_def.group(1).strip()
    if not active_model:
        active_model = "default (cm auto)" if os.environ.get("USE_CM_AUTO_MODEL") == "true" else "gemini-4-hydrogen"
    if not display_model:
        display_model = active_model

    body = f"""### 🔬 CodeMender Verification Results

| Attribute | Details |
| :--- | :--- |
| **Vulnerability ID** | `{vuln_id}` |
| **Status** | {status_badge} |
| **Mode** | {mode_desc} |
| **Model** | `{display_model}` |
| **Target Branch / Ref** | `{ref}` |
| **Environment** | Cloud Run (us-west1) |
| **Audit Logs** | {audit_uri} |

---

{output_heading}
```text
{snippet}
```
{attached_md}
---
*Verified by CodeMender via Cloud Run. Tip: comment `/cm fix` (or `/cm fix --model <model>`) to open a remediation PR, or `/cm models` to list available models.*"""

    subprocess.run(["gh", "issue", "comment", str(issue_num), "--repo", repo, "--body", body], capture_output=True, text=True)
    print(f"✅ Posted verification results and attached artifacts to Issue #{issue_num} on {repo}")

    # Also update the Issue body's Attached CodeMender Artifacts section in-place with the verification bundle (.zip, exploit.sh, PLAN.md, REPORT.md, LOG.md, issue-sarif.json)
    if raw_attached:
        view_res = subprocess.run(["gh", "issue", "view", str(issue_num), "--repo", repo, "--json", "body"], capture_output=True, text=True)
        if view_res.returncode == 0 and view_res.stdout.strip():
            try:
                iss_body = json.loads(view_res.stdout).get("body", "")
                if active_model and f"`{active_model}`" not in iss_body:
                    iss_body = re.sub(
                        r"(\|\s*\*\*Verified by Models\*\*\s*\|\s*)([^\|\n]+)(\|)",
                        lambda m: f"{m.group(1)}{m.group(2).strip()}, `{active_model}` {m.group(3)}",
                        iss_body,
                    )
                if "### 📦 Attached CodeMender Artifacts" in iss_body:
                    new_iss_body = re.sub(
                        r"### 📦 Attached CodeMender Artifacts.*?(?=\n---\n\s*### 🚀 Actions & Remediation|\Z)",
                        raw_attached + "\n",
                        iss_body,
                        flags=re.DOTALL,
                    )
                elif "### 🚀 Actions & Remediation" in iss_body:
                    new_iss_body = iss_body.replace(
                        "### 🚀 Actions & Remediation",
                        f"{raw_attached}\n\n---\n\n### 🚀 Actions & Remediation",
                    )
                else:
                    new_iss_body = iss_body + f"\n\n---\n\n{raw_attached}\n"
                subprocess.run(
                    ["gh", "api", "-X", "PATCH", f"repos/{repo}/issues/{issue_num}", "--input", "-"],
                    input=json.dumps({"body": new_iss_body}),
                    capture_output=True,
                    text=True,
                )
                print(f"✅ Updated Issue #{issue_num} body with attached verification artifacts & .zip bundle")
            except Exception as e:
                print(f"Notice updating issue body: {e}")
PYEOF
  fi
}

author_fix_pr_for_finding() {
  local TARGET_VULN_ID="$1"
  local TARGET_CM_ID="${2:-${TARGET_VULN_ID}}"
  if [ -z "${TARGET_VULN_ID}" ] || [ "${TARGET_VULN_ID}" = "none" ] || [ -z "${GITHUB_TOKEN:-}" ]; then
    return 0
  fi
  export GH_TOKEN="${GITHUB_TOKEN}"

  local ATTACH_SCRIPT="./worker/attach_artifacts.py"
  if [ ! -f "${ATTACH_SCRIPT}" ] && [ -f "/attach_artifacts.py" ]; then
    ATTACH_SCRIPT="/attach_artifacts.py"
  fi
  local CREATE_PR_SCRIPT="./worker/create_pr.py"
  if [ ! -f "${CREATE_PR_SCRIPT}" ] && [ -f "/create_pr.py" ]; then
    CREATE_PR_SCRIPT="/create_pr.py"
  fi
  local VERIFY_FIX_SCRIPT="./worker/verify_fix.py"
  if [ ! -f "${VERIFY_FIX_SCRIPT}" ] && [ -f "/verify_fix.py" ]; then
    VERIFY_FIX_SCRIPT="/verify_fix.py"
  fi

  # Clear any patch/guide files left over from earlier findings in multi-finding 'all' runs
  rm -f "${ARTIFACTS_DIR}"/codemender-fix-*.patch "${ARTIFACTS_DIR}/APPLY_PATCH.md" /tmp/cm-attached-artifacts.md

  # Preserve any .exploit sandbox outputs into ARTIFACTS_DIR before cleaning workspace for git staging
  if [ -d "${WORKSPACE_DIR}" ]; then
    find "${WORKSPACE_DIR}" -maxdepth 3 -name ".exploit" -type d 2>/dev/null | while read -r exp_dir; do
      mkdir -p "${ARTIFACTS_DIR}/exploit"
      cp -rn "${exp_dir}/." "${ARTIFACTS_DIR}/exploit/" 2>/dev/null || cp -r "${exp_dir}/." "${ARTIFACTS_DIR}/exploit/" 2>/dev/null || true
    done
  fi

  # Remove sandbox temporary directories and .cmignore before staging source code patch (protect .codemender via exclude)
  ensure_git_excludes
  rm -f "${WORKSPACE_DIR}/.cmignore" 2>/dev/null || true
  find "${WORKSPACE_DIR}" -maxdepth 3 \( -name ".exploit" -o -name ".cm_project" \) 2>/dev/null | xargs rm -rf 2>/dev/null || true

  local FIX_BRANCH="codemender/fix-${TARGET_VULN_ID}"
  local PATCH_FILENAME="codemender-fix-${TARGET_VULN_ID}.patch"
  local HAS_PATCH="false"

  echo "🔀 Preparing fix branch and upstream patch: ${FIX_BRANCH} (${PATCH_FILENAME})..."
  git checkout -B "${FIX_BRANCH}" 2>/dev/null || git checkout -b "${FIX_BRANCH}" 2>/dev/null || true
  git add -A

  if git diff --cached --quiet; then
    echo "ℹ️ No changes staged for commit by cm fix for ${TARGET_VULN_ID}."
  else
    rm -f /tmp/cm-commit-msg.txt
    if [ -f "${CREATE_PR_SCRIPT}" ]; then
      python3 "${CREATE_PR_SCRIPT}" --write-commit-msg "${TARGET_VULN_ID}" "${REPO}" "${REF}" "${BASE_REF}" "${FIX_BRANCH}" "${ARTIFACTS_DIR}" "/tmp/cm-commit-msg.txt" || true
    fi

    if [ -s /tmp/cm-commit-msg.txt ]; then
      git commit \
        --author="CodeMender AI [bot] <${GIT_USER_EMAIL:-collinf@google.com}>" \
        -s -F /tmp/cm-commit-msg.txt
    else
      git commit \
        --author="CodeMender AI [bot] <${GIT_USER_EMAIL:-collinf@google.com}>" \
        -s -m "fix(security): remediate security finding ${TARGET_VULN_ID}

Generated-by: Google CodeMender"
    fi

    # Export clean, upstream-applicable git format-patch file (.patch)
    if git format-patch -1 HEAD --binary --stdout > "${ARTIFACTS_DIR}/${PATCH_FILENAME}" && [ -s "${ARTIFACTS_DIR}/${PATCH_FILENAME}" ]; then
      HAS_PATCH="true"
      echo "🩹 Generated upstream maintainer patch: ${ARTIFACTS_DIR}/${PATCH_FILENAME}"
    else
      rm -f "${ARTIFACTS_DIR}/${PATCH_FILENAME}"
      echo "⚠️ Warning: git format-patch produced an empty file for ${TARGET_VULN_ID}."
    fi
  fi

  # Proof #1 (Fix Effectiveness): Layer A immutable exploit.sh replay + Layer B adversarial cm verify on patched HEAD
  if [ "${HAS_PATCH}" = "true" ] && [ -f "${VERIFY_FIX_SCRIPT}" ]; then
    build_model_flags "verify" "${REMEDIATION_MODEL}"
    local POSTFIX_MODEL_FLAGS=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")
    echo "🧪 Running Fix Effectiveness Verification (Layer A exploit replay + Layer B adversarial cm verify) on ${FIX_BRANCH}..."
    python3 "${VERIFY_FIX_SCRIPT}" verify \
      "${TARGET_VULN_ID}" "${TARGET_CM_ID}" "${REPO:-}" "${REF:-main}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "${ISSUE_NUMBER:-}" \
      --model-flags ${POSTFIX_MODEL_FLAGS[@]+"${POSTFIX_MODEL_FLAGS[@]}"} || true
  fi

  # Generate upstream APPLY_PATCH.md after verification completes so it reflects real verification evidence
  if [ "${HAS_PATCH}" = "true" ] && [ -f "${CREATE_PR_SCRIPT}" ]; then
    python3 "${CREATE_PR_SCRIPT}" --write-patch-guide "${TARGET_VULN_ID}" "${REPO}" "${REF}" "${BASE_REF}" "${FIX_BRANCH}" "${ARTIFACTS_DIR}" "${PATCH_FILENAME}" || true
  fi

  # Publish fix artifacts (including .patch, APPLY_PATCH.md, verification logs, .zip bundle) to codemender/artifacts branch
  if [ -f "${ATTACH_SCRIPT}" ]; then
    echo "📦 Collecting and publishing fix artifacts (including .patch, APPLY_PATCH.md & verification logs) for ${TARGET_VULN_ID}..."
    python3 "${ATTACH_SCRIPT}" "${REPO}" "fix/${TARGET_VULN_ID}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "/tmp/cm-attached-artifacts.md" || true
  fi

  if [ -n "${ARTIFACTS_BUCKET:-}" ]; then
    gcloud storage cp -r "${ARTIFACTS_DIR}/*" "gs://${ARTIFACTS_BUCKET}/${REPO}/${REF}/fix/${TARGET_VULN_ID}/" 2>/dev/null || true
  fi

  if [ "${HAS_PATCH}" = "true" ] && [ "${AUTO_PR:-true}" = "true" ]; then
    git push -u origin "${FIX_BRANCH}" --force || echo "⚠️ git push failed."

    python3 "${CREATE_PR_SCRIPT}" "${TARGET_VULN_ID}" "${REPO}" "${REF}" "${BASE_REF}" "${FIX_BRANCH}" "${ARTIFACTS_DIR}" "${PATCH_FILENAME}" || {
      echo "⚠️ Fallback to basic gh pr create..."
      gh pr create \
        --repo "${REPO}" \
        --head "${FIX_BRANCH}" \
        --base "${BASE_REF}" \
        --title "fix(security): remediate CodeMender finding ${TARGET_VULN_ID}" \
        --body "### 🛠️ CodeMender Remediation\nAutomated security fix for finding \`${TARGET_VULN_ID}\`." 2>/dev/null || true
    }
  elif [ "${HAS_PATCH}" = "true" ]; then
    echo "ℹ️ AUTO_PR=${AUTO_PR:-false}; skipped Pull Request creation (upstream patch ${PATCH_FILENAME} published to codemender/artifacts/fix/${TARGET_VULN_ID}/)."
  fi
}

build_model_flags() {
  local subcmd="$1"
  local target_model="${2:-}"
  MODEL_CLI_FLAGS=()
  if [ "${USE_CM_AUTO_MODEL:-false}" = "true" ] || [ -z "${target_model}" ]; then
    return 0
  fi
  MODEL_CLI_FLAGS=(--model "${target_model}")
  if [ "${FORCE_MODEL:-false}" = "true" ] && run_cm_clean "${subcmd}" --help 2>&1 | grep -q -- '--force-model'; then
    MODEL_CLI_FLAGS+=(--force-model)
  fi
}

case "${NORMALIZED_CMD}" in
  find)
    TARGET_PATH="${TARGET_PATH:-.}"
    export MODEL="${SCAN_MODEL}"
    export VERTEX_AI_MODEL="${SCAN_MODEL}"
    build_model_flags "find" "${SCAN_MODEL}"
    SCAN_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")
    FIND_CTX_FLAGS=()
    if [ -n "${CM_RUNTIME_CONTEXT_FILE:-}" ] && [ -s "${CM_RUNTIME_CONTEXT_FILE}" ]; then
      FIND_CTX_FLAGS=(-c "$(cat "${CM_RUNTIME_CONTEXT_FILE}")")
    fi

    SHARD_INCOMPLETE="false"
    SHARD_START_EPOCH=$(date +%s)

    if [ -n "${SCAN_SHARD_ID:-}" ] && [ -n "${SCAN_PLAN_URI:-}" ]; then
      echo "🧩 Hydrating shard assignment '${SCAN_SHARD_ID}' from ${SCAN_PLAN_URI}..."
      gcloud storage cp "${SCAN_PLAN_URI}" /tmp/cm-scan-plan.json
      EFFECTIVE_DW=$(SCAN_SHARD_ID="${SCAN_SHARD_ID}" python3 -c '
import json, os
plan = json.load(open("/tmp/cm-scan-plan.json", "r", encoding="utf-8"))
sid = os.environ["SCAN_SHARD_ID"]
for s in plan.get("shards", []):
    if s.get("shard_id") == sid:
        print(s.get("deep_workers") or plan.get("deep_workers_per_shard") or 2)
        break
else:
    print(2)
')
      mapfile -t SHARD_TARGET_PATHS < <(SCAN_SHARD_ID="${SCAN_SHARD_ID}" python3 -c '
import json, os
plan = json.load(open("/tmp/cm-scan-plan.json", "r", encoding="utf-8"))
sid = os.environ["SCAN_SHARD_ID"]
for s in plan.get("shards", []):
    if s.get("shard_id") == sid:
        for p in s.get("target_paths", ["."]):
            print(p)
        break
')
      ensure_cmignore
      : > "${ARTIFACTS_DIR}/cm-find.log"
      SHARD_SOFT_BUDGET_SEC="${SHARD_SOFT_BUDGET_SEC:-2700}"
      for spath in "${SHARD_TARGET_PATHS[@]}"; do
        NOW_EPOCH=$(date +%s)
        ELAPSED_SEC=$((NOW_EPOCH - SHARD_START_EPOCH))
        REM_SEC=$((SHARD_SOFT_BUDGET_SEC - ELAPSED_SEC))
        if [ "${REM_SEC}" -lt 120 ]; then
          echo "⚠️ Shard '${SCAN_SHARD_ID}' reached soft time budget (${ELAPSED_SEC}s); marking incomplete."
          SHARD_INCOMPLETE="true"
          break
        fi
        HARD_SEC=$((REM_SEC + 90))
        echo "🔍 [Shard ${SCAN_SHARD_ID}] Running cm find --deep --deep-workers ${EFFECTIVE_DW} --enable-bash on '${spath}' (budget ${REM_SEC}s)..."
        run_cm_guarded "${HARD_SEC}" /tmp/cm-shard-step.log find \
          --deep --deep-workers "${EFFECTIVE_DW}" --enable-bash --duration "${REM_SEC}s" \
          ${FIND_CTX_FLAGS[@]+"${FIND_CTX_FLAGS[@]}"} \
          ${SCAN_MODEL_FLAG[@]+"${SCAN_MODEL_FLAG[@]}"} \
          "${spath}"
        cat /tmp/cm-shard-step.log >> "${ARTIFACTS_DIR}/cm-find.log"
        if [ "${CM_LAST_EXIT}" -eq 50 ] || [ "${CM_LAST_EXIT}" -eq 124 ]; then
          SHARD_INCOMPLETE="true"
        fi
      done
    elif [ "${SCAN_MODE:-}" = "diff" ] || [ -n "${PR_NUMBER:-}" ]; then
      EFFECTIVE_NEIGHBORS="${DIFF_MAX_NEIGHBORS:-${CM_DIFF_MAX_NEIGHBORS:-3}}"
      echo "🔍 Configuring CodeMender diff scan (--diff --diff-max-neighbors=${EFFECTIVE_NEIGHBORS}) against origin/${BASE_REF:-main}..."
      git fetch --depth=100 origin "${BASE_REF:-main}:refs/remotes/origin/${BASE_REF:-main}" 2>/dev/null || git fetch --depth=100 origin "${BASE_REF:-main}" 2>/dev/null || true
      # Materialize diff base blobs locally before invoking credential-scrubbed `cm find --diff`
      git diff "origin/${BASE_REF:-main}...HEAD" >/dev/null 2>&1 || true
      SCAN_MODE_FLAG=("--diff=origin/${BASE_REF:-main}" "--diff-max-neighbors=${EFFECTIVE_NEIGHBORS}")
      run_cm_guarded "${CM_FIND_HARD_TIMEOUT_SEC:-2820}" "${ARTIFACTS_DIR}/cm-find.log" find \
        --duration "${CM_FIND_SOFT_DURATION:-45m}" \
        "${SCAN_MODE_FLAG[@]}" \
        ${FIND_CTX_FLAGS[@]+"${FIND_CTX_FLAGS[@]}"} \
        ${SCAN_MODEL_FLAG[@]+"${SCAN_MODEL_FLAG[@]}"} \
        "${TARGET_PATH}"
      if [ "${CM_LAST_EXIT}" -eq 50 ] || [ "${CM_LAST_EXIT}" -eq 124 ]; then
        SHARD_INCOMPLETE="true"
      fi
    else
      EFFECTIVE_DW="${DEEP_WORKERS:-${CM_RECOMMENDED_DEEP_WORKERS:-4}}"
      echo "🔍 Configuring CodeMender deep scan (--deep --deep-workers ${EFFECTIVE_DW} --enable-bash)..."
      SCAN_MODE_FLAG=(--deep --deep-workers "${EFFECTIVE_DW}" --enable-bash)
      ensure_cmignore
      run_cm_guarded "${CM_FIND_HARD_TIMEOUT_SEC:-2820}" "${ARTIFACTS_DIR}/cm-find.log" find \
        --duration "${CM_FIND_SOFT_DURATION:-45m}" \
        "${SCAN_MODE_FLAG[@]}" \
        ${FIND_CTX_FLAGS[@]+"${FIND_CTX_FLAGS[@]}"} \
        ${SCAN_MODEL_FLAG[@]+"${SCAN_MODEL_FLAG[@]}"} \
        "${TARGET_PATH}"
      if [ "${CM_LAST_EXIT}" -eq 50 ] || [ "${CM_LAST_EXIT}" -eq 124 ]; then
        SHARD_INCOMPLETE="true"
      fi
    fi

    echo "📊 Exporting findings report..."
    run_cm_clean report --format md > "${ARTIFACTS_DIR}/findings-report.md" 2>/dev/null || true
    run_cm_clean report --format json > "${ARTIFACTS_DIR}/findings.json" 2>/dev/null || true
    run_cm_clean report --format sarif > "${ARTIFACTS_DIR}/codemender.sarif" 2>/dev/null || true
    run_cm_clean report --format html 2>/dev/null || true
    cp /root/.codemender/reports/report.html "${ARTIFACTS_DIR}/report.html" 2>/dev/null || true

    if [ -n "${SCAN_SHARD_ID:-}" ]; then
      SHARD_DURATION=$(( $(date +%s) - SHARD_START_EPOCH ))
      SHARD_INCOMPLETE="${SHARD_INCOMPLETE}" SHARD_DURATION="${SHARD_DURATION}" LAST_RC="${CM_LAST_EXIT}" ARTIFACTS_DIR="${ARTIFACTS_DIR}" python3 - << 'PYEOF' || true
import json, os
art = os.environ["ARTIFACTS_DIR"]
sid = os.environ["SCAN_SHARD_ID"]
f_cnt = 0
f_path = os.path.join(art, "findings.json")
if os.path.isfile(f_path):
    try:
        d = json.load(open(f_path, "r", encoding="utf-8"))
        items = d if isinstance(d, list) else (d.get("findings") or [])
        f_cnt = len(items)
    except Exception:
        pass
tpaths = []
if os.path.isfile("/tmp/cm-scan-plan.json"):
    try:
        plan = json.load(open("/tmp/cm-scan-plan.json", "r", encoding="utf-8"))
        for s in plan.get("shards", []):
            if s.get("shard_id") == sid:
                tpaths = s.get("target_paths", [])
                break
    except Exception:
        pass
meta = {
    "shard_id": sid,
    "exit_code": int(os.environ.get("LAST_RC", "0")),
    "incomplete": os.environ.get("SHARD_INCOMPLETE") == "true",
    "duration_sec": int(os.environ.get("SHARD_DURATION", "0")),
    "finding_count": f_cnt,
    "target_paths": tpaths,
}
with open(os.path.join(art, "shard-meta.json"), "w", encoding="utf-8") as mf:
    json.dump(meta, mf, indent=2)
PYEOF
    fi
    ;;

  verify)
    if [ -z "${VULN_ID}" ] || [ "${VULN_ID}" = "none" ]; then
      echo "❌ Error: VULN_ID is required for verify command."
      exit 1
    fi
    echo "🔍 Resolving/importing finding ID ${VULN_ID} in workspace state..."
    RESOLVE_SCRIPT="./worker/resolve_finding.py"
    if [ ! -f "${RESOLVE_SCRIPT}" ] && [ -f "/resolve_finding.py" ]; then
      RESOLVE_SCRIPT="/resolve_finding.py"
    fi
    RESOLVED_ID=$(python3 "${RESOLVE_SCRIPT}" "${VULN_ID}" "${ISSUE_NUMBER:-}" "${REPO:-}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" | tail -n1 || echo "${VULN_ID}")
    CM_TARGET_ID="${VULN_ID}"
    if [ -n "${RESOLVED_ID}" ] && [ "${RESOLVED_ID}" != "${VULN_ID}" ]; then
      echo "🔄 Auto-mapped finding '${VULN_ID}' -> '${RESOLVED_ID}' from repository findings."
      CM_TARGET_ID="${RESOLVED_ID}"
    fi

    apply_finding_sparse_checkout "${CM_TARGET_ID}"

    export MODEL="${REMEDIATION_MODEL}"
    export VERTEX_AI_MODEL="${REMEDIATION_MODEL}"
    build_model_flags "verify" "${REMEDIATION_MODEL}"
    REMEDIATION_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")

    VERIFY_EXTRA_FLAGS=(--skip-toolchain-check)
    if [ -n "${CM_RUNTIME_CONTEXT_FILE:-}" ] && [ -s "${CM_RUNTIME_CONTEXT_FILE}" ]; then
      VERIFY_EXTRA_FLAGS+=(-c "$(cat "${CM_RUNTIME_CONTEXT_FILE}")")
    fi
    if [ "${SKIP_EXPLOIT_VERIFICATION:-false}" = "true" ] || [ "${SKIP_EXPLOIT:-false}" = "true" ]; then
      echo "⚡ Static verification mode requested (--skip-exploit-verification)."
      VERIFY_EXTRA_FLAGS+=(--skip-exploit-verification)
    fi

    echo "🔬 Running: cm verify --bypass-warning -y ${REMEDIATION_MODEL_FLAG[*]:-(cm default model)} ${CM_TARGET_ID} ..."
    VERIFY_STATUS="success"
    run_cm_guarded "${CM_VERIFY_HARD_TIMEOUT_SEC:-1320}" "${ARTIFACTS_DIR}/cm-verify.log" verify \
      --duration "${CM_VERIFY_SOFT_DURATION:-20m}" \
      ${VERIFY_EXTRA_FLAGS[@]+"${VERIFY_EXTRA_FLAGS[@]}"} \
      ${REMEDIATION_MODEL_FLAG[@]+"${REMEDIATION_MODEL_FLAG[@]}"} \
      "${CM_TARGET_ID}"
    if [ "${CM_LAST_EXIT}" -ne 0 ]; then
      VERIFY_STATUS="failed"
      echo "⚠️ cm verify exited with status ${CM_LAST_EXIT}."
    fi

    run_cm_clean report --format md > "${ARTIFACTS_DIR}/findings-report.md" 2>/dev/null || true
    run_cm_clean report --format json > "${ARTIFACTS_DIR}/findings.json" 2>/dev/null || true
    run_cm_clean report --format sarif > "${ARTIFACTS_DIR}/codemender.sarif" 2>/dev/null || true
    run_cm_clean report --format html 2>/dev/null || true
    cp /root/.codemender/reports/report.html "${ARTIFACTS_DIR}/report.html" 2>/dev/null || true

    post_verify_comment_and_artifacts "${VULN_ID}" "${ISSUE_NUMBER:-}" "${VERIFY_STATUS}"
    ;;

  fix)
    if [ -z "${VULN_ID}" ] || [ "${VULN_ID}" = "none" ]; then
      echo "❌ Error: VULN_ID is required for fix command."
      exit 1
    fi
    echo "🔍 Resolving/importing finding ID ${VULN_ID} in workspace state..."
    RESOLVE_SCRIPT="./worker/resolve_finding.py"
    if [ ! -f "${RESOLVE_SCRIPT}" ] && [ -f "/resolve_finding.py" ]; then
      RESOLVE_SCRIPT="/resolve_finding.py"
    fi
    RESOLVED_ID=$(python3 "${RESOLVE_SCRIPT}" "${VULN_ID}" "${ISSUE_NUMBER:-}" "${REPO:-}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" | tail -n1 || echo "${VULN_ID}")
    CM_TARGET_ID="${VULN_ID}"
    if [ -n "${RESOLVED_ID}" ] && [ "${RESOLVED_ID}" != "${VULN_ID}" ]; then
      echo "🔄 Auto-mapped finding '${VULN_ID}' -> '${RESOLVED_ID}' from repository findings."
      CM_TARGET_ID="${RESOLVED_ID}"
    fi

    apply_finding_sparse_checkout "${CM_TARGET_ID}"

    export MODEL="${REMEDIATION_MODEL}"
    export VERTEX_AI_MODEL="${REMEDIATION_MODEL}"
    build_model_flags "fix" "${REMEDIATION_MODEL}"
    REMEDIATION_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")

    FIX_CM_TARGET_ID="${CM_TARGET_ID}"
    VERIFY_FIX_SCRIPT="./worker/verify_fix.py"
    if [ ! -f "${VERIFY_FIX_SCRIPT}" ] && [ -f "/verify_fix.py" ]; then
      VERIFY_FIX_SCRIPT="/verify_fix.py"
    fi
    FIX_EXTRA_FLAGS=()
    FIX_CTX_TEXT=""
    if [ -n "${CM_RUNTIME_CONTEXT_FILE:-}" ] && [ -s "${CM_RUNTIME_CONTEXT_FILE}" ]; then
      FIX_CTX_TEXT="$(cat "${CM_RUNTIME_CONTEXT_FILE}")"
    fi
    if [ "${TRUST_REPO_INSTRUCTIONS:-auto}" = "true" ]; then
      FIX_EXTRA_FLAGS+=(--trust-repo-instructions)
    fi
    if [ -f "${VERIFY_FIX_SCRIPT}" ]; then
      python3 "${VERIFY_FIX_SCRIPT}" hydrate "${VULN_ID}" "${REPO:-}" "${REF:-main}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "${ISSUE_NUMBER:-}" || true
      if [ -f "${WORKSPACE_DIR}/.exploit/exploit.sh" ]; then
        if run_cm_clean fix --help 2>&1 | grep -q -- '--no-reset'; then
          FIX_EXTRA_FLAGS+=(--no-reset)
        fi
        FIX_CTX_TEXT="${FIX_CTX_TEXT:+$FIX_CTX_TEXT }A standalone regression verification script is available at .exploit/exploit.sh (with notes in .exploit/REPORT.md). Run it before and after editing to confirm your patch resolves the issue without breaking compilation or tests."
      fi
    fi
    if [ -n "${FIX_CTX_TEXT}" ] && run_cm_clean fix --help 2>&1 | grep -q -- '--context'; then
      FIX_EXTRA_FLAGS+=(--context "${FIX_CTX_TEXT}")
    fi

    echo "🛠️ Running: cm fix --bypass-warning -y ${REMEDIATION_MODEL_FLAG[*]:-(cm default model)} ${CM_TARGET_ID} ..."
    run_cm_guarded "${CM_FIX_HARD_TIMEOUT_SEC:-1620}" "${ARTIFACTS_DIR}/cm-fix.log" fix \
      --duration "${CM_FIX_SOFT_DURATION:-25m}" \
      ${FIX_EXTRA_FLAGS[@]+"${FIX_EXTRA_FLAGS[@]}"} \
      ${REMEDIATION_MODEL_FLAG[@]+"${REMEDIATION_MODEL_FLAG[@]}"} \
      "${CM_TARGET_ID}"
    ;;

  batch-fix)
    if [ -z "${BATCH_PLAN_URI:-}" ] || [ -z "${BATCH_GROUP_ID:-}" ]; then
      echo "❌ Error: BATCH_PLAN_URI and BATCH_GROUP_ID are required for batch-fix command."
      exit 1
    fi
    export GH_TOKEN="${GITHUB_TOKEN:-}"
    export MODEL="${REMEDIATION_MODEL}"
    export VERTEX_AI_MODEL="${REMEDIATION_MODEL}"
    build_model_flags "fix" "${REMEDIATION_MODEL}"
    BATCH_MODEL_FLAGS=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")

    BATCH_FIX_SCRIPT="./worker/batch_fix.py"
    if [ ! -f "${BATCH_FIX_SCRIPT}" ] && [ -f "/batch_fix.py" ]; then
      BATCH_FIX_SCRIPT="/batch_fix.py"
    fi
    BATCH_MODEL_FLAGS_JSON=$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' ${BATCH_MODEL_FLAGS[@]+"${BATCH_MODEL_FLAGS[@]}"})
    echo "🛠️ Executing Grouped Batch Remediation for group '${BATCH_GROUP_ID}' (plan: ${BATCH_PLAN_URI}, model flags: ${BATCH_MODEL_FLAGS_JSON})..."
    python3 "${BATCH_FIX_SCRIPT}" \
      --plan-uri "${BATCH_PLAN_URI}" \
      --group-id "${BATCH_GROUP_ID}" \
      --repo "${REPO}" \
      --ref "${REF:-main}" \
      --base-ref "${BASE_REF:-main}" \
      --workspace "${WORKSPACE_DIR}" \
      --artifacts-dir "${ARTIFACTS_DIR}" \
      --auto-pr "${AUTO_PR:-true}" \
      --failure-policy "${FAILURE_POLICY:-quarantine}" \
      --verify-fix-mode "${VERIFY_FIX_MODE:-auto}" \
      --run-id "${BATCH_RUN_ID:-}" \
      --model-flags-json "${BATCH_MODEL_FLAGS_JSON}"
    ;;

  hunt)
    echo "🕵️‍♂️ Executing CodeMender Forensic Log Lookback (cm hunt) for ${VULN_ID:-Issue #${ISSUE_NUMBER:-}}..."
    export WORKSPACE_DIR="${WORKSPACE_DIR}"
    export ARTIFACTS_DIR="${ARTIFACTS_DIR}"
    HUNT_SCRIPT="./worker/log_hunt.py"
    if [ ! -f "${HUNT_SCRIPT}" ] && [ -f "/log_hunt.py" ]; then
      HUNT_SCRIPT="/log_hunt.py"
    fi
    python3 "${HUNT_SCRIPT}" 2>&1 | tee "${ARTIFACTS_DIR}/cm-hunt.log"
    ;;

  all)
    echo "🛡️ Running Full CodeMender Pipeline (find -> verify -> fix)..."
    TARGET_PATH="${TARGET_PATH:-.}"
    export MODEL="${SCAN_MODEL}"
    export VERTEX_AI_MODEL="${SCAN_MODEL}"
    build_model_flags "find" "${SCAN_MODEL}"
    SCAN_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")

    IS_PR_DIFF_SCAN="false"
    ALL_CTX_FLAGS=()
    if [ -n "${CM_RUNTIME_CONTEXT_FILE:-}" ] && [ -s "${CM_RUNTIME_CONTEXT_FILE}" ]; then
      ALL_CTX_FLAGS=(-c "$(cat "${CM_RUNTIME_CONTEXT_FILE}")")
    fi
    if [ "${SCAN_MODE:-}" = "diff" ] || [ -n "${PR_NUMBER:-}" ] || ([ -n "${HEAD_BRANCH:-}" ] && [ "${HEAD_BRANCH}" != "main" ] && [ "${HEAD_BRANCH}" != "master" ]); then
      IS_PR_DIFF_SCAN="true"
      EFFECTIVE_NEIGHBORS="${DIFF_MAX_NEIGHBORS:-${CM_DIFF_MAX_NEIGHBORS:-3}}"
      echo "🔍 Configuring CodeMender diff scan (--diff --diff-max-neighbors=${EFFECTIVE_NEIGHBORS}) for PR branch: ${HEAD_BRANCH:-${REF}} vs base origin/${BASE_REF:-main}..."
      git fetch --depth=100 origin "${BASE_REF:-main}:refs/remotes/origin/${BASE_REF:-main}" 2>/dev/null || git fetch --depth=100 origin "${BASE_REF:-main}" 2>/dev/null || true
      # Materialize diff base blobs locally before invoking credential-scrubbed `cm find --diff`
      git diff "origin/${BASE_REF:-main}...HEAD" >/dev/null 2>&1 || true
      SCAN_MODE_FLAG=("--diff=origin/${BASE_REF:-main}" "--diff-max-neighbors=${EFFECTIVE_NEIGHBORS}")
    else
      EFFECTIVE_DW="${DEEP_WORKERS:-${CM_RECOMMENDED_DEEP_WORKERS:-4}}"
      echo "🔍 Configuring CodeMender deep scan (--deep --deep-workers ${EFFECTIVE_DW} --enable-bash) for repository path: ${TARGET_PATH}..."
      SCAN_MODE_FLAG=(--deep --deep-workers "${EFFECTIVE_DW}" --enable-bash)
      ensure_cmignore
    fi

    echo "🔍 Running: cm find --bypass-warning -y ${SCAN_MODE_FLAG[*]} ${SCAN_MODEL_FLAG[*]:-(cm default model)} ${TARGET_PATH} ..."
    run_cm_guarded "${CM_FIND_HARD_TIMEOUT_SEC:-2820}" "${ARTIFACTS_DIR}/cm-find.log" find \
      --duration "${CM_FIND_SOFT_DURATION:-45m}" \
      "${SCAN_MODE_FLAG[@]}" \
      ${ALL_CTX_FLAGS[@]+"${ALL_CTX_FLAGS[@]}"} \
      ${SCAN_MODEL_FLAG[@]+"${SCAN_MODEL_FLAG[@]}"} \
      "${TARGET_PATH}"
    echo "📊 Exporting findings report..."
    run_cm_clean report --format md > "${ARTIFACTS_DIR}/findings-report.md" 2>/dev/null || true
    run_cm_clean report --format json > "${ARTIFACTS_DIR}/findings.json" 2>/dev/null || true
    run_cm_clean report --format sarif > "${ARTIFACTS_DIR}/codemender.sarif" 2>/dev/null || true
    run_cm_clean report --format html 2>/dev/null || true
    cp /root/.codemender/reports/report.html "${ARTIFACTS_DIR}/report.html" 2>/dev/null || true
    
    # Auto-generate summary
    cat <<EOF > "${ARTIFACTS_DIR}/summary.md"
### 🛡️ CodeMender Security Scan Summary
- **Repository:** \`${REPO}\`
- **Ref / SHA:** \`${REF}\`
- **Scan Status:** Completed
- **Timestamp:** $(date -u +"%Y-%m-%d %H:%M:%S UTC")

#### Artifacts Generated:
- [Execution Logs](cm-find.log)
- [HTML Report](report.html)
- [JSON Findings](findings.json)
- [SARIF Report](codemender.sarif)
EOF

    # Sync scan artifacts to GCS early so logs are preserved
    if [ -n "${ARTIFACTS_BUCKET:-}" ] && [ -d "${ARTIFACTS_DIR}" ]; then
      sanitize_artifacts_before_gcs
      echo "📤 Syncing initial scan artifacts to GCS..."
      gcloud storage cp -r "${ARTIFACTS_DIR}/*" "gs://${ARTIFACTS_BUCKET}/${REPO}/${HEAD_SHA:-${REF}}/" 2>/dev/null || true
    fi

    if [ "${IS_PR_DIFF_SCAN}" = "true" ]; then
      POST_COMMENTS_SCRIPT="./worker/post_pr_comments.py"
      if [ ! -f "${POST_COMMENTS_SCRIPT}" ] && [ -f "/post_pr_comments.py" ]; then
        POST_COMMENTS_SCRIPT="/post_pr_comments.py"
      fi

      # 1. Post Comment 1: FIND STEP (summarizing detected findings or clean status)
      if [ -n "${PR_NUMBER:-}" ] && [ -n "${GITHUB_TOKEN:-}" ]; then
        export GH_TOKEN="${GITHUB_TOKEN}"
        python3 "${POST_COMMENTS_SCRIPT}" find || echo "ℹ️ FIND comment posting encountered non-fatal error."
      fi

      # If running on a feature/PR branch with findings in the PR diff, automatically synthesize fix and push
      if [ -f "${ARTIFACTS_DIR}/findings.json" ]; then
        FINDING_IDS=$(python3 -c "import json, os, subprocess, re

def clean_file_path(p):
    p = str(p).strip()
    for prefix in ['/workspace/repo/', '/workspace/', './']:
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p

try:
    data = json.load(open('${ARTIFACTS_DIR}/findings.json'))
    items = data if isinstance(data, list) else data.get('findings', [])
    base_ref = os.environ.get('BASE_REF', 'main')
    
    subprocess.run(['git', 'fetch', '--depth=100', 'origin', f'{base_ref}:refs/remotes/origin/{base_ref}'], capture_output=True)
    res = subprocess.run(['git', 'diff', '-U0', f'origin/{base_ref}...HEAD'], capture_output=True, text=True)
    changed_lines = {}
    current_file = None
    if res.returncode == 0 and res.stdout.strip():
        for line in res.stdout.splitlines():
            if line.startswith('+++ b/'):
                current_file = clean_file_path(line[6:].strip())
                if current_file not in changed_lines:
                    changed_lines[current_file] = set()
            elif line.startswith('@@ ') and current_file:
                m = re.search(r'\+([0-9]+)(?:,([0-9]+))?', line)
                if m:
                    start = int(m.group(1))
                    count = int(m.group(2)) if m.group(2) else 1
                    for l in range(start, start + count):
                        changed_lines[current_file].add(l)

    ids = []
    for x in items:
        fid = str(x.get('FindingID') or x.get('id') or x.get('finding_id') or '')[:8]
        if not fid:
            continue
        file_p = clean_file_path(x.get('file_path') or x.get('File') or x.get('file') or x.get('FilePath') or x.get('path') or '')
        try:
            start_l = int(x.get('StartLine') or x.get('start_line') or 0)
        except (ValueError, TypeError):
            start_l = 0

        # When running on a PR, strictly check if the finding is in the PR diff
        if changed_lines:
            matched_cf = None
            for cf in changed_lines:
                if file_p.endswith(cf) or cf.endswith(file_p):
                    matched_cf = cf
                    break
            if not matched_cf:
                continue
            line_set = changed_lines[matched_cf]
            if line_set and start_l > 0:
                if not any(l in line_set for l in range(max(1, start_l - 5), start_l + 6)):
                    continue
        ids.append(fid)
    print(' '.join(ids))
except Exception:
    pass
" 2>/dev/null || true)

        if [ -n "${FINDING_IDS}" ]; then
          if [[ "${HEAD_BRANCH:-}" == codemender/fix-* ]]; then
            echo "ℹ️ Remediation branch (${HEAD_BRANCH}) detected; running PR security diff scan in audit-only gate mode (skipping recursive auto-fix push for: ${FINDING_IDS})."
          else
            echo "🔍 Discovered findings to remediate in PR: ${FINDING_IDS}"
            PRIMARY_FID=$(echo "${FINDING_IDS}" | awk '{print $1}')

            export MODEL="${REMEDIATION_MODEL}"
            export VERTEX_AI_MODEL="${REMEDIATION_MODEL}"
            build_model_flags "fix" "${REMEDIATION_MODEL}"
            REMEDIATION_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")

            echo "🛠️ Synthesizing security fix for PR finding ${PRIMARY_FID} using ${REMEDIATION_MODEL:-default (cm auto)}..."
            apply_finding_sparse_checkout "${PRIMARY_FID}"
            run_cm_guarded "${CM_FIX_HARD_TIMEOUT_SEC:-1620}" "${ARTIFACTS_DIR}/cm-fix-${PRIMARY_FID}.log" fix \
              --duration "${CM_FIX_SOFT_DURATION:-25m}" \
              ${ALL_CTX_FLAGS[@]+"${ALL_CTX_FLAGS[@]}"} \
              ${REMEDIATION_MODEL_FLAG[@]+"${REMEDIATION_MODEL_FLAG[@]}"} \
              "${PRIMARY_FID}"

            # If running on an active PR branch, push remediation directly to the PR branch
            ensure_git_excludes
            if [ -n "${HEAD_BRANCH:-}" ] && [ "${HEAD_BRANCH}" != "main" ] && [ "${HEAD_BRANCH}" != "master" ] && [ -n "${GITHUB_TOKEN:-}" ] && [ "${AUTO_PR}" = "true" ]; then
              if ! git diff --quiet || [ -n "$(git status --porcelain)" ]; then
                echo "🔀 Staging automated remediation commits for branch: ${HEAD_BRANCH}..."
                git checkout -B "${HEAD_BRANCH}" 2>/dev/null || true
                git add -A
                git commit \
                  --author="CodeMender AI [bot] <${GIT_USER_EMAIL:-collinf@google.com}>" \
                  -s -m "fix(security): [CodeMender] remediate finding ${PRIMARY_FID}

🤖 Autonomously remediated by CodeMender AI Security Agent in GitHub Actions.
- Finding ID: ${PRIMARY_FID}
- Target Branch: ${HEAD_BRANCH}
- Target: Autonomous PR Security Gate Remediation"
                echo "🚀 Pushing automated remediation directly to PR branch: ${HEAD_BRANCH}..."
                git push origin "${HEAD_BRANCH}" --force || echo "⚠️ Push to ${HEAD_BRANCH} failed."

                # 2. Post Comment 2: FIX STEP (summarizing patch commit and updated branch)
                if [ -n "${PR_NUMBER:-}" ]; then
                  export GH_TOKEN="${GITHUB_TOKEN}"
                  export PRIMARY_FID="${PRIMARY_FID}"
                  echo "🏷️ Tagging PR #${PR_NUMBER} with 'codemender' and 'codemender:auto-fixed'..."
                  gh label create "codemender" --repo "${REPO}" --color "0366d6" --description "Detected or acted upon by CodeMender AI" --force 2>/dev/null || true
                  gh label create "codemender:auto-fixed" --repo "${REPO}" --color "0075ca" --description "Pull Request automatically patched by CodeMender AI" --force 2>/dev/null || true
                  gh api -X POST "repos/${REPO}/issues/${PR_NUMBER}/labels" \
                    -f 'labels[]=codemender' \
                    -f 'labels[]=codemender:auto-fixed' >/dev/null 2>&1 || true
                  python3 "${POST_COMMENTS_SCRIPT}" fix "${PRIMARY_FID}" || echo "ℹ️ FIX comment posting encountered non-fatal error."
                fi
              fi
            fi
          fi
        fi
      fi
    else
      # ========================================================================
      # Full Repository Loop (find -> create issues -> verify -> fix -> PRs)
      # ========================================================================
      if [ -n "${GITHUB_TOKEN:-}" ] && ([ -f "${ARTIFACTS_DIR}/findings.json" ] || [ -f "${ARTIFACTS_DIR}/cm-find.log" ]); then
        export GH_TOKEN="${GITHUB_TOKEN}"
        export MODEL="${SCAN_MODEL}"
        export VERTEX_AI_MODEL="${SCAN_MODEL}"
        ATTACH_SCRIPT="./worker/attach_artifacts.py"
        if [ ! -f "${ATTACH_SCRIPT}" ] && [ -f "/attach_artifacts.py" ]; then
          ATTACH_SCRIPT="/attach_artifacts.py"
        fi
        FIND_SUBDIR="find/${REF}"
        if [ -n "${TARGET_PATH:-}" ] && [ "${TARGET_PATH}" != "." ]; then
          TARGET_SLUG=$(echo "${TARGET_PATH}" | tr '/' '_')
          FIND_SUBDIR="${FIND_SUBDIR}/${TARGET_SLUG}"
        fi
        rm -f /tmp/cm-attached-artifacts.md
        if [ -f "${ATTACH_SCRIPT}" ]; then
          echo "📦 Collecting and publishing scan artifacts to ${REPO}@codemender/artifacts/${FIND_SUBDIR}..."
          python3 "${ATTACH_SCRIPT}" "${REPO}" "${FIND_SUBDIR}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "/tmp/cm-attached-artifacts.md" || true
        fi

        if [ "${CREATE_ISSUES:-true}" != "false" ]; then
          echo "📋 Step 1/3: Creating/updating GitHub tracking issues from deep scan findings..."
          CREATE_ISSUES_SCRIPT="./worker/create_issues.py"
          if [ ! -f "${CREATE_ISSUES_SCRIPT}" ] && [ -f "/create_issues.py" ]; then
            CREATE_ISSUES_SCRIPT="/create_issues.py"
          fi
          python3 "${CREATE_ISSUES_SCRIPT}" || echo "ℹ️ Issue creation encountered non-fatal error."
          ISSUES_ALREADY_CREATED="true"
        fi
      fi

      if [ -f "${ARTIFACTS_DIR}/findings.json" ]; then
        cp "${ARTIFACTS_DIR}/findings.json" /tmp/cm-baseline-findings.json 2>/dev/null || true
      fi

      if [ -n "${VULN_ID:-}" ] && [ "${VULN_ID}" != "none" ]; then
        ALL_TARGET_IDS="${VULN_ID}"
      elif [ -f "/tmp/cm-baseline-findings.json" ]; then
        ALL_TARGET_IDS=$(python3 - << 'PYEOF' 2>/dev/null || true
import json, os, re

def clean_file_path(path):
    p = str(path or "").strip()
    for prefix in ("/workspace/repo/", "/workspace/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    p = re.sub(r"^\.?/+", "", p)
    return p

try:
    data = json.load(open("/tmp/cm-baseline-findings.json", "r", encoding="utf-8"))
    items = data if isinstance(data, list) else data.get("findings", [])
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    candidates = []
    for item in items:
        status_val = str(item.get("Status") or item.get("status") or "OPEN").strip().upper()
        if status_val in ("DISMISSED", "FALSE_POSITIVE", "REJECTED", "IGNORED"):
            continue
        fid = str(item.get("FindingID") or item.get("id") or item.get("finding_id") or "").strip()[:8]
        if not fid:
            continue
        raw_file = clean_file_path(item.get("FilePath") or item.get("file_path") or item.get("file") or item.get("path") or "")
        if raw_file.startswith(("worker/", "scripts/", ".github/")) or raw_file == ".cmignore":
            continue
        sev = str(item.get("Severity") or item.get("severity") or "HIGH").strip().upper()
        sev = re.sub(r"^[🔴🟠🟡🟢⚪ℹ️]\s*", "", sev).strip()
        candidates.append((sev_rank.get(sev, 2), fid))
    candidates.sort(key=lambda x: x[0])
    max_items = int(os.environ.get("MAX_ALL_FINDINGS", "5"))
    seen = []
    for _, fid in candidates:
        if fid not in seen:
            seen.append(fid)
        if len(seen) >= max_items:
            break
    print(" ".join(seen))
except Exception:
    pass
PYEOF
)
      else
        ALL_TARGET_IDS=""
      fi

      if [ -n "${ALL_TARGET_IDS}" ]; then
        echo "🔄 Executing Verify -> Fix -> PR pipeline for findings: ${ALL_TARGET_IDS}"
        export MODEL="${REMEDIATION_MODEL}"
        export VERTEX_AI_MODEL="${REMEDIATION_MODEL}"
        build_model_flags "verify" "${REMEDIATION_MODEL}"
        VERIFY_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")
        build_model_flags "fix" "${REMEDIATION_MODEL}"
        FIX_MODEL_FLAG=("${MODEL_CLI_FLAGS[@]+"${MODEL_CLI_FLAGS[@]}"}")

        VERIFY_EXTRA_FLAGS=()
        if [ "${SKIP_EXPLOIT_VERIFICATION:-false}" = "true" ] || [ "${SKIP_EXPLOIT:-false}" = "true" ]; then
          VERIFY_EXTRA_FLAGS+=(--skip-exploit-verification)
        fi

        RESOLVE_SCRIPT="./worker/resolve_finding.py"
        if [ ! -f "${RESOLVE_SCRIPT}" ] && [ -f "/resolve_finding.py" ]; then
          RESOLVE_SCRIPT="/resolve_finding.py"
        fi

        for FID in ${ALL_TARGET_IDS}; do
          echo "================================================================="
          echo "🔬 Step 2/3 [Verify]: Verifying finding ${FID}..."
          echo "================================================================="
          rm -rf "${ARTIFACTS_DIR}/exploit" "${ARTIFACTS_DIR}/postfix-verify"
          git checkout -f "${REF}" 2>/dev/null || true
          git clean -fd -e .cmignore -e .cm_project -e .codemender 2>/dev/null || true
          ensure_cmignore
          ensure_git_excludes
          if [ -f "/tmp/cm-baseline-findings.json" ]; then
            cp /tmp/cm-baseline-findings.json "${ARTIFACTS_DIR}/findings.json" 2>/dev/null || true
          fi

          RESOLVED_ID=$(python3 "${RESOLVE_SCRIPT}" "${FID}" "" "${REPO:-}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" | tail -n1 || echo "${FID}")
          CM_TARGET_ID="${FID}"
          if [ -n "${RESOLVED_ID}" ] && [ "${RESOLVED_ID}" != "${FID}" ]; then
            CM_TARGET_ID="${RESOLVED_ID}"
          fi

          VERIFY_STATUS="success"
          run_cm_guarded "${CM_VERIFY_HARD_TIMEOUT_SEC:-1320}" "${ARTIFACTS_DIR}/cm-verify.log" verify \
            --duration "${CM_VERIFY_SOFT_DURATION:-20m}" \
            --skip-toolchain-check \
            ${ALL_CTX_FLAGS[@]+"${ALL_CTX_FLAGS[@]}"} \
            ${VERIFY_EXTRA_FLAGS[@]+"${VERIFY_EXTRA_FLAGS[@]}"} \
            ${VERIFY_MODEL_FLAG[@]+"${VERIFY_MODEL_FLAG[@]}"} \
            "${CM_TARGET_ID}"
          if [ "${CM_LAST_EXIT}" -ne 0 ]; then
            VERIFY_STATUS="failed"
            echo "⚠️ cm verify for ${FID} exited with status ${CM_LAST_EXIT}."
          fi
          cp "${ARTIFACTS_DIR}/cm-verify.log" "${ARTIFACTS_DIR}/cm-verify-${FID}.log" 2>/dev/null || true

          post_verify_comment_and_artifacts "${FID}" "" "${VERIFY_STATUS}"

          echo "================================================================="
          echo "🛠️ Step 3/3 [Fix & PR]: Synthesizing remediation patch for ${FID}..."
          echo "================================================================="
          find "${WORKSPACE_DIR}" -maxdepth 3 -name ".exploit" 2>/dev/null | xargs rm -rf 2>/dev/null || true
          git checkout -f "${REF}" 2>/dev/null || true
          git clean -fd -e .cmignore -e .cm_project -e .codemender 2>/dev/null || true
          ensure_cmignore
          ensure_git_excludes
          if [ -f "/tmp/cm-baseline-findings.json" ]; then
            cp /tmp/cm-baseline-findings.json "${ARTIFACTS_DIR}/findings.json" 2>/dev/null || true
          fi

          VERIFY_FIX_SCRIPT="./worker/verify_fix.py"
          if [ ! -f "${VERIFY_FIX_SCRIPT}" ] && [ -f "/verify_fix.py" ]; then
            VERIFY_FIX_SCRIPT="/verify_fix.py"
          fi
          rm -f "${ARTIFACTS_DIR}/fix-verification.json" "${ARTIFACTS_DIR}/fix-verify-baseline-exploit.log" "${ARTIFACTS_DIR}/fix-verify-patched-exploit.log" "${ARTIFACTS_DIR}/cm-verify-postfix.log" "${ARTIFACTS_DIR}/postfix-verify-findings.json"
          rm -rf "${ARTIFACTS_DIR}/postfix-verify"
          ALL_FIX_EXTRA_FLAGS=()
          ALL_FIX_CTX=""
          if [ -n "${CM_RUNTIME_CONTEXT_FILE:-}" ] && [ -s "${CM_RUNTIME_CONTEXT_FILE}" ]; then
            ALL_FIX_CTX="$(cat "${CM_RUNTIME_CONTEXT_FILE}")"
          fi
          if [ -f "${VERIFY_FIX_SCRIPT}" ]; then
            python3 "${VERIFY_FIX_SCRIPT}" hydrate "${FID}" "${REPO:-}" "${REF:-main}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "" || true
            if [ -f "${WORKSPACE_DIR}/.exploit/exploit.sh" ]; then
              if run_cm_clean fix --help 2>&1 | grep -q -- '--no-reset'; then
                ALL_FIX_EXTRA_FLAGS+=(--no-reset)
              fi
              ALL_FIX_CTX="${ALL_FIX_CTX:+$ALL_FIX_CTX }A standalone regression verification script is available at .exploit/exploit.sh (with notes in .exploit/REPORT.md). Run it before and after editing to confirm your patch resolves the issue without breaking compilation or tests."
            fi
          fi
          if [ -n "${ALL_FIX_CTX}" ] && run_cm_clean fix --help 2>&1 | grep -q -- '--context'; then
            ALL_FIX_EXTRA_FLAGS+=(--context "${ALL_FIX_CTX}")
          fi

          run_cm_guarded "${CM_FIX_HARD_TIMEOUT_SEC:-1620}" "${ARTIFACTS_DIR}/cm-fix.log" fix \
            --duration "${CM_FIX_SOFT_DURATION:-25m}" \
            ${ALL_FIX_EXTRA_FLAGS[@]+"${ALL_FIX_EXTRA_FLAGS[@]}"} \
            ${FIX_MODEL_FLAG[@]+"${FIX_MODEL_FLAG[@]}"} \
            "${CM_TARGET_ID}"
          cp "${ARTIFACTS_DIR}/cm-fix.log" "${ARTIFACTS_DIR}/cm-fix-${FID}.log" 2>/dev/null || true

          author_fix_pr_for_finding "${FID}" "${CM_TARGET_ID}"

          # Return working copy cleanly to target ref before next finding
          git checkout -f "${REF}" 2>/dev/null || true
          git clean -fd -e .cmignore -e .cm_project -e .codemender 2>/dev/null || true
          ensure_cmignore
          ensure_git_excludes
        done

        if [ -f "/tmp/cm-baseline-findings.json" ]; then
          cp /tmp/cm-baseline-findings.json "${ARTIFACTS_DIR}/findings.json" 2>/dev/null || true
        fi
      else
        echo "ℹ️ No application findings discovered for verify -> fix pipeline."
      fi
    fi
    ;;

  cleanup|reset)
    echo "🧹 Executing Cloud Run Cleanup for repository: ${REPO}..."
    if [ -n "${GITHUB_TOKEN:-}" ]; then
      export GH_TOKEN="${GITHUB_TOKEN}"
      
      echo "🧹 1. Closing and removing open Pull Requests..."
      PRS=$(gh pr list --repo "${REPO}" --state open --json number --jq '.[].number' 2>/dev/null || true)
      for pr in $PRS; do
        echo "Closing PR #${pr}..."
        gh pr close "$pr" --repo "${REPO}" --delete-branch 2>/dev/null || gh pr close "$pr" --repo "${REPO}" || true
      done

      echo "🧹 2. Deleting stale codemender/fix-* branches..."
      BRANCHES=$(gh api "repos/${REPO}/branches" --jq '.[].name | select(startswith("codemender/"))' 2>/dev/null || true)
      for branch in $BRANCHES; do
        echo "Deleting branch ${branch}..."
        gh api -X DELETE "repos/${REPO}/git/refs/heads/${branch}" 2>/dev/null || true
      done

      echo "🧹 3. Deleting or closing all Issues..."
      ISSUES=$(gh issue list --repo "${REPO}" --state all --limit 100 --json number --jq '.[].number' 2>/dev/null || true)
      for issue in $ISSUES; do
        echo "Removing Issue #${issue}..."
        gh issue delete "$issue" --repo "${REPO}" --yes 2>/dev/null || gh issue close "$issue" --repo "${REPO}" || true
      done
      
      echo "✅ Repository cleanup finished successfully."
    else
      echo "⚠️ Error: GITHUB_TOKEN not available in Secret Manager."
      exit 1
    fi
    ;;

  *)
    echo "Executing generic command: ${COMMAND}"
    bash -c "${COMMAND}" || true
    ;;
esac

# Copy CodeMender session logs to artifacts before publishing/attaching
if [ -d /root/.codemender/logs ]; then
  mkdir -p "${ARTIFACTS_DIR}/cm-session-logs"
  cp -r /root/.codemender/logs/* "${ARTIFACTS_DIR}/cm-session-logs/" 2>/dev/null || true
fi

# Automatically create individual GitHub Issues for discovered vulnerabilities (skipped when running as a parallel scan shard; Stage 3 consolidate-scan publishes atomically)
if [ -z "${SCAN_SHARD_ID:-}" ] && [ "${ISSUES_ALREADY_CREATED}" != "true" ] && [ "${NORMALIZED_CMD}" != "verify" ] && [ "${NORMALIZED_CMD}" != "fix" ] && [ "${NORMALIZED_CMD}" != "batch-fix" ] && [ "${NORMALIZED_CMD}" != "hunt" ] && ([ -f "${ARTIFACTS_DIR}/findings.json" ] || [ -f "${ARTIFACTS_DIR}/cm-find.log" ]) && [ -n "${GITHUB_TOKEN:-}" ]; then
  export GH_TOKEN="${GITHUB_TOKEN}"
  export MODEL="${SCAN_MODEL}"
  export VERTEX_AI_MODEL="${SCAN_MODEL}"
  ATTACH_SCRIPT="./worker/attach_artifacts.py"
  if [ ! -f "${ATTACH_SCRIPT}" ] && [ -f "/attach_artifacts.py" ]; then
    ATTACH_SCRIPT="/attach_artifacts.py"
  fi
  FIND_SUBDIR="find/${REF}"
  if [ -n "${TARGET_PATH:-}" ] && [ "${TARGET_PATH}" != "." ]; then
    TARGET_SLUG=$(echo "${TARGET_PATH}" | tr '/' '_')
    FIND_SUBDIR="${FIND_SUBDIR}/${TARGET_SLUG}"
  fi
  rm -f /tmp/cm-attached-artifacts.md
  if [ -f "${ATTACH_SCRIPT}" ]; then
    echo "📦 Collecting and publishing scan artifacts to ${REPO}@codemender/artifacts/${FIND_SUBDIR}..."
    python3 "${ATTACH_SCRIPT}" "${REPO}" "${FIND_SUBDIR}" "${WORKSPACE_DIR}" "${ARTIFACTS_DIR}" "/tmp/cm-attached-artifacts.md" || true
  fi

  if [ -z "${PR_NUMBER:-}" ] && [ "${SCAN_MODE:-}" != "diff" ] && [ "${CREATE_ISSUES:-true}" != "false" ]; then
    echo "📋 Parsing findings and managing individual GitHub tracking issues..."
    CREATE_ISSUES_SCRIPT="./worker/create_issues.py"
    if [ ! -f "${CREATE_ISSUES_SCRIPT}" ] && [ -f "/create_issues.py" ]; then
      CREATE_ISSUES_SCRIPT="/create_issues.py"
    fi
    python3 "${CREATE_ISSUES_SCRIPT}" || echo "ℹ️ Issue creation encountered non-fatal error."
  else
    echo "ℹ️ Skipping repository issue creation for PR diff scan (findings reported directly on PR #${PR_NUMBER:-diff})."
  fi
fi

# Automatically generate upstream .patch (and author Pull Request when AUTO_PR=true) if fix was executed
if [ "${NORMALIZED_CMD}" = "fix" ] && [ -n "${VULN_ID}" ] && [ "${VULN_ID}" != "none" ] && [ -n "${GITHUB_TOKEN:-}" ]; then
  author_fix_pr_for_finding "${VULN_ID}" "${FIX_CM_TARGET_ID:-${VULN_ID}}"
fi

# ==============================================================================
# 4. Upload Logs & Artifacts to Google Cloud Storage
# ==============================================================================
if [ -n "${ARTIFACTS_BUCKET}" ]; then
  GCS_DEST="gs://${ARTIFACTS_BUCKET}/${REPO}/${REF}"
  if [ -n "${SCAN_SHARD_ID:-}" ] && [ -n "${SCAN_RUN_ID:-}" ]; then
    GCS_DEST="gs://${ARTIFACTS_BUCKET}/${REPO}/scans/${SCAN_RUN_ID}/shards/${SCAN_SHARD_ID}"
  elif [ "${NORMALIZED_CMD}" = "verify" ] && [ -n "${VULN_ID:-}" ]; then
    GCS_DEST="${GCS_DEST}/verify/${ISSUE_NUMBER:+issue-${ISSUE_NUMBER}-}${VULN_ID}"
  elif [ "${NORMALIZED_CMD}" = "fix" ] && [ -n "${VULN_ID:-}" ]; then
    GCS_DEST="${GCS_DEST}/fix/${ISSUE_NUMBER:+issue-${ISSUE_NUMBER}-}${VULN_ID}"
  elif [ "${NORMALIZED_CMD}" = "batch-fix" ] && [ -n "${BATCH_GROUP_ID:-}" ]; then
    GCS_DEST="${GCS_DEST}/fix/batch-${BATCH_GROUP_ID}"
  elif [ "${NORMALIZED_CMD}" = "hunt" ] && [ -n "${VULN_ID:-}" ]; then
    GCS_DEST="${GCS_DEST}/hunt/${ISSUE_NUMBER:+issue-${ISSUE_NUMBER}-}${VULN_ID}"
  elif [ -n "${TARGET_PATH:-}" ] && [ "${TARGET_PATH}" != "." ]; then
    TARGET_SLUG=$(echo "${TARGET_PATH}" | tr '/' '_')
    GCS_DEST="${GCS_DEST}/${TARGET_SLUG}"
  fi
  sanitize_artifacts_before_gcs
  echo "📤 Syncing scan artifacts to GCS: ${GCS_DEST}..."
  gcloud storage cp -r "${ARTIFACTS_DIR}/*" "${GCS_DEST}/" || echo "⚠️ GCS sync encountered non-fatal error."
fi

echo "✅ CodeMender worker task finished successfully."

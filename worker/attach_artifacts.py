#!/usr/bin/env python3
"""
CodeMender Artifact Collector & GitHub Issue Attachment Helper

1. Collects all generated CodeMender artifacts into ARTIFACTS_DIR:
   - .exploit/* (exploit.sh, PLAN.md, LOG.md, REPORT.md, info.yaml, poc.*, etc.)
   - /root/.codemender/artifacts/* (session artifacts)
   - /root/.codemender/logs/* (session logs & JSONL traces)
   - /root/.codemender/reports/* (HTML/JSON/SARIF/MD reports)
   - cm-find.log, cm-verify.log, cm-fix.log, findings.json, codemender.sarif
2. Writes an index README.md inside ARTIFACTS_DIR and publishes the entire
   artifacts directory to the 'codemender/artifacts' branch of the target
   GitHub repository.
3. Generates a clean, single-hyperlink Markdown section pointing to the
   published artifacts directory to attach to GitHub Issues and Pull Requests
   without cluttering the page.
"""

import base64
import os
import re
import shutil
import subprocess
import sys
import zipfile


ARTIFACT_BRANCH = "codemender/artifacts"
MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB per-file safety limit for GitHub

# Credential / secret-bearing filenames and directories that must NEVER be
# collected, zipped, pushed to codemender/artifacts, or uploaded to GCS.
SENSITIVE_DIR_NAMES = frozenset({
    ".git",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".gcloud",
    ".m2",
})

SENSITIVE_DIR_PAIRS = (
    (".config", "gh"),
    (".config", "gcloud"),
)

SENSITIVE_FILE_NAMES = frozenset({
    ".gitconfig",
    ".git-credentials",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pypirc",
    ".pgpass",
    ".my.cnf",
    ".boto",
    "hosts.yml",
    "credentials",
    "credentials.json",
    "application_default_credentials.json",
    "adc.json",
    "service-account.json",
    "service_account.json",
    "settings.xml",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "known_hosts",
    "authorized_keys",
})

SENSITIVE_FILE_EXTS = frozenset({
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
})

SAFE_ENV_FILENAMES = frozenset({
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
})

SECRET_ENV_VARS = (
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OWNER_PAT",
    "BOT_PAT",
    "USER_PAT",
    "CM_API_KEY",
    "CODEMENDER_API_KEY",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)

_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})\b")
_GIT_HOST_URL_CRED_RE = re.compile(
    r"(https?://[^:@/\s\"']{1,64}:)([^@/\s\"']{8,})(@(?:github\.com|gitlab\.com|bitbucket\.org))"
)
_X_ACCESS_TOKEN_RE = re.compile(r"(x-access-token:)(?!\[REDACTED\])([^@/\s\"']{8,})(@)")
_BASIC_AUTH_RE = re.compile(r"(authorization:\s*basic\s+)([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
_GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_GCP_OAUTH_RE = re.compile(r"\bya29\.[0-9A-Za-z._-]{20,}\b")
_AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")

_GITHUB_TOKEN_BYTES_RE = re.compile(rb"(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})")
_X_ACCESS_TOKEN_BYTES_RE = re.compile(rb"x-access-token:(?!\[REDACTED\])[^@/\s\"']{8,}@")
_GCP_API_KEY_BYTES_RE = re.compile(rb"AIza[0-9A-Za-z_-]{35}")
_GCP_OAUTH_BYTES_RE = re.compile(rb"ya29\.[0-9A-Za-z._-]{20,}")
_AWS_ACCESS_KEY_BYTES_RE = re.compile(rb"AKIA[0-9A-Z]{16}")


def build_git_auth_env(token="", base_env=None):
    """
    Returns an environment dict configured with transient per-command Git HTTPS
    authentication for github.com via GIT_CONFIG_COUNT/KEY/VALUE (git >= 2.31),
    so credentials are never persisted to ~/.gitconfig or embedded in remote URLs.
    """
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    tok = (token or "").strip()
    if not tok:
        return env

    basic = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
    target_key = "http.https://github.com/.extraheader"
    target_val = f"AUTHORIZATION: basic {basic}"

    try:
        count = int(env.get("GIT_CONFIG_COUNT", "0"))
    except ValueError:
        count = 0

    for idx in range(max(0, count)):
        if env.get(f"GIT_CONFIG_KEY_{idx}", "").lower() == target_key:
            env[f"GIT_CONFIG_VALUE_{idx}"] = target_val
            return env

    env[f"GIT_CONFIG_KEY_{count}"] = target_key
    env[f"GIT_CONFIG_VALUE_{count}"] = target_val
    env["GIT_CONFIG_COUNT"] = str(count + 1)
    return env


def is_sensitive_artifact_path(rel_path):
    """
    Returns True if `rel_path` points to a credential file, home/root dotfile,
    or sensitive dot-directory that should never be published or archived.
    """
    norm = str(rel_path or "").replace("\\", "/").strip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    lower_parts = [p.lower() for p in parts]

    for comp in lower_parts[:-1]:
        if comp in SENSITIVE_DIR_NAMES:
            return True

    for i in range(len(lower_parts) - 1):
        if (lower_parts[i], lower_parts[i + 1]) in SENSITIVE_DIR_PAIRS:
            return True

    # Block any hidden dotfile or dot-directory inside a sandbox `home/` or `root/` folder
    # (e.g., `exploit/home/.gitconfig`, `home/.config/...`, `home/.bashrc`).
    for idx, comp in enumerate(lower_parts[:-1]):
        if comp in ("home", "root"):
            for sub in lower_parts[idx + 1:]:
                if sub.startswith("."):
                    return True

    base = lower_parts[-1]
    if base in SENSITIVE_FILE_NAMES:
        return True
    if (base == ".env" or base.startswith(".env.")) and base not in SAFE_ENV_FILENAMES:
        return True
    if base.startswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")):
        return True
    _, ext = os.path.splitext(base)
    if ext in SENSITIVE_FILE_EXTS:
        return True
    return False


def _collect_runtime_secrets(extra_secrets=None):
    secrets = []
    seen = set()

    def _add(val):
        s = (val or "").strip()
        if len(s) >= 12 and s not in seen:
            seen.add(s)
            secrets.append(s)

    for var in SECRET_ENV_VARS:
        val = os.environ.get(var, "").strip()
        if len(val) >= 12:
            _add(val)
            if var in ("GITHUB_TOKEN", "GH_TOKEN", "OWNER_PAT", "BOT_PAT", "USER_PAT"):
                _add(base64.b64encode(f"x-access-token:{val}".encode("utf-8")).decode("ascii"))
    for s in (extra_secrets or ()):
        _add(s)
    # Longest first so partial substrings don't mask longer encoded forms
    secrets.sort(key=len, reverse=True)
    return secrets


def _redact_basic_auth_match(match, runtime_secrets):
    prefix, b64_val = match.group(1), match.group(2)
    try:
        decoded = base64.b64decode(b64_val).decode("utf-8", errors="ignore")
    except Exception:
        decoded = ""
    if (
        decoded.lower().startswith("x-access-token:")
        or _GITHUB_TOKEN_RE.search(decoded)
        or any(sec in decoded or sec == b64_val for sec in runtime_secrets)
    ):
        return f"{prefix}[REDACTED]"
    return match.group(0)


def redact_secrets_in_text(text, extra_secrets=None):
    """Redacts live runtime secrets and known cloud/VCS token patterns from text."""
    if not text:
        return text
    runtime_secrets = _collect_runtime_secrets(extra_secrets)
    out = text
    for sec in runtime_secrets:
        if sec in out:
            out = out.replace(sec, "[REDACTED_SECRET]")
    out = _GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", out)
    out = _X_ACCESS_TOKEN_RE.sub(r"\1[REDACTED]\3", out)
    out = _GIT_HOST_URL_CRED_RE.sub(r"\1[REDACTED]\3", out)
    out = _BASIC_AUTH_RE.sub(lambda m: _redact_basic_auth_match(m, runtime_secrets), out)
    out = _GCP_API_KEY_RE.sub("[REDACTED_GCP_API_KEY]", out)
    out = _GCP_OAUTH_RE.sub("[REDACTED_GCP_OAUTH_TOKEN]", out)
    out = _AWS_ACCESS_KEY_RE.sub("[REDACTED_AWS_KEY]", out)
    return out


def find_unredacted_secret_patterns(data_bytes, extra_secrets=None):
    """
    Fail-closed scanner over raw bytes; returns a list of matched secret category names
    (never the secret values themselves).
    """
    hits = []
    if not data_bytes:
        return hits
    for sec in _collect_runtime_secrets(extra_secrets):
        if sec.encode("utf-8", errors="ignore") in data_bytes:
            hits.append("runtime_env_secret")
            break
    if _GITHUB_TOKEN_BYTES_RE.search(data_bytes):
        hits.append("github_token")
    if _X_ACCESS_TOKEN_BYTES_RE.search(data_bytes):
        hits.append("git_x_access_token_url")
    if _GCP_API_KEY_BYTES_RE.search(data_bytes):
        hits.append("gcp_api_key")
    if _GCP_OAUTH_BYTES_RE.search(data_bytes):
        hits.append("gcp_oauth_token")
    if _AWS_ACCESS_KEY_BYTES_RE.search(data_bytes):
        hits.append("aws_access_key")
    return hits


def sanitize_artifacts_dir(artifacts_dir, extra_secrets=None):
    """
    Removes sensitive/credential files, redacts secret tokens from text artifacts
    in place, and fail-closed quarantines (deletes) any file whose raw bytes still
    contain an unredacted secret (for example, inside a binary file).
    Returns a summary dict: {"removed_sensitive": int, "redacted_files": int, "quarantined_files": int}.
    """
    summary = {"removed_sensitive": 0, "redacted_files": 0, "quarantined_files": 0}
    if not artifacts_dir or not os.path.isdir(artifacts_dir):
        return summary

    for root, dirs, files in os.walk(artifacts_dir, topdown=True):
        rel_root = os.path.relpath(root, artifacts_dir)
        rel_root = "" if rel_root == "." else rel_root.replace("\\", "/")

        # Prune sensitive directories outright
        kept_dirs = []
        for d in dirs:
            d_rel = f"{rel_root}/{d}" if rel_root else d
            if is_sensitive_artifact_path(f"{d_rel}/placeholder"):
                try:
                    shutil.rmtree(os.path.join(root, d), ignore_errors=True)
                    summary["removed_sensitive"] += 1
                    print(f"🔒 Removed sensitive artifact directory: {d_rel}", file=sys.stderr)
                except Exception:
                    pass
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in files:
            abs_p = os.path.join(root, fname)
            rel_p = f"{rel_root}/{fname}" if rel_root else fname

            if is_sensitive_artifact_path(rel_p):
                try:
                    os.remove(abs_p)
                    summary["removed_sensitive"] += 1
                    print(f"🔒 Removed sensitive artifact file: {rel_p}", file=sys.stderr)
                except Exception:
                    pass
                continue

            if fname.lower().endswith(".zip") or zipfile.is_zipfile(abs_p):
                # Inspect existing zip archives fail-closed; remove any containing sensitive paths/secrets
                bad_zip = False
                try:
                    with zipfile.ZipFile(abs_p, "r") as zf:
                        for entry in zf.namelist():
                            if is_sensitive_artifact_path(entry):
                                bad_zip = True
                                break
                            info = zf.getinfo(entry)
                            if not info.is_dir():
                                if info.file_size > MAX_FILE_BYTES:
                                    bad_zip = True
                                    break
                                if find_unredacted_secret_patterns(zf.read(entry), extra_secrets):
                                    bad_zip = True
                                    break
                except Exception:
                    bad_zip = True
                if bad_zip:
                    try:
                        os.remove(abs_p)
                        summary["quarantined_files"] += 1
                        print(f"🔒 Quarantined zip archive containing sensitive content: {rel_p}", file=sys.stderr)
                    except Exception:
                        pass
                continue

            try:
                sz = os.path.getsize(abs_p)
                if sz == 0 or sz > MAX_FILE_BYTES:
                    continue
                with open(abs_p, "rb") as f:
                    raw = f.read()
            except Exception:
                continue

            is_binary = b"\x00" in raw[:8192]
            if not is_binary:
                text = raw.decode("utf-8", errors="replace")
                redacted = redact_secrets_in_text(text, extra_secrets)
                if redacted != text:
                    try:
                        with open(abs_p, "w", encoding="utf-8") as f:
                            f.write(redacted)
                        raw = redacted.encode("utf-8")
                        summary["redacted_files"] += 1
                        print(f"🔒 Redacted secret pattern(s) in artifact: {rel_p}", file=sys.stderr)
                    except Exception:
                        pass

            # Fail-closed verification on remaining raw bytes
            hits = find_unredacted_secret_patterns(raw, extra_secrets)
            if hits:
                try:
                    os.remove(abs_p)
                    summary["quarantined_files"] += 1
                    print(
                        f"🔒 Quarantined artifact containing unredacted secret ({', '.join(hits)}): {rel_p}",
                        file=sys.stderr,
                    )
                except Exception:
                    pass

    # Clean up any empty directories left after removals
    for root, dirs, files in os.walk(artifacts_dir, topdown=False):
        if root == artifacts_dir:
            continue
        try:
            if not os.listdir(root):
                os.rmdir(root)
        except Exception:
            pass

    return summary


def format_size(num_bytes):
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    else:
        return f"{num_bytes / (1024 * 1024):.1f} MB"


def categorize_artifact(rel_path):
    lower = rel_path.lower()
    base = os.path.basename(lower)
    if base.endswith(".patch"):
        return "🩹 Upstream Maintainer Patch (.patch)"
    if base.endswith(".diff"):
        return "🩹 Squashed Unified Diff (.diff)"
    if base == "apply_patch.md":
        return "📖 Maintainer Patch Application Guide"
    if base == "batch-fix-results.json":
        return "🧪 Batch Remediation Results (JSON)"
    if base.endswith(".zip"):
        return "📦 Complete Zip Archive (Artifacts + SARIF)"
    if base == "issue-sarif.json":
        return "🛡️ Issue SARIF Details (2.1.0)"
    if base == "issue-finding.json":
        return "🗂️ Issue Finding Details (JSON)"
    if base == "exploit.sh" or (lower.startswith("exploit/") and base.endswith((".sh", ".py", ".js"))):
        return "🧪 Exploit / PoC Script"
    if base == "plan.md":
        return "📋 Verification / Exploit Plan"
    if base == "log.md":
        return "📝 Agent Action Log"
    if base == "report.md":
        return "🔬 Verification Report"
    if base in ("info.yaml", "info.yml"):
        return "⚙️ Exploit Metadata"
    if lower.startswith("exploit/") or lower.startswith("cm-agent-artifacts/"):
        return "🧰 Sandbox Artifact"
    if base == "fix-verification.json":
        return "🧪 Fix Verification Summary (JSON)"
    if base.startswith("fix-verify-"):
        return "🧪 Exploit Replay Verification Log"
    if base == "cm-verify-postfix.log":
        return "🧪 Post-Fix Adversarial Verify Log"
    if lower.startswith("postfix-verify/"):
        return "🔬 Post-Fix Verification Artifact"
    if base.startswith("cm-verify"):
        return "🖥️ Verify Execution Log"
    if base.startswith("cm-fix"):
        return "🛠️ Fix Execution Log"
    if base.startswith("cm-find"):
        return "🔍 Find Execution Log"
    if base.startswith("hunt-") or base.endswith(".yaral"):
        return "🕵️‍♂️ Forensic Hunt Artifact"
    if base == "findings-report.md":
        return "📊 Findings Report (Markdown)"
    if base == "findings.json":
        return "🗂️ Structured Findings (JSON)"
    if base == "codemender.sarif":
        return "🛡️ SARIF Report"
    if base == "report.html":
        return "🌐 Interactive HTML Report"
    if "cm-session-logs" in lower:
        return "📜 LLM Session Trace"
    return "📄 Artifact"


def collect_all_artifacts(workspace_dir="/workspace/repo", artifacts_dir="/workspace/artifacts"):
    """Copies .exploit/, /root/.codemender/artifacts/, and /root/.codemender/logs/ into artifacts_dir."""
    os.makedirs(artifacts_dir, exist_ok=True)
    exploit_dest = os.path.join(artifacts_dir, "exploit")

    # 1. Search workspace_dir for any .exploit directories created before/after reset
    if workspace_dir and os.path.isdir(workspace_dir):
        for root, dirs, _ in os.walk(workspace_dir):
            if ".git" in dirs:
                dirs.remove(".git")
            if "node_modules" in dirs:
                dirs.remove("node_modules")
            if ".codemender" in dirs:
                dirs.remove(".codemender")
            if ".exploit" in dirs:
                src_exploit = os.path.join(root, ".exploit")
                os.makedirs(exploit_dest, exist_ok=True)
                for sub_root, sub_dirs, sub_files in os.walk(src_exploit):
                    rel_sub = os.path.relpath(sub_root, src_exploit)
                    rel_sub = "" if rel_sub == "." else rel_sub.replace("\\", "/")
                    sub_dirs[:] = [
                        d for d in sub_dirs
                        if not is_sensitive_artifact_path(
                            f"exploit/{rel_sub}/{d}/placeholder" if rel_sub else f"exploit/{d}/placeholder"
                        )
                    ]
                    for fname in sub_files:
                        rel_f = f"exploit/{rel_sub}/{fname}" if rel_sub else f"exploit/{fname}"
                        if is_sensitive_artifact_path(rel_f):
                            print(f"🔒 Skipped sensitive sandbox file: {rel_f}", file=sys.stderr)
                            continue
                        src_file = os.path.join(sub_root, fname)
                        dst_rel = f"{rel_sub}/{fname}" if rel_sub else fname
                        dst_file = os.path.join(exploit_dest, dst_rel)
                        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
                        try:
                            shutil.copy2(src_file, dst_file)
                        except Exception as e:
                            print(f"Notice copying {src_file}: {e}", file=sys.stderr)

    # 2. Copy /root/.codemender/artifacts/<session_id>/*
    cm_artifacts_root = "/root/.codemender/artifacts"
    if os.path.isdir(cm_artifacts_root):
        for entry in sorted(os.listdir(cm_artifacts_root)):
            session_path = os.path.join(cm_artifacts_root, entry)
            if os.path.isdir(session_path):
                os.makedirs(exploit_dest, exist_ok=True)
                for sub_root, sub_dirs, files in os.walk(session_path):
                    rel_sub = os.path.relpath(sub_root, session_path).replace("\\", "/")
                    rel_sub_clean = "" if rel_sub == "." else re.sub(r"^(\.?exploit/)+", "", rel_sub).strip("/")
                    sub_dirs[:] = [
                        d for d in sub_dirs
                        if not is_sensitive_artifact_path(
                            f"exploit/{rel_sub_clean}/{d}/placeholder" if rel_sub_clean else f"exploit/{d}/placeholder"
                        )
                    ]
                    for fname in files:
                        src_file = os.path.join(sub_root, fname)
                        rel = os.path.relpath(src_file, session_path).replace("\\", "/")
                        rel_clean = re.sub(r"^(\.?exploit/)+", "", rel)
                        if is_sensitive_artifact_path(f"exploit/{rel_clean}"):
                            print(f"🔒 Skipped sensitive session artifact: exploit/{rel_clean}", file=sys.stderr)
                            continue
                        dst_file = os.path.join(exploit_dest, rel_clean)
                        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
                        try:
                            shutil.copy2(src_file, dst_file)
                        except Exception as e:
                            print(f"Notice copying session artifact {src_file}: {e}", file=sys.stderr)

    # 3. Copy /root/.codemender/logs/*
    cm_logs_root = "/root/.codemender/logs"
    if os.path.isdir(cm_logs_root):
        logs_dest = os.path.join(artifacts_dir, "cm-session-logs")
        os.makedirs(logs_dest, exist_ok=True)
        for item in os.listdir(cm_logs_root):
            s = os.path.join(cm_logs_root, item)
            d = os.path.join(logs_dest, item)
            try:
                if os.path.isdir(s):
                    shutil.copytree(s, d, dirs_exist_ok=True)
                else:
                    shutil.copy2(s, d)
            except Exception as e:
                print(f"Notice copying log {s}: {e}", file=sys.stderr)

    # 4. Copy /root/.codemender/reports/report.html if present
    html_report = "/root/.codemender/reports/report.html"
    if os.path.isfile(html_report) and not os.path.isfile(os.path.join(artifacts_dir, "report.html")):
        try:
            shutil.copy2(html_report, os.path.join(artifacts_dir, "report.html"))
        except Exception:
            pass

    # 5. Sanitize & fail-closed scan all collected artifacts immediately
    sanitize_artifacts_dir(artifacts_dir)


def create_artifacts_zip(artifacts_dir, subdir):
    """
    Creates a complete .zip bundle inside `artifacts_dir` containing all CodeMender
    artifacts (exploit/*, logs, reports, session traces) and SARIF details.
    Returns the zip filename (or empty string if no files exist).
    """
    if not os.path.isdir(artifacts_dir):
        return ""

    for fname in os.listdir(artifacts_dir):
        if fname.lower().endswith(".zip") or fname == "README.md":
            try:
                os.remove(os.path.join(artifacts_dir, fname))
            except Exception:
                pass

    issue_num = os.environ.get("ISSUE_NUMBER", "").strip()
    vuln_id = os.environ.get("VULN_ID", "").strip()
    if issue_num and vuln_id:
        zip_name = f"codemender-issue-{issue_num}-{vuln_id}-artifacts.zip"
    elif vuln_id:
        zip_name = f"codemender-{vuln_id}-artifacts.zip"
    else:
        slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", subdir.strip("/")).strip("-") or "scan"
        zip_name = f"codemender-{slug}-artifacts.zip"

    sanitize_artifacts_dir(artifacts_dir)

    files_to_zip = []
    for root, _, files in os.walk(artifacts_dir):
        for fname in files:
            if fname.lower().endswith(".zip") or fname == "README.md":
                continue
            abs_p = os.path.join(root, fname)
            rel_p = os.path.relpath(abs_p, artifacts_dir).replace("\\", "/")
            if is_sensitive_artifact_path(rel_p):
                continue
            try:
                if os.path.getsize(abs_p) > 0:
                    files_to_zip.append((abs_p, rel_p))
            except Exception:
                pass

    if not files_to_zip:
        return ""

    zip_path = os.path.join(artifacts_dir, zip_name)
    try:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for abs_p, rel_p in sorted(files_to_zip, key=lambda x: x[1]):
                zf.write(abs_p, arcname=rel_p)
        return zip_name
    except Exception as e:
        print(f"⚠️ Notice creating zip archive {zip_path}: {e}", file=sys.stderr)
        return ""


def list_artifact_files(artifacts_dir):
    """Returns a sorted list of (rel_path, abs_path, size_bytes) for all files in artifacts_dir."""
    entries = []
    if not os.path.isdir(artifacts_dir):
        return entries

    for root, _, files in os.walk(artifacts_dir):
        for fname in files:
            if fname == "README.md":
                continue
            abs_p = os.path.join(root, fname)
            rel_p = os.path.relpath(abs_p, artifacts_dir).replace("\\", "/")
            try:
                sz = os.path.getsize(abs_p)
                if sz > 0:
                    entries.append((rel_p, abs_p, sz))
            except Exception:
                pass

    def sort_key(item):
        rel = item[0].lower()
        base = os.path.basename(rel)
        if base.endswith(".patch"):
            return (0, rel)
        if base == "apply_patch.md":
            return (1, rel)
        if base.endswith(".zip"):
            return (2, rel)
        if base == "report.html":
            return (3, rel)
        if base == "issue-sarif.json":
            return (4, rel)
        if base == "exploit.sh":
            return (5, rel)
        if base == "plan.md":
            return (6, rel)
        if base == "report.md":
            return (7, rel)
        if base == "log.md":
            return (8, rel)
        if base in ("info.yaml", "info.yml"):
            return (9, rel)
        if rel.startswith("exploit/"):
            return (10, rel)
        if base.startswith(("cm-verify", "cm-fix", "cm-find", "hunt-")):
            return (11, rel)
        if base in ("findings-report.md", "issue-finding.json", "findings.json", "codemender.sarif"):
            return (12, rel)
        if "cm-session-logs" in rel and not rel.endswith("-nosid.jsonl"):
            return (13, rel)
        return (14, rel)

    entries.sort(key=sort_key)
    return entries


def write_directory_readme(repo, subdir, artifacts_dir="/workspace/artifacts"):
    """Writes a helpful README.md inside the artifacts directory so browsing the GitHub folder shows 1-click links."""
    entries = list_artifact_files(artifacts_dir)
    if not entries:
        return

    subdir_clean = subdir.strip("/")
    patch_entries = [e for e in entries if e[0].lower().endswith(".patch")]
    guide_entries = [e for e in entries if os.path.basename(e[0]).lower() == "apply_patch.md"]
    zip_entries = [e for e in entries if e[0].lower().endswith(".zip")]
    html_entries = [e for e in entries if os.path.basename(e[0]).lower() == "report.html"]

    lines = [
        f"# 🛡️ CodeMender Run Artifacts (`{subdir_clean}`)",
        "",
    ]
    if patch_entries and repo:
        p_rel, _, p_sz = patch_entries[0]
        p_raw_url = f"https://github.com/{repo}/raw/{ARTIFACT_BRANCH}/{subdir_clean}/{p_rel}"
        p_blob_url = f"https://github.com/{repo}/blob/{ARTIFACT_BRANCH}/{subdir_clean}/{p_rel}"
        lines.append(f"- 🩹 **[⬇️ Download Upstream Maintainer Patch (`{p_rel}`, {format_size(p_sz)})]({p_raw_url})** ([📄 View Diff]({p_blob_url}))")
    if guide_entries and repo:
        g_rel, _, _ = guide_entries[0]
        g_blob_url = f"https://github.com/{repo}/blob/{ARTIFACT_BRANCH}/{subdir_clean}/{g_rel}"
        lines.append(f"- 📖 **[Upstream Maintainer Guide: How to Apply Patch (`{g_rel}`)]({g_blob_url})**")
    if zip_entries and repo:
        z_rel, _, z_sz = zip_entries[0]
        z_raw_url = f"https://github.com/{repo}/raw/{ARTIFACT_BRANCH}/{subdir_clean}/{z_rel}"
        lines.append(f"- 🗜️ **[⬇️ Download Complete Artifacts + SARIF Bundle (`{z_rel}`, {format_size(z_sz)})]({z_raw_url})**")
    if html_entries and repo:
        h_rel, _, h_sz = html_entries[0]
        h_raw_url = f"https://github.com/{repo}/raw/{ARTIFACT_BRANCH}/{subdir_clean}/{h_rel}"
        h_blob_url = f"https://github.com/{repo}/blob/{ARTIFACT_BRANCH}/{subdir_clean}/{h_rel}"
        lines.append(f"- 🌐 **[⬇️ Download Interactive HTML Security Report (`{h_rel}`, {format_size(h_sz)})]({h_raw_url})** ([📄 View Source]({h_blob_url}))")
    lines.extend([
        "",
        "## 📄 Artifact Index",
        "",
        "| Artifact File | Type | Size | Actions |",
        "| :--- | :--- | :--- | :--- |",
    ])

    for rel_p, _, sz in entries[:50]:
        cat = categorize_artifact(rel_p)
        sz_str = format_size(sz)
        blob_url = f"https://github.com/{repo}/blob/{ARTIFACT_BRANCH}/{subdir_clean}/{rel_p}"
        raw_url = f"https://github.com/{repo}/raw/{ARTIFACT_BRANCH}/{subdir_clean}/{rel_p}"
        links_md = f"[📄 View]({blob_url}) &bull; [⬇️ Raw]({raw_url})"
        lines.append(f"| `{rel_p}` | {cat} | `{sz_str}` | {links_md} |")

    readme_path = os.path.join(artifacts_dir, "README.md")
    try:
        with open(readme_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        pass


def publish_artifacts_to_branch(repo, artifacts_dir, subdir):
    """
    Commits and pushes the contents of artifacts_dir to the `codemender/artifacts`
    branch under `<subdir>/` in the target GitHub repository.
    Returns True if the push succeeded.
    """
    if not repo or not os.path.isdir(artifacts_dir):
        return False

    sanitize_artifacts_dir(artifacts_dir)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    remote_url = f"https://github.com/{repo}.git"
    git_env = build_git_auth_env(token)

    tmp_git_dir = "/tmp/cm-artifacts-publish"

    for attempt in range(1, 5):
        shutil.rmtree(tmp_git_dir, ignore_errors=True)
        os.makedirs(tmp_git_dir, exist_ok=True)
        try:
            clone_res = subprocess.run(
                ["git", "clone", "--depth=1", "--branch", ARTIFACT_BRANCH, remote_url, tmp_git_dir],
                capture_output=True,
                text=True,
                env=git_env,
            )
            if clone_res.returncode != 0:
                subprocess.run(["git", "init", tmp_git_dir], capture_output=True, check=True)
                subprocess.run(["git", "-C", tmp_git_dir, "remote", "add", "origin", remote_url], capture_output=True, check=True)
                subprocess.run(["git", "-C", tmp_git_dir, "checkout", "--orphan", ARTIFACT_BRANCH], capture_output=True, check=True)

            target_dest = os.path.join(tmp_git_dir, subdir.strip("/"))
            shutil.rmtree(target_dest, ignore_errors=True)
            os.makedirs(target_dest, exist_ok=True)

            copied_count = 0
            for root, _, files in os.walk(artifacts_dir):
                for fname in files:
                    src_path = os.path.join(root, fname)
                    rel_path = os.path.relpath(src_path, artifacts_dir)
                    if is_sensitive_artifact_path(rel_path):
                        continue
                    try:
                        if os.path.getsize(src_path) > MAX_FILE_BYTES:
                            continue
                        dst_path = os.path.join(target_dest, rel_path)
                        os.makedirs(os.path.dirname(dst_path), exist_ok=True)
                        shutil.copy2(src_path, dst_path)
                        copied_count += 1
                    except Exception:
                        pass

            if copied_count == 0:
                return False

            subprocess.run(["git", "-C", tmp_git_dir, "config", "user.name", "CodeMender AI [bot]"], capture_output=True)
            subprocess.run(["git", "-C", tmp_git_dir, "config", "user.email", "collinf@google.com"], capture_output=True)
            subprocess.run(["git", "-C", tmp_git_dir, "add", "-A"], capture_output=True, check=True)

            diff_res = subprocess.run(["git", "-C", tmp_git_dir, "diff", "--cached", "--quiet"], capture_output=True)
            if diff_res.returncode != 0:
                subprocess.run(
                    ["git", "-C", tmp_git_dir, "commit", "-s", "-m", f"chore(artifacts): store CodeMender artifacts for {subdir}"],
                    capture_output=True,
                    check=True,
                )
                push_cmd = ["git", "-C", tmp_git_dir, "push", "origin", f"HEAD:refs/heads/{ARTIFACT_BRANCH}"]
                if attempt == 4:
                    push_cmd.append("--force")
                push_res = subprocess.run(push_cmd, capture_output=True, text=True, env=git_env)
                if push_res.returncode != 0:
                    if attempt < 4:
                        continue
                    print(
                        f"⚠️ Notice pushing artifacts branch: {redact_secrets_in_text(push_res.stderr.strip())}",
                        file=sys.stderr,
                    )
                    return False

            print(f"✅ Published {copied_count} artifact file(s) to {repo}@{ARTIFACT_BRANCH}/{subdir}", file=sys.stderr)
            return True
        except Exception as e:
            if attempt == 4:
                print(
                    f"⚠️ Exception publishing artifacts branch: {redact_secrets_in_text(str(e))}",
                    file=sys.stderr,
                )
                return False
        finally:
            shutil.rmtree(tmp_git_dir, ignore_errors=True)
    return False


def build_artifacts_section(repo, subdir, artifacts_dir="/workspace/artifacts", published_to_gh=True):
    """
    Builds a concise single-hyperlink Markdown section pointing directly to the
    directory where all CodeMender artifacts, logs, SARIF reports, and bundles are stored.
    """
    entries = list_artifact_files(artifacts_dir)
    if not entries:
        return ""

    subdir_clean = subdir.strip("/")
    tree_url = f"https://github.com/{repo}/tree/{ARTIFACT_BRANCH}/{subdir_clean}"

    lines = [
        "### 📦 Attached CodeMender Artifacts",
        "",
    ]
    if published_to_gh and repo:
        lines.append(f"📂 **[Browse All CodeMender Artifacts (`{ARTIFACT_BRANCH}/{subdir_clean}`)]({tree_url})**")
    elif repo:
        lines.append(f"📂 **[Browse All CodeMender Artifacts]({tree_url})**")
    else:
        lines.append("📂 **Artifacts uploaded to GitHub Actions workflow artifacts.**")

    return "\n".join(lines)


def prepare_and_publish(repo, subdir, workspace_dir="/workspace/repo", artifacts_dir="/workspace/artifacts"):
    """Convenience entry point: collects all artifacts, builds .zip archive, writes directory README, pushes to codemender/artifacts, and returns the single-link Markdown block."""
    collect_all_artifacts(workspace_dir=workspace_dir, artifacts_dir=artifacts_dir)
    create_artifacts_zip(artifacts_dir=artifacts_dir, subdir=subdir)
    write_directory_paths = write_directory_readme(repo=repo, subdir=subdir, artifacts_dir=artifacts_dir)
    published = publish_artifacts_to_branch(repo=repo, artifacts_dir=artifacts_dir, subdir=subdir)
    return build_artifacts_section(repo=repo, subdir=subdir, artifacts_dir=artifacts_dir, published_to_gh=published)


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--sanitize-only":
        art_arg = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("ARTIFACTS_DIR", "/workspace/artifacts")
        sanitize_artifacts_dir(art_arg)
        sys.exit(0)

    # CLI usage: attach_artifacts.py <repo> <subdir> [workspace_dir] [artifacts_dir] [output_md_file]
    repo_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("REPO", "")
    subdir_arg = sys.argv[2] if len(sys.argv) > 2 else "find/main"
    ws_arg = sys.argv[3] if len(sys.argv) > 3 else "/workspace/repo"
    art_arg = sys.argv[4] if len(sys.argv) > 4 else os.environ.get("ARTIFACTS_DIR", "/workspace/artifacts")
    out_file = sys.argv[5] if len(sys.argv) > 5 else ""

    md = prepare_and_publish(repo_arg, subdir_arg, ws_arg, art_arg)
    if out_file:
        with open(out_file, "w", encoding="utf-8") as f:
            f.write(md)
    else:
        print(md)

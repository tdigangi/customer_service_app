#!/usr/bin/env python3
"""
CodeMender Dynamic Model Discovery & Sync Utility

Runs `cm models` against the configured CodeMender/Vertex AI project,
filters out allowlist-only and cyber models, publishes the canonical model
catalog to Google Cloud Storage (`_config/available-models.json`), and keeps
the GitHub Actions `codemender-manual.yml` dropdown options synchronized
across target repositories.
"""

import argparse
import base64
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

BEGIN_MARKER = "# BEGIN CODEMENDER_MODELS"
END_MARKER = "# END CODEMENDER_MODELS"
AUTO_OPTION = "default (auto)"
DEFAULT_PREFERRED_MODEL = "gemini-4-hydrogen"
# Models verified working on the target project even before Mendel adds them to `cm models`
PINNED_EXTRA_MODELS = ("gemini-4-hydrogen", "gemini-4-neon")
DEFAULT_SYNC_TARGETS = (
    "cloud-gtm/cm-gh-auto:templates/.github/workflows/codemender-manual.yml;"
    "cloud-gtm/codemender-actions-demo:.github/workflows/codemender-manual.yml"
)

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
MODEL_LINE_RE = re.compile(
    r"^\s*([a-zA-Z0-9][a-zA-Z0-9._-]*-[a-zA-Z0-9._-]+)\s*((?:\([^)]+\)\s*)*)$"
)
CMD_DEFAULT_RE = re.compile(
    r"^\s*cm\s+(find|fix|verify)\s+([a-zA-Z0-9][a-zA-Z0-9._-]+)\s*$"
)
SAFE_MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,80}$")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def parse_cm_models_output(raw_text: str) -> dict:
    """Parse `cm models` output and exclude allowlist-only / cyber models."""
    cleaned = strip_ansi(raw_text)
    models = []
    seen_ids = set()
    excluded = []
    seen_excluded = set()
    default_model = ""
    command_defaults = {}
    in_defaults_section = False

    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if line.lower().startswith("default model by command"):
            in_defaults_section = True
            continue

        if in_defaults_section:
            m_cmd = CMD_DEFAULT_RE.match(raw_line)
            if m_cmd:
                cmd_name = m_cmd.group(1).lower()
                cmd_model = m_cmd.group(2).strip()
                if "cyber" not in cmd_model.lower():
                    command_defaults[cmd_name] = cmd_model
            continue

        m = MODEL_LINE_RE.match(raw_line)
        if not m:
            continue

        model_id = m.group(1).strip()
        qualifiers = (m.group(2) or "").strip()
        qual_lower = qualifiers.lower()

        if not SAFE_MODEL_ID_RE.match(model_id):
            continue

        is_allowlist = ("allowlist only" in qual_lower) or ("cyber" in model_id.lower())
        is_find_fix_only = "find and fix only" in qual_lower
        is_default = "(default)" in qual_lower

        if is_allowlist:
            if model_id not in seen_excluded:
                excluded.append(model_id)
                seen_excluded.add(model_id)
            continue

        if model_id not in seen_ids:
            models.append(
                {
                    "id": model_id,
                    "default": is_default,
                    "find_fix_only": is_find_fix_only,
                }
            )
            seen_ids.add(model_id)
            if is_default and not default_model:
                default_model = model_id

    if not default_model and models:
        default_model = models[0]["id"]

    return {
        "default_model": default_model,
        "command_defaults": command_defaults,
        "models": models,
        "excluded_models": excluded,
    }


def merge_pinned_models(parsed: dict, pinned: tuple = PINNED_EXTRA_MODELS) -> dict:
    """Ensure verified pinned non-cyber models appear in the catalog without duplicates."""
    existing_ids = {m["id"] for m in parsed.get("models", [])}
    excluded_ids = set(parsed.get("excluded_models", []))
    additions = []
    for mid in pinned:
        mid = (mid or "").strip()
        if not mid or not SAFE_MODEL_ID_RE.match(mid) or "cyber" in mid.lower():
            continue
        if mid in existing_ids or mid in excluded_ids:
            continue
        additions.append({"id": mid, "default": False, "find_fix_only": False})
        existing_ids.add(mid)

    if additions:
        # Place newly pinned frontier models at the top of the list (right before older models)
        parsed = dict(parsed)
        parsed["models"] = additions + list(parsed.get("models", []))
    return parsed


def render_manual_workflow_yaml(
    yaml_text: str,
    model_ids: list,
    preferred_default: str = DEFAULT_PREFERRED_MODEL,
) -> tuple:
    """
    Replace the choice options between BEGIN_MARKER and END_MARKER in
    codemender-manual.yml and ensure the `default:` value remains valid.
    Returns (updated_text, changed_bool).
    """
    valid_ids = [m.strip() for m in model_ids if m and SAFE_MODEL_ID_RE.match(m.strip())]
    if not valid_ids:
        raise ValueError("Refusing to update workflow YAML with an empty model list.")

    # Preserve order and deduplicate
    deduped = []
    for mid in valid_ids:
        if mid not in deduped:
            deduped.append(mid)

    all_options = [AUTO_OPTION] + deduped

    pattern = re.compile(
        r"(?P<indent>[ \t]*)" + re.escape(BEGIN_MARKER) + r"\n"
        r".*?"
        r"[ \t]*" + re.escape(END_MARKER),
        re.DOTALL,
    )
    match = pattern.search(yaml_text)
    if not match:
        raise ValueError(
            f"Could not find {BEGIN_MARKER} ... {END_MARKER} markers in workflow YAML."
        )

    indent = match.group("indent")
    option_lines = [f"{indent}{BEGIN_MARKER}"]
    for opt in all_options:
        option_lines.append(f"{indent}- '{opt}'")
    option_lines.append(f"{indent}{END_MARKER}")
    replacement_block = "\n".join(option_lines)

    updated = yaml_text[: match.start()] + replacement_block + yaml_text[match.end() :]

    # Verify the `default:` line immediately following END_MARKER is still a valid option
    after_end_idx = match.start() + len(replacement_block)
    tail = updated[after_end_idx:]
    default_re = re.compile(r"^(\n[ \t]*default:[ \t]*)(['\"]?)([^'\"\n]+)\2", re.MULTILINE)
    m_def = default_re.match(tail)
    if m_def:
        current_default = m_def.group(3).strip()
        if current_default not in all_options:
            new_default = preferred_default if preferred_default in deduped else AUTO_OPTION
            updated = (
                updated[:after_end_idx]
                + f"{m_def.group(1)}'{new_default}'"
                + tail[m_def.end() :]
            )

    return updated, (updated != yaml_text)


def _scrubbed_cm_env() -> dict:
    env = os.environ.copy()
    for key in (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "OWNER_PAT",
        "BOT_PAT",
        "USER_PAT",
        "GIT_ASKPASS",
        "GIT_CREDENTIAL_HELPER",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ):
        env.pop(key, None)
    for key in list(env.keys()):
        if key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            env.pop(key, None)
    return env


def run_cm_models() -> tuple:
    """Execute `cm models` and `cm --version` in a credential-scrubbed environment."""
    cm_env = _scrubbed_cm_env()
    ver_res = subprocess.run(["cm", "--version"], capture_output=True, text=True, env=cm_env, timeout=30)
    cm_version = (ver_res.stdout or ver_res.stderr or "").strip().splitlines()
    version_str = cm_version[-1].strip() if cm_version else "unknown"

    res = subprocess.run(["cm", "models"], capture_output=True, text=True, env=cm_env, timeout=60)
    combined = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
    if res.returncode != 0:
        raise RuntimeError(f"`cm models` failed (exit {res.returncode}): {combined.strip()}")
    return res.stdout, version_str


def upload_catalog_to_gcs(catalog: dict, bucket: str, object_path: str = "_config/available-models.json") -> None:
    if not bucket:
        print("ℹ️ ARTIFACTS_BUCKET not set; skipping GCS catalog upload.")
        return

    gcs_uri = f"gs://{bucket}/{object_path}"
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(catalog, tmp, indent=2)
        tmp.write("\n")
        tmp_path = tmp.name

    try:
        cmd = [
            "gcloud",
            "storage",
            "cp",
            tmp_path,
            gcs_uri,
            "--content-type=application/json",
            "--cache-control=no-cache,max-age=60",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise RuntimeError(f"Failed uploading catalog to {gcs_uri}: {res.stderr.strip()}")
        print(f"✅ Published model catalog ({len(catalog['models'])} models) to {gcs_uri}")
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def parse_sync_targets(targets_spec: str) -> list:
    targets = []
    for entry in re.split(r"[;\s]+", (targets_spec or "").strip()):
        entry = entry.strip()
        if not entry:
            continue
        if ":" in entry:
            repo, file_path = entry.split(":", 1)
        else:
            repo = entry
            file_path = ".github/workflows/codemender-manual.yml"
        repo = repo.strip()
        file_path = file_path.strip().lstrip("/")
        if repo and file_path:
            targets.append((repo, file_path))
    return targets


def configure_git_auth(token: str) -> dict:
    """
    Returns an environment dict with transient per-command git HTTPS auth for
    github.com via GIT_CONFIG_COUNT/KEY/VALUE (never writes tokens to ~/.gitconfig).
    """
    env = os.environ.copy()
    env["GH_TOKEN"] = token
    env["GITHUB_TOKEN"] = token
    env["GIT_TERMINAL_PROMPT"] = "0"
    tok = (token or "").strip()
    if tok:
        basic = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
        target_key = "http.https://github.com/.extraheader"
        target_val = f"AUTHORIZATION: basic {basic}"
        try:
            count = int(env.get("GIT_CONFIG_COUNT", "0"))
        except ValueError:
            count = 0
        replaced = False
        for idx in range(max(0, count)):
            if env.get(f"GIT_CONFIG_KEY_{idx}", "").lower() == target_key:
                env[f"GIT_CONFIG_VALUE_{idx}"] = target_val
                replaced = True
                break
        if not replaced:
            env[f"GIT_CONFIG_KEY_{count}"] = target_key
            env[f"GIT_CONFIG_VALUE_{count}"] = target_val
            env["GIT_CONFIG_COUNT"] = str(count + 1)
    subprocess.run(["git", "config", "--global", "user.name", "CodeMender AI [bot]"], capture_output=True)
    subprocess.run(
        ["git", "config", "--global", "user.email", os.environ.get("GIT_USER_EMAIL", "collinf@google.com")],
        capture_output=True,
    )
    return env


def sync_github_workflow(
    repo: str,
    file_path: str,
    model_ids: list,
    catalog: dict,
    token: str,
    auto_merge: bool = True,
) -> bool:
    """
    Syncs the `codemender-manual.yml` dropdown options in `repo:file_path`.
    Returns True if a change was pushed/merged, False if already up to date.
    """
    env = configure_git_auth(token)

    repo_res = subprocess.run(
        ["gh", "api", f"repos/{repo}", "--jq", ".default_branch"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    if repo_res.returncode != 0:
        print(f"⚠️ Skipping {repo}: unable to inspect repository ({repo_res.stderr.strip()})", file=sys.stderr)
        return False
    default_branch = repo_res.stdout.strip() or "main"

    file_res = subprocess.run(
        ["gh", "api", f"repos/{repo}/contents/{file_path}?ref={default_branch}", "--jq", ".content"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    if file_res.returncode != 0 or not file_res.stdout.strip():
        print(
            f"⚠️ Skipping {repo}:{file_path}: unable to read file ({file_res.stderr.strip()})",
            file=sys.stderr,
        )
        return False

    try:
        current_yaml = base64.b64decode(file_res.stdout).decode("utf-8")
    except Exception as exc:
        print(f"⚠️ Skipping {repo}:{file_path}: failed decoding base64 content ({exc})", file=sys.stderr)
        return False

    try:
        updated_yaml, changed = render_manual_workflow_yaml(current_yaml, model_ids)
    except ValueError as exc:
        print(f"⚠️ Skipping {repo}:{file_path}: {exc}", file=sys.stderr)
        return False

    if not changed:
        print(f"✅ {repo}:{file_path} model dropdown is already up to date.")
        return False

    print(f"🔄 Model list changed — updating {repo}:{file_path} via PR...")
    tmp_dir = tempfile.mkdtemp(prefix="cm-model-sync-")
    branch_name = "chore/sync-codemender-models"
    try:
        clone_res = subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                default_branch,
                f"https://github.com/{repo}.git",
                tmp_dir,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        if clone_res.returncode != 0:
            print(f"⚠️ Failed cloning {repo}: {clone_res.stderr.strip()}", file=sys.stderr)
            return False

        target_abs = os.path.join(tmp_dir, file_path)
        with open(target_abs, "w", encoding="utf-8") as f:
            f.write(updated_yaml)

        subprocess.run(["git", "-C", tmp_dir, "checkout", "-B", branch_name], check=True, env=env)
        subprocess.run(["git", "-C", tmp_dir, "add", file_path], check=True, env=env)

        models_csv = ", ".join(model_ids)
        commit_msg = (
            "chore(models): sync available CodeMender models in manual workflow\n\n"
            f"Discovered via `cm models` ({catalog.get('cm_version', 'unknown')}) "
            f"excluding allowlist-only cyber models:\n{models_csv}"
        )
        subprocess.run(
            ["git", "-C", tmp_dir, "commit", "-s", "-m", commit_msg],
            check=True,
            env=env,
        )
        push_res = subprocess.run(
            ["git", "-C", tmp_dir, "push", "-u", "origin", branch_name, "--force"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        if push_res.returncode != 0:
            print(f"⚠️ Failed pushing {branch_name} to {repo}: {push_res.stderr.strip()}", file=sys.stderr)
            return False

        # Check for existing open PR on this branch
        pr_list = subprocess.run(
            [
                "gh",
                "pr",
                "list",
                "--repo",
                repo,
                "--head",
                branch_name,
                "--state",
                "open",
                "--json",
                "url,number",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        pr_url = ""
        if pr_list.returncode == 0 and pr_list.stdout.strip():
            try:
                prs = json.loads(pr_list.stdout)
                if prs:
                    pr_url = prs[0].get("url", "")
            except Exception:
                pass

        models_bullets = "\n".join([f"- `{m}`" for m in model_ids])
        excluded_bullets = "\n".join([f"- `{m}`" for m in catalog.get("excluded_models", [])])
        pr_body = (
            "### 🧠 Automated CodeMender Model Sync\n\n"
            f"Updated `{file_path}` with the latest public models discovered via `cm models` "
            f"(`{catalog.get('cm_version', 'unknown')}`).\n\n"
            f"#### Available Models\n{models_bullets}\n\n"
            + (
                f"#### Excluded (Allowlist-Only / Cyber)\n{excluded_bullets}\n"
                if excluded_bullets
                else ""
            )
        )

        if not pr_url:
            create_res = subprocess.run(
                [
                    "gh",
                    "pr",
                    "create",
                    "--repo",
                    repo,
                    "--base",
                    default_branch,
                    "--head",
                    branch_name,
                    "--title",
                    "chore(models): sync available CodeMender models",
                    "--body",
                    pr_body,
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            if create_res.returncode != 0:
                print(f"⚠️ Failed opening PR on {repo}: {create_res.stderr.strip()}", file=sys.stderr)
                return False
            pr_url = create_res.stdout.strip()
            print(f"📬 Opened PR on {repo}: {pr_url}")
        else:
            print(f"🔄 Updated existing PR on {repo}: {pr_url}")

        if auto_merge and pr_url:
            merge_res = subprocess.run(
                [
                    "gh",
                    "pr",
                    "merge",
                    pr_url,
                    "--repo",
                    repo,
                    "--admin",
                    "--squash",
                    "--delete-branch",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            if merge_res.returncode == 0:
                print(f"✅ Auto-merged model sync PR on {repo}: {pr_url}")
            else:
                print(
                    f"ℹ️ Could not auto-merge PR on {repo} (left open for review): {merge_res.stderr.strip()}"
                )
        return True
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync available CodeMender models to GCS and GitHub workflows.")
    parser.add_argument("--input-file", help="Read `cm models` output from a file instead of invoking `cm models`.")
    parser.add_argument("--output-json", help="Write parsed catalog JSON to a local path.")
    parser.add_argument("--update-local", action="append", default=[], help="Update local workflow YAML file(s) in-place.")
    parser.add_argument("--skip-gcs", action="store_true", help="Skip uploading catalog JSON to GCS.")
    parser.add_argument("--skip-github", action="store_true", help="Skip syncing GitHub workflow PRs.")
    parser.add_argument("--no-auto-merge", action="store_true", help="Leave GitHub sync PRs open instead of admin-merging.")
    args = parser.parse_args()

    if args.input_file:
        with open(args.input_file, "r", encoding="utf-8") as f:
            raw_output = f.read()
        cm_version = "from-file"
    else:
        raw_output, cm_version = run_cm_models()

    parsed = merge_pinned_models(parse_cm_models_output(raw_output))
    model_ids = [m["id"] for m in parsed["models"]]
    if not model_ids:
        print(f"❌ No public models parsed from `cm models` output:\n{raw_output}", file=sys.stderr)
        return 1

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    catalog = {
        "updated_at": now_iso,
        "cm_version": cm_version,
        "default_model": parsed["default_model"],
        "command_defaults": parsed["command_defaults"],
        "models": parsed["models"],
        "excluded_models": parsed["excluded_models"],
    }

    print(f"🧠 Discovered {len(model_ids)} public models: {', '.join(model_ids)}")
    if parsed["excluded_models"]:
        print(f"🚫 Excluded allowlist-only/cyber models: {', '.join(parsed['excluded_models'])}")

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(catalog, f, indent=2)
            f.write("\n")
        print(f"💾 Wrote local catalog JSON to {args.output_json}")

    for local_yaml in args.update_local:
        with open(local_yaml, "r", encoding="utf-8") as f:
            content = f.read()
        updated, changed = render_manual_workflow_yaml(content, model_ids)
        if changed:
            with open(local_yaml, "w", encoding="utf-8") as f:
                f.write(updated)
            print(f"✅ Updated local workflow file: {local_yaml}")
        else:
            print(f"✅ Local workflow file already up to date: {local_yaml}")

    if not args.skip_gcs:
        bucket = os.environ.get("ARTIFACTS_BUCKET", "codemender-artifacts-cm-gh-506516")
        upload_catalog_to_gcs(catalog, bucket)

    if not args.skip_github:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
        if not token:
            print("⚠️ GITHUB_TOKEN not set; skipping GitHub workflow sync.", file=sys.stderr)
        else:
            targets_spec = os.environ.get("SYNC_TARGET_REPOS", DEFAULT_SYNC_TARGETS)
            auto_merge = (
                not args.no_auto_merge
                and os.environ.get("SYNC_AUTO_MERGE", "true").lower() in ("true", "1", "yes")
            )
            for repo, file_path in parse_sync_targets(targets_spec):
                sync_github_workflow(repo, file_path, model_ids, catalog, token, auto_merge=auto_merge)

    return 0


if __name__ == "__main__":
    sys.exit(main())

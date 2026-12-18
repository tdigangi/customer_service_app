#!/usr/bin/env python3
"""
CodeMender Grouped Batch Remediation Executor (`worker/batch_fix.py`)

Executes one conflict-free group from `plan.json` inside a Cloud Run `codemender-worker`:
  - Phase 0 (on clean base): Hydrate immutable `exploit.sh` artifacts and run Layer A
    baseline replays for all findings in the group before any source edits occur.
  - Phase 1 (sequential loop): Run `cm fix --no-reset` per finding on one branch
    (`codemender/fix-batch-<group_id>`), creating one atomic upstream-safe commit per
    finding, detecting subsumed (0-diff) findings, rolling back/quarantining commits
    that cause new build errors or fail their exploit check, and honoring a 45-minute
    soft wall-clock budget so completed commits are never lost to Cloud Run timeout.
  - Phase 2 (final PR HEAD sweep): Replay ALL included findings' immutable `exploit.sh`
    against final `HEAD` (cross-regression check) and run Layer B adversarial `cm verify`
    on final `HEAD` for CRITICAL findings or findings without a reproducible `exploit.sh`.
  - Phase 3 (upstream patch series & PR): Export single-file mbox `.patch` (`git am`),
    squashed `.diff` (`git apply --check` / `patch -p1`), individual numbered `patches/`,
    and public-safe `APPLY_PATCH.md`, publish artifacts, push branch, open/update the
    grouped PR, and upload a compact group result JSON to GCS for the Actions rollup.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import create_pr
import verify_fix
try:
    import monorepo_profile
except ImportError:
    monorepo_profile = None

DEFAULT_TIME_BUDGET_SEC = 2700  # 45 min soft cap inside 60 min Cloud Run timeout


def ensure_git_excludes(workspace_dir):
    """Adds CodeMender local metadata files to .git/info/exclude so they are never staged or committed while remaining intact for `cm`."""
    exclude_path = os.path.join(workspace_dir, ".git", "info", "exclude")
    os.makedirs(os.path.dirname(exclude_path), exist_ok=True)
    existing = set()
    if os.path.isfile(exclude_path):
        try:
            with open(exclude_path, "r", encoding="utf-8") as ef:
                existing = {line.strip() for line in ef}
        except OSError:
            pass
    needed = [p for p in (".cm_project", ".cmignore", ".exploit", ".exploit/", ".codemender", ".codemender/") if p not in existing]
    if needed:
        with open(exclude_path, "a", encoding="utf-8") as ef:
            ef.write("\n" + "\n".join(needed) + "\n")


def compute_group_overall_verdict(finding_results):
    """Computes the overall group PR verdict from all included (committed/subsumed) findings."""
    included = [r for r in finding_results if r.get("included")]
    if not included:
        if finding_results and all(r.get("status") == "fix_error" for r in finding_results):
            return "error"
        return "no_changes"

    verdicts = [r.get("overall_verdict", "inconclusive") for r in included]
    if any(v == "needs_review" for v in verdicts):
        return "needs_review"
    if all(v == "verified" for v in verdicts):
        return "verified"
    if all(v == "skipped" for v in verdicts):
        return "skipped"
    if any(v in ("verified", "partial") for v in verdicts):
        return "partial"
    return "inconclusive"


def export_batch_patch_series(workspace_dir, base_sha, artifacts_dir, group_id):
    """
    Exports three complementary upstream artifacts for a multi-commit branch:
      1. `codemender-fix-batch-<group_id>.patch` (single-file mbox series for `git am --3way`)
      2. `codemender-fix-batch-<group_id>.diff`  (squashed unified diff for `git apply --check` / `patch -p1`)
      3. `patches/0001-*.patch`, ...             (individual numbered commits for selective cherry-pick)
    Returns dict of relative filenames created.
    """
    os.makedirs(artifacts_dir, exist_ok=True)
    mbox_name = f"codemender-fix-batch-{group_id}.patch"
    diff_name = f"codemender-fix-batch-{group_id}.diff"
    patches_dir = os.path.join(artifacts_dir, "patches")
    shutil.rmtree(patches_dir, ignore_errors=True)
    os.makedirs(patches_dir, exist_ok=True)

    mbox_path = os.path.join(artifacts_dir, mbox_name)
    diff_path = os.path.join(artifacts_dir, diff_name)

    res_mbox = subprocess.run(
        ["git", "-C", workspace_dir, "format-patch", f"{base_sha}..HEAD", "--binary", "--stdout"],
        capture_output=True,
    )
    has_mbox = res_mbox.returncode == 0 and bool(res_mbox.stdout)
    if has_mbox:
        with open(mbox_path, "wb") as mf:
            mf.write(res_mbox.stdout)

    res_diff = subprocess.run(
        ["git", "-C", workspace_dir, "diff", f"{base_sha}..HEAD", "--binary"],
        capture_output=True,
    )
    has_diff = res_diff.returncode == 0 and bool(res_diff.stdout)
    if has_diff:
        with open(diff_path, "wb") as df:
            df.write(res_diff.stdout)

    res_indiv = subprocess.run(
        ["git", "-C", workspace_dir, "format-patch", f"{base_sha}..HEAD", "--binary", "-o", patches_dir],
        capture_output=True,
        text=True,
    )
    individual_files = []
    if res_indiv.returncode == 0:
        individual_files = sorted(
            f for f in os.listdir(patches_dir) if f.endswith(".patch")
        )

    stat_res = subprocess.run(
        ["git", "-C", workspace_dir, "diff", "--stat", f"{base_sha}..HEAD"],
        capture_output=True,
        text=True,
    )
    diff_stat = stat_res.stdout.strip() if stat_res.returncode == 0 else ""

    return {
        "mbox_patch": mbox_name if has_mbox else "",
        "squashed_diff": diff_name if has_diff else "",
        "individual_patches": [f"patches/{f}" for f in individual_files],
        "diff_stat": diff_stat,
    }


def _short_status_label(status):
    return {
        "blocked": "Blocked (base exit 0 -> patched non-zero)",
        "still_vulnerable": "FAILED (exploit still succeeded)",
        "build_error": "FAILED (new compile/build error)",
        "baseline_not_reproduced": "Baseline not reproduced",
        "no_exploit": "Skipped (no exploit.sh)",
        "confirmed_fixed": "Confirmed Fixed (FIXED / DISMISSED)",
        "bypass_found": "FAILED (bypass found)",
        "refusal_inconclusive": "Inconclusive (safety policy refusal)",
        "inconclusive": "Inconclusive",
        "skipped": "Skipped",
    }.get(status, status or "N/A")


def build_batch_apply_patch_guide(group, finding_results, patch_exports, upstream_repo=""):
    """Generates a public-safe APPLY_PATCH.md for a multi-commit grouped remediation series."""
    group_id = group["group_id"]
    mbox = patch_exports.get("mbox_patch") or f"codemender-fix-batch-{group_id}.patch"
    diff_file = patch_exports.get("squashed_diff") or f"codemender-fix-batch-{group_id}.diff"
    indiv = patch_exports.get("individual_patches") or []
    diff_stat = patch_exports.get("diff_stat", "")
    included = [r for r in finding_results if r.get("included")]
    overall = compute_group_overall_verdict(finding_results)

    target_clone = (
        f"git clone https://github.com/{upstream_repo}.git\ncd {upstream_repo.split('/')[-1]}\n"
        if upstream_repo
        else "# From the root directory of your local repository clone:\n"
    )
    upstream_row = (
        f"| **Upstream Repository** | [`{upstream_repo}`](https://github.com/{upstream_repo}) |\n"
        if upstream_repo
        else ""
    )

    rows = []
    for r in included:
        cwe_md = create_pr.format_cwe_link(r.get("cwe", ""))
        la = _short_status_label((r.get("layer_a") or {}).get("status", "skipped"))
        lb = _short_status_label((r.get("layer_b") or {}).get("status", "skipped"))
        note = "Subsumed by earlier commit in series" if r.get("status") == "subsumed_verified" else (r.get("commit_subject") or r.get("title", ""))
        rows.append(
            f"| `{r['file']}` | **{r['severity']}** | {cwe_md} | {note} | {la} | {lb} |"
        )
    table_md = "\n".join(rows) if rows else "| — | — | — | — | — | — |"

    indiv_note = ""
    if indiv:
        indiv_list = "\n".join(f"- `{p}`" for p in indiv)
        indiv_note = (
            f"\n**Option C — Selective Individual Commit Patches (`patches/`):**\n"
            f"If you only want a subset of commits, individual numbered patches are included:\n{indiv_list}\n"
            f"```bash\ngit am --3way patches/0001-*.patch\n```\n"
            f"*(Note: if two commits edit adjacent lines in the same file, apply the full mbox `{mbox}` in order via Option A.)*\n"
        )

    diff_block = f"## Files Changed\n\n```text\n{diff_stat}\n```\n\n" if diff_stat else ""

    return f"""# Upstream Maintainer Guide: Applying Grouped Security Patch Series (`{group_id}`)

This patch series was generated and verified by **Google CodeMender** so it can be reviewed and applied directly to your repository without needing fork access.

| Attribute | Details |
| :--- | :--- |
| **Patch Series (Mbox)** | `{mbox}` (preserves {len(indiv) or len(included)} atomic commit(s)) |
| **Squashed Unified Diff** | `{diff_file}` (single diff for `git apply --check` / `patch -p1`) |
| **Component / Scope** | `{group.get('label', group_id)}` |
| **Findings Remediated** | **{len(included)}** |
| **Overall Verification** | **{overall.upper()}** |
{upstream_row}| **Generated By** | Google CodeMender |

---

## Remediated Findings & Verification Summary

| Target File | Severity | CWE | Summary / Commit | Layer A (PoC Replay) | Layer B (Adversarial Re-Verify) |
| :--- | :--- | :--- | :--- | :--- | :--- |
{table_md}

{diff_block}---

## Step-by-Step Instructions

### Option A — Apply as Atomic Git Commits *(Recommended)*

Because this series contains sequential commits that may touch adjacent lines in the same file, **`git am --3way`** replays each commit cleanly in dependency order:

```bash
{target_clone}git checkout -b fix/security-{group_id}
git am --3way {mbox}
```

### Option B — Dry-Run / Apply as a Single Working-Tree Diff (or Non-Git `patch`)

Use the squashed unified diff `{diff_file}` when running `git apply --check` or non-Git `patch` (avoids false hunk-context conflicts across sequential commits):

```bash
git apply --stat {diff_file}
git apply --check {diff_file}
git apply --3way {diff_file}

# Non-Git fallback:
patch -p1 < {diff_file}
```
{indiv_note}
### Post-Apply Checks

1. Review commits (`git log --stat origin/main..HEAD` or `git diff`).
2. Run your unit and integration test suites to confirm zero functional regressions.
3. Merge or open your upstream PR once checks pass.

---

### Troubleshooting Tips

- **Context drift against newer upstream `HEAD`:** If `git am --3way` pauses on a merge conflict, resolve markers (`git status`), run `git add <file>`, and continue with `git am --continue` (or cancel cleanly with `git am --abort`).
- **Subdirectory prefix (`-p2`):** If applying from inside a subfolder rather than the demo repo root, pass `-p2` (`git am -p2 --3way {mbox}` or `git apply -p2 --3way {diff_file}`).
"""


def build_batch_pr_title(group, included_results):
    count = len(included_results)
    label = group.get("label") or group.get("group_id")
    sev = group.get("highest_severity", "HIGH")
    noun = "vulnerability" if count == 1 else "vulnerabilities"
    return f"fix(security): remediate {count} {sev.lower()}/high {noun} in {label}" if sev == "CRITICAL" and any(r["severity"] == "HIGH" for r in included_results) else f"fix(security): remediate {count} {sev.lower()} {noun} in {label}"


def build_batch_pr_body(
    repo,
    ref,
    base_ref,
    group,
    finding_results,
    patch_exports,
    artifacts_bucket="",
    upstream_repo="",
    is_private=False,
    model_used="",
):
    group_id = group["group_id"]
    subdir = f"fix/batch-{group_id}"
    included = [r for r in finding_results if r.get("included")]
    excluded = [r for r in finding_results if not r.get("included")]
    overall = compute_group_overall_verdict(finding_results)

    closes_line = ", ".join(f"Closes #{r['issue_number']}" for r in included if r.get("issue_number"))
    parts = [
        "## CodeMender Grouped Security Remediation\n",
    ]
    if closes_line:
        parts.append(f"> **{closes_line}**\n")

    if overall == "needs_review":
        parts.append(
            "> [!WARNING]\n"
            "> **Automated Fix Verification Flagged an Issue:** One or more fixes in this grouped PR failed Layer A exploit replay, failed Layer B adversarial re-verification, or encountered a build error. This PR was opened as a **Draft** — please inspect the Verification Matrix below before merging.\n"
        )

    parts.extend([
        "| Attribute | Details |",
        "| :--- | :--- |",
        f"| **Group / Scope** | `{group.get('label', group_id)}` (`{group.get('branch')}`) |",
        f"| **Findings Remediated** | **{len(included)}** of **{len(finding_results)}** planned |",
        f"| **Highest Severity** | **{create_pr.format_severity(group.get('highest_severity', 'HIGH'))}** |",
        f"| **Overall Verification** | {create_pr._overall_verdict_badge(overall)} |",
        f"| **Target Base** | `{base_ref}` |",
        f"| **Model** | `{model_used or create_pr.detect_cm_model()}` |",
        "",
        "---",
        "",
        "### Verification & Security Testing Matrix",
        "",
        "| Issue | Finding | Severity | File | Commit / Status | Layer A (`exploit.sh`) | Layer B (`cm verify`) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])

    for r in included:
        la = r.get("layer_a") or {}
        lb = r.get("layer_b") or {}
        la_txt = _short_status_label(la.get("status", "skipped"))
        if la.get("patched_log_file") and repo:
            p_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{la['patched_log_file']}"
            la_txt = f"[{la_txt}]({p_url})"
        lb_txt = _short_status_label(lb.get("status", "skipped"))
        if lb.get("log_file") and repo:
            v_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{lb['log_file']}"
            lb_txt = f"[{lb_txt}]({v_url})"
        if lb.get("fallback"):
            lb_txt += f" *(fallback: `{lb['fallback']}`)*"

        commit_cell = (
            f"`{r.get('commit_sha', '')}` (subsumed)"
            if r.get("status") == "subsumed_verified"
            else f"`{r.get('commit_sha', '')}`"
        )
        parts.append(
            f"| #{r['issue_number']} | `{r['finding_id']}` | **{r['severity']}** | `{r['file']}` | {commit_cell} | {la_txt} | {lb_txt} |"
        )

    parts.extend([
        "",
        "- **PR Diff Security Scan (`cm find --diff`):** Runs automatically via `codemender-scan.yml` in **audit-only mode** on `codemender/fix-*` branches to check for newly introduced security regressions.",
        "",
    ])

    if excluded:
        parts.extend([
            "### Skipped / Quarantined Findings (Not Closed by This PR)",
            "",
            "| Issue | Finding | Severity | File | Reason |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for r in excluded:
            parts.append(
                f"| #{r['issue_number']} | `{r['finding_id']}` | **{r['severity']}** | `{r['file']}` | {r.get('reason') or r.get('status')} |"
            )
        parts.append("")

    diff_stat = patch_exports.get("diff_stat", "")
    if diff_stat:
        parts.extend([
            "---",
            "",
            "### Patch Summary",
            "",
            "```text",
            diff_stat,
            "```",
            "",
        ])

    # Upstream .patch / .diff / APPLY_PATCH.md section
    mbox = patch_exports.get("mbox_patch", "")
    diff_file = patch_exports.get("squashed_diff", "")
    if mbox or diff_file:
        links = []
        if mbox:
            links.append(
                f"**[Download `{mbox}`](https://github.com/{repo}/raw/codemender/artifacts/{subdir}/{mbox})** "
                f"([View](https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{mbox}))"
            )
        if diff_file:
            links.append(
                f"**[Download `{diff_file}`](https://github.com/{repo}/raw/codemender/artifacts/{subdir}/{diff_file})** "
                f"([View](https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{diff_file}))"
            )
        links.append(
            f"**[Download `APPLY_PATCH.md`](https://github.com/{repo}/raw/codemender/artifacts/{subdir}/APPLY_PATCH.md)** "
            f"([View](https://github.com/{repo}/blob/codemender/artifacts/{subdir}/APPLY_PATCH.md))"
        )

        private_note = ""
        if is_private:
            private_note = (
                f"\n> [!NOTE]\n"
                f"> **Private Fork Handoff:** Because `{repo}` is private, an upstream maintainer cannot open these links directly. "
                f"Download `{mbox}` (or the `.zip` archive in the artifacts folder) and `APPLY_PATCH.md` and send them directly (neither file contains private-repo URLs or internal model codenames).\n"
            )
        upstream_note = f"Target upstream repository: [`{upstream_repo}`](https://github.com/{upstream_repo}). " if upstream_repo else ""
        parts.extend([
            "---",
            "",
            "### Applying This Patch Series Upstream (`.patch` / `.diff`)",
            "",
            f"{upstream_note}All commits in this PR are exported as a clean upstream patch series:",
            private_note,
            "- " + " &bull; ".join(links),
            "",
            "```bash",
            f"# Recommended: replay all atomic commits in order via git am",
            f"git checkout -b fix/security-{group_id}",
            f"git am --3way {mbox}",
            "",
            f"# Or dry-run / apply as a single squashed diff:",
            f"git apply --check {diff_file}",
            f"git apply --3way {diff_file}",
            "```",
            "",
        ])

    if os.path.exists("/tmp/cm-attached-artifacts.md"):
        try:
            art_md = open("/tmp/cm-attached-artifacts.md", "r", encoding="utf-8", errors="ignore").read().strip()
            if art_md:
                parts.extend(["---", "", art_md, ""])
        except Exception:
            pass

    parts.extend([
        "---",
        "",
        "### Reviewer Checklist",
        "- [ ] Review each atomic commit in the PR and confirm changes preserve expected functionality.",
        "- [ ] Confirm CI/CD build, tests, and the audit-only CodeMender PR diff gate pass cleanly.",
        "- [ ] Approve and merge to close all linked tracking issues.",
        "",
        "*Automated grouped remediation generated and verified by CodeMender.*",
    ])
    return "\n".join(parts)


def load_plan(plan_uri):
    if plan_uri.startswith("gs://"):
        res = subprocess.run(["gcloud", "storage", "cat", plan_uri], capture_output=True, text=True, check=True)
        return json.loads(res.stdout)
    with open(plan_uri, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_finding_cm_id(vuln_id, issue_number, repo, workspace_dir, artifacts_dir):
    resolve_script = os.path.join(workspace_dir, "worker", "resolve_finding.py")
    if not os.path.isfile(resolve_script):
        resolve_script = "/resolve_finding.py" if os.path.isfile("/resolve_finding.py") else os.path.join(SCRIPT_DIR, "resolve_finding.py")
    if not os.path.isfile(resolve_script):
        return vuln_id
    res = subprocess.run(
        ["python3", resolve_script, str(vuln_id), str(issue_number or ""), repo or "", workspace_dir, artifacts_dir],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0 and res.stdout.strip():
        last_line = res.stdout.strip().splitlines()[-1].strip()
        if last_line:
            return last_line
    return vuln_id


def run_cm_fix_for_finding(cm_target_id, workspace_dir, log_path, model_flags, context_text="", has_exploit=False):
    flags = list(model_flags or [])
    extra = []
    run_env = verify_fix.scrubbed_subprocess_env(strip_cm_secrets=False)
    run_env.setdefault("CM_STALL_DETECTION", "on")
    help_res = subprocess.run(["cm", "fix", "--help"], capture_output=True, text=True, env=run_env)
    help_out = (help_res.stdout or "") + (help_res.stderr or "")
    if "--no-reset" in help_out:
        extra.append("--no-reset")
    if "--duration" in help_out:
        extra.extend(["--duration", os.environ.get("CM_FIX_SOFT_DURATION", "25m")])
    if context_text and "--context" in help_out:
        extra.extend(["--context", context_text])

    fix_timeout_sec = int(os.environ.get("CM_FIX_HARD_TIMEOUT_SEC", "1620"))

    cmd = ["cm", "fix", "--bypass-warning", "-y"] + extra + flags + [cm_target_id]
    print(f"Running: {' '.join(cmd[:6])} ... {cm_target_id}")
    try:
        res = subprocess.run(
            cmd,
            cwd=workspace_dir,
            env=run_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=fix_timeout_sec,
        )
        output = res.stdout or ""
        if res.returncode != 0 and ("unknown flag" in output.lower()):
            res2 = subprocess.run(
                ["cm", "fix", "-y"] + flags + [cm_target_id],
                cwd=workspace_dir,
                env=run_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=fix_timeout_sec,
            )
            output = res2.stdout or ""
            exit_code = res2.returncode
        else:
            exit_code = res.returncode
    except subprocess.TimeoutExpired as exc:
        partial = exc.output
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", errors="replace")
        output = (partial or "") + f"\n[CodeMender] cm fix timed out after {fix_timeout_sec}s.\n"
        exit_code = 124

    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    with open(log_path, "w", encoding="utf-8") as lf:
        lf.write(output)
    return exit_code, output


def create_or_update_batch_pr(repo, fix_branch, base_ref, pr_title, pr_body, labels, is_draft):
    create_pr.ensure_labels(repo, labels)
    existing = subprocess.run(
        ["gh", "pr", "view", fix_branch, "--repo", repo, "--json", "number,url"],
        capture_output=True,
        text=True,
    )
    if existing.returncode == 0 and existing.stdout.strip():
        try:
            data = json.loads(existing.stdout)
            pr_num = data["number"]
            pr_url = data["url"]
            subprocess.run(
                ["gh", "api", "-X", "PATCH", f"repos/{repo}/pulls/{pr_num}", "--input", "-"],
                input=json.dumps({"title": pr_title, "body": pr_body}),
                capture_output=True,
                text=True,
            )
            subprocess.run(
                ["gh", "api", "-X", "PUT", f"repos/{repo}/issues/{pr_num}/labels", "--input", "-"],
                input=json.dumps({"labels": labels}),
                capture_output=True,
                text=True,
            )
            print(f"Updated existing grouped PR #{pr_num}: {pr_url}")
            return pr_num, pr_url
        except Exception as e:
            print(f"Notice updating existing grouped PR: {e}", file=sys.stderr)

    cmd = [
        "gh", "pr", "create",
        "--repo", repo,
        "--head", fix_branch,
        "--base", base_ref,
        "--title", pr_title,
        "--body", pr_body,
        "--label", ",".join(labels),
    ]
    if is_draft:
        cmd.append("--draft")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode == 0 and res.stdout.strip():
        pr_url = res.stdout.strip().splitlines()[-1].strip()
        m_num = re.search(r"/pull/(\d+)", pr_url)
        pr_num = int(m_num.group(1)) if m_num else None
        print(f"Created grouped PR: {pr_url}")
        return pr_num, pr_url
    print(f"PR creation failed: {res.stdout}\n{res.stderr}", file=sys.stderr)
    return None, ""


def tag_issue_fix_ready(repo, issue_number):
    if not issue_number:
        return
    create_pr.ensure_labels(repo, ["codemender:fix-ready"])
    subprocess.run(
        ["gh", "api", "-X", "POST", f"repos/{repo}/issues/{issue_number}/labels", "--input", "-"],
        input=json.dumps({"labels": ["codemender:fix-ready"]}),
        capture_output=True,
        text=True,
    )


def comment_quarantined_issue(repo, issue_number, finding_id, reason, group_id):
    if not issue_number:
        return
    subdir = f"fix/batch-{group_id}"
    art_url = f"https://github.com/{repo}/tree/codemender/artifacts/{subdir}"
    body = (
        f"### CodeMender Batch Remediation Update (`{group_id}`)\n\n"
        f"Finding `{finding_id}` was **excluded (quarantined)** from the grouped PR so it would not block verified sibling fixes.\n\n"
        f"- **Reason:** `{reason}`\n"
        f"- **Diagnostic Artifacts & Patch Attempt:** [{subdir}]({art_url})\n\n"
        f"You can re-attempt this finding individually by commenting `/cm fix` on this issue."
    )
    subprocess.run(
        ["gh", "api", "-X", "POST", f"repos/{repo}/issues/{issue_number}/comments", "--input", "-"],
        input=json.dumps({"body": body}),
        capture_output=True,
        text=True,
    )


def execute_batch_group(
    group,
    repo,
    ref,
    base_ref,
    workspace_dir,
    artifacts_dir,
    auto_pr=True,
    failure_policy="quarantine",
    verify_fix_mode="auto",
    model_flags=None,
    run_id="",
    time_budget_sec=DEFAULT_TIME_BUDGET_SEC,
):
    start_time = time.monotonic()
    group_id = group["group_id"]
    fix_branch = group["branch"]
    findings = list(group.get("findings") or [])
    exploit_timeout = int(os.environ.get("VERIFY_EXPLOIT_TIMEOUT", str(verify_fix.DEFAULT_EXPLOIT_TIMEOUT)))
    artifacts_bucket = os.environ.get("ARTIFACTS_BUCKET", "")
    model_used = os.environ.get("REMEDIATION_MODEL") or create_pr.detect_cm_model()

    os.makedirs(artifacts_dir, exist_ok=True)
    # Apply targeted git sparse-checkout on mega-monorepos (>=10k files) before indexing
    if monorepo_profile is not None and findings:
        sp_info = monorepo_profile.apply_sparse_checkout_for_targets(
            workspace_dir=workspace_dir,
            target_files=[f.get("file", "") for f in findings],
        )
        if sp_info.get("applied"):
            print(f"⚡ Applied sparse-checkout for batch group '{group_id}' ({len(sp_info.get('patterns', []))} patterns).")
    # Exclude local CodeMender metadata (.cm_project, .cmignore, .exploit, .codemender) from git staging
    ensure_git_excludes(workspace_dir)
    # Ensure clean base and create group branch
    verify_fix.clean_workspace_preserve_head(workspace_dir)
    base_sha = subprocess.check_output(["git", "-C", workspace_dir, "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", workspace_dir, "checkout", "-B", fix_branch], capture_output=True, check=True)

    # =========================================================================
    # PHASE 0: Upfront resolution & Layer A baselines on clean base commit
    # =========================================================================
    print(f"=== Phase 0: Resolving findings & running Layer A baselines on base ({base_sha[:8]}) ===")
    finding_states = []
    for f in findings:
        fid = f["finding_id"]
        issue_num = f.get("issue_number", "")
        cm_id = resolve_finding_cm_id(fid, issue_num, repo, workspace_dir, artifacts_dir)
        entry = {
            "issue_number": issue_num,
            "finding_id": fid,
            "cm_target_id": cm_id,
            "severity": f["severity"],
            "file": f["file"],
            "start_line": f.get("start_line", 0),
            "end_line": f.get("end_line", 0),
            "cwe": f.get("cwe", ""),
            "title": f.get("title", ""),
            "exploit_found": False,
            "exploit_source": "",
            "baseline": None,
            "baseline_output": "",
            "status": "pending",
            "included": False,
            "commit_sha": "",
            "commit_subject": "",
            "reason": "",
            "layer_a": {"status": "skipped" if verify_fix_mode == "off" else "no_exploit"},
            "layer_b": {"status": "skipped"},
            "overall_verdict": "skipped" if verify_fix_mode == "off" else "inconclusive",
        }
        if verify_fix_mode not in ("off", "false", "0", "none", "disabled"):
            imm_dir, src = verify_fix.hydrate_exploit_artifacts(fid, repo, ref, artifacts_dir, str(issue_num or ""))
            if imm_dir:
                entry["exploit_found"] = True
                entry["exploit_source"] = src
                script_path = verify_fix.copy_exploit_to_workspace(imm_dir, workspace_dir)
                b_res = verify_fix.run_exploit_script(script_path, workspace_dir, timeout_sec=exploit_timeout)
                b_log = f"fix-verify-baseline-{fid}.log"
                with open(os.path.join(artifacts_dir, b_log), "w", encoding="utf-8") as bf:
                    bf.write(b_res["output"])
                verify_fix.clean_workspace_preserve_head(workspace_dir)
                entry["baseline"] = {
                    "exit_code": b_res["exit_code"],
                    "timed_out": b_res["timed_out"],
                    "duration_sec": b_res["duration_sec"],
                    "log_file": b_log,
                }
                entry["baseline_output"] = b_res["output"]
                print(f"  Baseline #{issue_num} ({fid}): exit={b_res['exit_code']} ({b_res['duration_sec']}s)")
        finding_states.append(entry)

    upstream_repo, is_private = create_pr.detect_repo_metadata(repo) if repo else ("", False)

    # =========================================================================
    # PHASE 1: Sequential cm fix loop with atomic commits & quarantine rollback
    # =========================================================================
    print(f"=== Phase 1: Sequential remediation loop ({len(finding_states)} finding(s)) ===")
    committed_summaries = []

    for idx, st in enumerate(finding_states, 1):
        elapsed = time.monotonic() - start_time
        if idx > 1 and elapsed > time_budget_sec:
            st["status"] = "deferred_time_budget"
            st["reason"] = f"Deferred to preserve Cloud Run time budget ({int(elapsed)}s elapsed)"
            print(f"  [{idx}/{len(finding_states)}] Soft time budget reached; deferring #{st['issue_number']} ({st['finding_id']}).")
            continue

        fid = st["finding_id"]
        pre_sha = subprocess.check_output(["git", "-C", workspace_dir, "rev-parse", "HEAD"], text=True).strip()
        imm_dir = verify_fix.immutable_exploit_dir(fid)

        # Hydrate working .exploit/ for cm fix self-testing if available
        if st["exploit_found"] and os.path.isdir(imm_dir):
            verify_fix.copy_exploit_to_workspace(imm_dir, workspace_dir)

        ctx_parts = []
        rt_ctx_file = os.environ.get("CM_RUNTIME_CONTEXT_FILE") or "/root/.codemender/profile/runtime-context.txt"
        if os.path.isfile(rt_ctx_file):
            try:
                rt_txt = open(rt_ctx_file, "r", encoding="utf-8").read().strip()
                if rt_txt:
                    ctx_parts.append(rt_txt)
            except OSError:
                pass
        if st["exploit_found"]:
            ctx_parts.append(
                "A standalone regression verification script is available at .exploit/exploit.sh (with notes in .exploit/REPORT.md). "
                "Run it before and after editing to confirm your patch resolves the issue without breaking compilation or tests."
            )
        if committed_summaries:
            prior_txt = "; ".join(committed_summaries[-6:])
            ctx_parts.append(
                f"Earlier commits on this branch already remediated: {prior_txt}. "
                "Preserve those fixes cleanly. If this vulnerability is already fully remediated by those earlier commits, make no further edits."
            )
        context_str = " ".join(ctx_parts)

        fix_log_path = os.path.join(artifacts_dir, f"cm-fix-{fid}.log")
        fix_exit, fix_output = run_cm_fix_for_finding(
            st["cm_target_id"],
            workspace_dir,
            fix_log_path,
            model_flags=model_flags,
            context_text=context_str,
            has_exploit=st["exploit_found"],
        )

        # Clean working .exploit/ dir while preserving .cm_project (git-excluded via .git/info/exclude)
        ensure_git_excludes(workspace_dir)
        exploit_p = os.path.join(workspace_dir, ".exploit")
        if os.path.isdir(exploit_p):
            shutil.rmtree(exploit_p, ignore_errors=True)
        elif os.path.exists(exploit_p):
            os.remove(exploit_p)

        status_out = subprocess.check_output(
            ["git", "-C", workspace_dir, "status", "--porcelain"], text=True
        ).strip()

        if not status_out:
            # If cm fix exited non-zero without editing files, surface the concrete CLI error
            if fix_exit != 0:
                err_lines = [ln.strip() for ln in (fix_output or "").splitlines() if ln.strip()]
                err_tail = " | ".join(err_lines[-2:])[:240] if err_lines else f"exit code {fix_exit}"
                st["status"] = "fix_error"
                st["reason"] = f"cm fix failed (exit {fix_exit}): {err_tail}"
                print(f"  [{idx}/{len(finding_states)}] ERROR #{st['issue_number']} ({fid}): {st['reason']}", file=sys.stderr)
                continue
            # Zero-diff path: check if subsumed by an earlier commit on this branch!
            if committed_summaries and st["baseline"] and st["baseline"]["exit_code"] == 0 and os.path.isdir(imm_dir):
                script_path = verify_fix.copy_exploit_to_workspace(imm_dir, workspace_dir)
                p_res = verify_fix.run_exploit_script(script_path, workspace_dir, timeout_sec=exploit_timeout)
                verify_fix.clean_workspace_preserve_head(workspace_dir)
                b_full = dict(st["baseline"], output=st["baseline_output"])
                la_status, la_sum, la_err = verify_fix.classify_layer_a(b_full, p_res)
                if la_status == "blocked":
                    st["status"] = "subsumed_verified"
                    st["included"] = True
                    st["commit_sha"] = pre_sha[:8]
                    st["commit_subject"] = "Subsumed by earlier commit in this PR"
                    st["layer_a"] = {"status": la_status, "summary": la_sum, "build_error": la_err}
                    print(f"  [{idx}/{len(finding_states)}] #{st['issue_number']} ({fid}) subsumed & verified by earlier commit!")
                else:
                    st["status"] = "quarantined"
                    st["reason"] = f"No edits generated and exploit check returned {la_status}"
                    print(f"  [{idx}/{len(finding_states)}] #{st['issue_number']} ({fid}) no edits & still {la_status}; excluded.")
            elif committed_summaries:
                st["status"] = "subsumed_candidate"
                st["commit_sha"] = pre_sha[:8]
                print(f"  [{idx}/{len(finding_states)}] #{st['issue_number']} ({fid}) made 0 edits; deferring to Phase 2 Layer B check.")
            else:
                st["status"] = "skipped_no_edits"
                st["reason"] = "cm fix produced no file edits"
                print(f"  [{idx}/{len(finding_states)}] #{st['issue_number']} ({fid}) produced no file edits.")
            continue

        # Stage & commit atomically with upstream-safe commit message
        subprocess.run(["git", "-C", workspace_dir, "add", "-A"], check=True)
        # Build finding dict for upstream commit message generator
        f_meta = {
            "id": fid,
            "severity": st["severity"],
            "type": st["title"] or "Security Finding",
            "vuln_id": st["cwe"],
            "file": st["file"],
            "title": st["title"],
        }
        commit_msg = create_pr.build_upstream_commit_message(
            vuln_id=fid,
            finding=f_meta,
            fix_rationale=f"Remediates {st['title']} in {st['file']}.",
            upstream_repo=upstream_repo,
        )
        msg_file = f"/tmp/cm-batch-msg-{fid}.txt"
        with open(msg_file, "w", encoding="utf-8") as mf:
            mf.write(commit_msg)
        author_email = os.environ.get("GIT_USER_EMAIL", "collinf@google.com")
        subprocess.run(
            [
                "git", "-C", workspace_dir, "commit",
                f"--author=CodeMender AI [bot] <{author_email}>",
                "-s", "-F", msg_file,
            ],
            check=True,
            capture_output=True,
        )
        commit_sha = subprocess.check_output(["git", "-C", workspace_dir, "rev-parse", "HEAD"], text=True).strip()
        commit_subject = commit_msg.splitlines()[0]

        # Per-commit Layer A gate (fast deterministic check + quarantine rollback)
        quarantined = False
        if st["baseline"] and os.path.isdir(imm_dir) and verify_fix_mode != "off":
            script_path = verify_fix.copy_exploit_to_workspace(imm_dir, workspace_dir)
            p_res = verify_fix.run_exploit_script(script_path, workspace_dir, timeout_sec=exploit_timeout)
            verify_fix.clean_workspace_preserve_head(workspace_dir)
            b_full = dict(st["baseline"], output=st["baseline_output"])
            la_status, la_sum, la_err = verify_fix.classify_layer_a(b_full, p_res)
            if la_status in ("build_error", "still_vulnerable") and failure_policy == "quarantine":
                # Save diagnostic patch + log, roll back branch cleanly to PRE_SHA
                q_patch = subprocess.run(
                    ["git", "-C", workspace_dir, "format-patch", "-1", "HEAD", "--binary", "--stdout"],
                    capture_output=True,
                )
                if q_patch.returncode == 0 and q_patch.stdout:
                    with open(os.path.join(artifacts_dir, f"quarantined-{fid}.patch"), "wb") as qp:
                        qp.write(q_patch.stdout)
                with open(os.path.join(artifacts_dir, f"fix-verify-quarantined-{fid}.log"), "w", encoding="utf-8") as ql:
                    ql.write(p_res["output"])
                subprocess.run(["git", "-C", workspace_dir, "reset", "--hard", pre_sha], check=True, capture_output=True)
                st["status"] = "quarantined"
                st["included"] = False
                st["reason"] = f"Rolled back commit ({la_status}): {la_sum}"
                st["layer_a"] = {"status": la_status, "summary": la_sum, "build_error": la_err}
                quarantined = True
                print(f"  [{idx}/{len(finding_states)}] Quarantined & rolled back #{st['issue_number']} ({fid}): {la_status}")

        if not quarantined:
            st["status"] = "committed"
            st["included"] = True
            st["commit_sha"] = commit_sha[:8]
            st["commit_subject"] = commit_subject
            committed_summaries.append(f"#{st['issue_number']} ({st['file']}: {commit_subject})")
            print(f"  [{idx}/{len(finding_states)}] Committed #{st['issue_number']} ({fid}) -> {commit_sha[:8]}")

    commit_count = int(
        subprocess.check_output(["git", "-C", workspace_dir, "rev-list", "--count", f"{base_sha}..HEAD"], text=True).strip()
    )

    # =========================================================================
    # PHASE 2: End-of-group cross-regression sweep on final PR HEAD
    # =========================================================================
    if commit_count > 0 and verify_fix_mode not in ("off", "false", "0", "none", "disabled"):
        print(f"=== Phase 2: Final-HEAD verification sweep across {commit_count} commit(s) ===")
        for st in finding_states:
            if not (st["included"] or st["status"] == "subsumed_candidate"):
                continue
            fid = st["finding_id"]
            imm_dir = verify_fix.immutable_exploit_dir(fid)

            # 2A: Full Layer A cross-regression replay against final HEAD
            if st["baseline"] and os.path.isdir(imm_dir):
                script_path = verify_fix.copy_exploit_to_workspace(imm_dir, workspace_dir)
                p_res = verify_fix.run_exploit_script(script_path, workspace_dir, timeout_sec=exploit_timeout)
                verify_fix.clean_workspace_preserve_head(workspace_dir)
                p_log = f"fix-verify-patched-{fid}.log"
                with open(os.path.join(artifacts_dir, p_log), "w", encoding="utf-8") as pf:
                    pf.write(p_res["output"])
                b_full = dict(st["baseline"], output=st["baseline_output"])
                la_status, la_sum, la_err = verify_fix.classify_layer_a(b_full, p_res)
                st["layer_a"] = {
                    "status": la_status,
                    "summary": la_sum,
                    "baseline_exit_code": st["baseline"]["exit_code"],
                    "patched_exit_code": p_res["exit_code"],
                    "build_error": la_err,
                    "baseline_log_file": st["baseline"]["log_file"],
                    "patched_log_file": p_log,
                }
            else:
                la_status, la_sum, _ = verify_fix.classify_layer_a(None, None)
                st["layer_a"] = {"status": la_status, "summary": la_sum}

            # 2B: Selective Layer B adversarial cm verify on final HEAD
            run_b, reason_b = verify_fix.should_run_layer_b(st["severity"], st["layer_a"]["status"], mode=verify_fix_mode)
            if st["status"] == "subsumed_candidate" and verify_fix_mode not in ("off", "exploit_only"):
                run_b, reason_b = True, "Verifying 0-diff finding was subsumed by earlier commit in this PR"

            if run_b:
                # Run Layer B and rename per-finding log so findings don't overwrite each other
                lb_res = verify_fix.run_layer_b_cm_verify(
                    st["cm_target_id"], fid, workspace_dir, artifacts_dir, model_flags=model_flags
                )
                per_log = f"cm-verify-postfix-{fid}.log"
                src_log = os.path.join(artifacts_dir, "cm-verify-postfix.log")
                if os.path.isfile(src_log):
                    shutil.copy2(src_log, os.path.join(artifacts_dir, per_log))
                lb_res["log_file"] = per_log
                lb_res["trigger_reason"] = reason_b
                st["layer_b"] = lb_res
            else:
                st["layer_b"] = {"status": "skipped", "summary": reason_b, "trigger_reason": reason_b}

            # Promote or drop subsumed_candidate based on Layer B proof
            if st["status"] == "subsumed_candidate":
                if st["layer_b"].get("status") == "confirmed_fixed":
                    st["status"] = "subsumed_verified"
                    st["included"] = True
                    st["commit_subject"] = "Subsumed by earlier commit in this PR"
                else:
                    st["status"] = "skipped_no_edits"
                    st["included"] = False
                    st["reason"] = f"No edits generated; Layer B returned {st['layer_b'].get('status')}"

            st["overall_verdict"] = verify_fix.compute_overall_verdict(
                st["layer_a"].get("status", "skipped"),
                st["layer_b"].get("status", "skipped"),
            )

    # Clean up immutable temp exploit dirs
    for st in finding_states:
        shutil.rmtree(verify_fix.immutable_exploit_dir(st["finding_id"]), ignore_errors=True)
        st.pop("baseline_output", None)

    # =========================================================================
    # PHASE 3: Export patch series, publish artifacts, push & open grouped PR
    # =========================================================================
    overall_verdict = compute_group_overall_verdict(finding_states)
    patch_exports = {"mbox_patch": "", "squashed_diff": "", "individual_patches": [], "diff_stat": ""}
    pr_num, pr_url = None, ""

    if commit_count > 0:
        patch_exports = export_batch_patch_series(workspace_dir, base_sha, artifacts_dir, group_id)
        guide_md = build_batch_apply_patch_guide(group, finding_states, patch_exports, upstream_repo=upstream_repo)
        with open(os.path.join(artifacts_dir, "APPLY_PATCH.md"), "w", encoding="utf-8") as gf:
            gf.write(guide_md)

    result_payload = {
        "group_id": group_id,
        "label": group.get("label", group_id),
        "branch": fix_branch,
        "repo": repo,
        "ref": ref,
        "commit_count": commit_count,
        "overall_verdict": overall_verdict,
        "included_count": sum(1 for r in finding_states if r.get("included")),
        "excluded_count": sum(1 for r in finding_states if not r.get("included")),
        "patch_exports": patch_exports,
        "pr_number": None,
        "pr_url": "",
        "findings": finding_states,
        "duration_sec": round(time.monotonic() - start_time, 1),
    }

    with open(os.path.join(artifacts_dir, "batch-fix-results.json"), "w", encoding="utf-8") as rf:
        json.dump(result_payload, rf, indent=2)

    # Publish artifacts to codemender/artifacts/fix/batch-<group_id>
    attach_script = os.path.join(workspace_dir, "worker", "attach_artifacts.py")
    if not os.path.isfile(attach_script):
        attach_script = "/attach_artifacts.py" if os.path.isfile("/attach_artifacts.py") else os.path.join(SCRIPT_DIR, "attach_artifacts.py")
    if repo and os.path.isfile(attach_script):
        subprocess.run(
            ["python3", attach_script, repo, f"fix/batch-{group_id}", workspace_dir, artifacts_dir, "/tmp/cm-attached-artifacts.md"],
            capture_output=True,
        )

    if commit_count > 0 and auto_pr and repo and os.environ.get("GITHUB_TOKEN"):
        git_env = verify_fix.build_git_auth_env(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")
        subprocess.run(["git", "-C", workspace_dir, "push", "-u", "origin", fix_branch, "--force"], env=git_env, check=False)
        included = [r for r in finding_states if r.get("included")]
        pr_title = build_batch_pr_title(group, included)
        pr_body = build_batch_pr_body(
            repo=repo,
            ref=ref,
            base_ref=base_ref,
            group=group,
            finding_results=finding_states,
            patch_exports=patch_exports,
            artifacts_bucket=artifacts_bucket,
            upstream_repo=upstream_repo,
            is_private=is_private,
            model_used=model_used,
        )
        labels = ["codemender", "codemender:remediation", create_pr.get_severity_label(group.get("highest_severity", "HIGH"))]
        is_draft = False
        if overall_verdict == "verified":
            labels.append("codemender:fix-verified")
        elif overall_verdict == "needs_review":
            labels.append("codemender:fix-needs-review")
            is_draft = True
        pr_num, pr_url = create_or_update_batch_pr(repo, fix_branch, base_ref, pr_title, pr_body, labels, is_draft)
        result_payload["pr_number"] = pr_num
        result_payload["pr_url"] = pr_url

        for r in finding_states:
            if r.get("included"):
                tag_issue_fix_ready(repo, r.get("issue_number"))
            elif r.get("status") == "quarantined":
                comment_quarantined_issue(repo, r.get("issue_number"), r["finding_id"], r.get("reason", "verification failed"), group_id)

    # Re-write updated result payload with PR URL and upload to GCS for rollup summary
    with open(os.path.join(artifacts_dir, "batch-fix-results.json"), "w", encoding="utf-8") as rf:
        json.dump(result_payload, rf, indent=2)

    if artifacts_bucket and repo:
        subprocess.run(
            ["gcloud", "storage", "cp", "-r", f"{artifacts_dir}/*", f"gs://{artifacts_bucket}/{repo}/{ref}/fix/batch-{group_id}/"],
            capture_output=True,
        )
        if run_id:
            subprocess.run(
                ["gcloud", "storage", "cp", os.path.join(artifacts_dir, "batch-fix-results.json"), f"gs://{artifacts_bucket}/{repo}/batch/{run_id}/results/{group_id}.json"],
                capture_output=True,
            )

    print(f"Batch group {group_id} finished: verdict={overall_verdict}, commits={commit_count}, pr={pr_url or 'none'}")
    return result_payload


def parse_cli_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Execute one CodeMender grouped batch remediation PR.",
        allow_abbrev=False,
    )
    parser.add_argument("--plan-uri", required=True)
    parser.add_argument("--group-id", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--ref", default="main")
    parser.add_argument("--base-ref", default="main")
    parser.add_argument("--workspace", default="/workspace/repo")
    parser.add_argument("--artifacts-dir", default="/workspace/artifacts")
    parser.add_argument("--auto-pr", default="true")
    parser.add_argument("--failure-policy", default="quarantine")
    parser.add_argument("--verify-fix-mode", default="auto")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--model-flags-json", default="")
    parser.add_argument("--model-flags", nargs="*", default=[])
    args = parser.parse_args(argv)

    resolved_model_flags = []
    if args.model_flags_json:
        try:
            parsed = json.loads(args.model_flags_json)
            if isinstance(parsed, list):
                resolved_model_flags = [str(f) for f in parsed if str(f).strip()]
        except Exception as exc:
            print(f"Warning: invalid --model-flags-json ({exc}); falling back to --model-flags", file=sys.stderr)
    if not resolved_model_flags and args.model_flags:
        resolved_model_flags = [str(f) for f in args.model_flags if str(f).strip()]
    args.resolved_model_flags = resolved_model_flags
    return args


def main():
    args = parse_cli_args()

    plan = load_plan(args.plan_uri)
    group = next((g for g in plan.get("groups", []) if g.get("group_id") == args.group_id), None)
    if not group:
        print(f"Group ID '{args.group_id}' not found in plan {args.plan_uri}", file=sys.stderr)
        sys.exit(1)

    execute_batch_group(
        group=group,
        repo=args.repo,
        ref=args.ref,
        base_ref=args.base_ref,
        workspace_dir=args.workspace,
        artifacts_dir=args.artifacts_dir,
        auto_pr=str(args.auto_pr).strip().lower() in ("true", "1", "yes"),
        failure_policy=args.failure_policy,
        verify_fix_mode=args.verify_fix_mode,
        model_flags=args.resolved_model_flags,
        run_id=args.run_id,
    )


if __name__ == "__main__":
    main()

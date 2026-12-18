#!/usr/bin/env python3
"""
Stage 3 Parallel Scan Consolidator & Single-Writer Publisher (`worker/consolidate_scan.py`)

Runs inside a Cloud Run `codemender-worker` (`CM_ACTION=consolidate-scan`) after all parallel
Stage 2 shard workers complete:
  1. Downloads `scan-plan.json` and per-shard outputs (`findings.json`, `codemender.sarif`,
     `shard-meta.json`, `cm-find.log`) from `gs://<bucket>/<repo>/scans/<run_id>/shards/*/`.
  2. Merges and deduplicates findings across shards (filtering internal scaffold files and
     deduplicating by finding ID / `(clean_file_path, canonical_cwe, line_proximity)`).
  3. Merges SARIF 2.1.0 rules and results cleanly for GitHub Code Scanning.
  4. Renders a consolidated `summary.md` & `findings-report.md` (surfacing any incomplete/timed-out
     shards with exit code 50 so partial coverage is never mistaken for zero findings).
  5. Publishes artifacts to `codemender/artifacts` ONCE via `attach_artifacts.py` (preventing
     parallel `git push --force` collisions) and runs `create_issues.py` ONCE (preventing
     duplicate GitHub Issues and secondary rate-limit bursts).
"""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import create_issues

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _extract_finding_fields(item: dict) -> tuple:
    fid = str(item.get("FindingID") or item.get("finding_id") or item.get("id") or "").strip()
    raw_file = (
        item.get("FilePath")
        or item.get("file_path")
        or item.get("File")
        or item.get("file")
        or item.get("path")
        or ""
    )
    clean_file = create_issues.clean_file_path(raw_file)
    try:
        start_line = int(item.get("StartLine") or item.get("start_line") or 0)
    except (TypeError, ValueError):
        start_line = 0
    cwe_raw = str(item.get("CWE") or item.get("cwe") or item.get("VulnerabilityID") or "")
    vtype_raw = str(item.get("VulnerabilityType") or item.get("vuln_type") or item.get("type") or item.get("title") or "")
    canon_cwe, canon_cat = create_issues.canonicalize_cwe_type(cwe_raw, vtype_raw)
    sev_raw = str(item.get("Severity") or item.get("severity") or "HIGH").strip().upper()
    for lvl in SEVERITY_ORDER:
        if lvl in sev_raw:
            sev_raw = lvl
            break
    else:
        sev_raw = "HIGH"
    return fid, clean_file, start_line, canon_cwe, canon_cat, sev_raw


def merge_findings_lists(shard_payloads: list) -> tuple:
    """
    Merges multiple `findings.json` payloads (each either a list or `{"findings": [...], "incomplete": ...}`).
    Returns `(deduped_findings, incomplete_reasons)`.
    """
    merged = []
    seen_ids = set()
    seen_loc_sigs = []  # list of (clean_file, canon_cwe, canon_cat, start_line)
    incomplete_reasons = []

    for shard_id, data in shard_payloads:
        if isinstance(data, dict):
            if data.get("incomplete"):
                reason = data.get("limit_reason") or "budget_or_timeout"
                incomplete_reasons.append(f"{shard_id}: {reason}")
            items = data.get("findings") or []
        elif isinstance(data, list):
            items = data
        else:
            items = []

        for item in items:
            if not isinstance(item, dict):
                continue
            status_val = str(item.get("Status") or item.get("status") or "OPEN").strip().upper()
            if status_val in ("DISMISSED", "FALSE_POSITIVE", "REJECTED", "IGNORED"):
                continue

            fid, clean_file, start_line, canon_cwe, canon_cat, _ = _extract_finding_fields(item)
            if create_issues.is_internal_scaffold_file(clean_file):
                continue

            if fid and fid in seen_ids:
                continue

            is_dup = False
            if clean_file:
                for ex_file, ex_cwe, ex_cat, ex_line in seen_loc_sigs:
                    if ex_file != clean_file:
                        continue
                    same_class = (canon_cwe != "UNKNOWN" and canon_cwe == ex_cwe) or (
                        canon_cat != "generic" and canon_cat == ex_cat
                    )
                    if same_class and abs(start_line - ex_line) <= 8:
                        is_dup = True
                        break
            if is_dup:
                continue

            enriched = dict(item)
            if clean_file:
                enriched.setdefault("file_path", clean_file)
            enriched.setdefault("shard_id", shard_id)
            merged.append(enriched)
            if fid:
                seen_ids.add(fid)
            if clean_file:
                seen_loc_sigs.append((clean_file, canon_cwe, canon_cat, start_line))

    merged.sort(
        key=lambda it: (
            SEVERITY_ORDER.get(_extract_finding_fields(it)[5], 2),
            _extract_finding_fields(it)[1],
            _extract_finding_fields(it)[2],
        )
    )
    return merged, incomplete_reasons


def merge_sarif_documents(sarif_docs: list) -> dict:
    """Merges multiple SARIF 2.1.0 dicts into a single deduplicated SARIF 2.1.0 report."""
    base_driver = {
        "name": "CodeMender",
        "informationUri": "https://cloud.google.com",
        "rules": [],
    }
    rules_by_id = {}
    merged_results = []
    seen_result_keys = set()

    for doc in sarif_docs:
        if not isinstance(doc, dict):
            continue
        for run in doc.get("runs") or []:
            if not isinstance(run, dict):
                continue
            driver = ((run.get("tool") or {}).get("driver")) or {}
            if driver.get("version") and "version" not in base_driver:
                base_driver["version"] = driver["version"]
            for rule in driver.get("rules") or []:
                if isinstance(rule, dict) and rule.get("id") and rule["id"] not in rules_by_id:
                    rules_by_id[rule["id"]] = rule

            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or "")
                uri = ""
                start_line = 0
                locs = res.get("locations") or []
                if locs and isinstance(locs[0], dict):
                    ploc = locs[0].get("physicalLocation") or {}
                    uri = create_issues.clean_file_path(((ploc.get("artifactLocation") or {}).get("uri")) or "")
                    start_line = int(((ploc.get("region") or {}).get("startLine")) or 0)
                    if uri and isinstance(ploc.get("artifactLocation"), dict):
                        ploc["artifactLocation"]["uri"] = uri
                if create_issues.is_internal_scaffold_file(uri):
                    continue
                dedup_key = (rule_id, uri, start_line, str(((res.get("message") or {}).get("text")) or "")[:120])
                if dedup_key in seen_result_keys:
                    continue
                seen_result_keys.add(dedup_key)
                merged_results.append(res)

    base_driver["rules"] = list(rules_by_id.values())
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": base_driver},
                "results": merged_results,
            }
        ],
    }


def render_consolidated_summary(
    repo: str,
    ref: str,
    plan: dict,
    shard_metas: list,
    merged_findings: list,
    incomplete_reasons: list,
) -> str:
    """Renders `summary.md` with shard telemetry, completeness status, and severity breakdown."""
    sev_counts = {k: 0 for k in SEVERITY_ORDER}
    for it in merged_findings:
        sev = _extract_finding_fields(it)[5]
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    meta_by_id = {m.get("shard_id"): m for m in shard_metas if isinstance(m, dict) and m.get("shard_id")}
    planned_shards = (plan or {}).get("shards") or []
    any_incomplete = bool(incomplete_reasons) or any(
        m.get("incomplete") or m.get("exit_code") in (50, 124) for m in shard_metas if isinstance(m, dict)
    )
    if len(meta_by_id) < len(planned_shards):
        any_incomplete = True

    status_str = "⚠️ Completed (Partial / Budget-Capped Shards Noted Below)" if any_incomplete else "✅ Completed"
    lines = [
        "### 🛡️ CodeMender Consolidated Parallel Scan Summary",
        f"- **Repository:** `{repo}` (`{ref}`)",
        f"- **Strategy:** `{(plan or {}).get('effective_strategy', 'sharded')}` | **Shards Completed:** `{len(meta_by_id)}/{len(planned_shards) or len(meta_by_id)}`",
        f"- **Scan Status:** {status_str}",
        f"- **Deduplicated Findings:** **{len(merged_findings)}** "
        f"(🔴 Critical: {sev_counts['CRITICAL']} | 🟠 High: {sev_counts['HIGH']} | "
        f"🟡 Medium: {sev_counts['MEDIUM']} | 🟢 Low: {sev_counts['LOW']})",
        "",
    ]

    if planned_shards or shard_metas:
        lines.extend(
            [
                "| Shard | Status | Duration | Findings | Target Paths |",
                "| :--- | :--- | ---: | ---: | :--- |",
            ]
        )
        shard_ids = [s["shard_id"] for s in planned_shards] or sorted(meta_by_id.keys())
        planned_map = {s["shard_id"]: s for s in planned_shards}
        for sid in shard_ids:
            m = meta_by_id.get(sid)
            p = planned_map.get(sid) or {}
            tpaths = (m or {}).get("target_paths") or p.get("target_paths") or []
            path_cell = ", ".join(f"`{tp}`" for tp in tpaths[:3])
            if len(tpaths) > 3:
                path_cell += f" *(+{len(tpaths) - 3})*"
            if not m:
                lines.append(f"| `{sid}` | ❌ Missing | — | — | {path_cell} |")
                continue
            ec = m.get("exit_code", 0)
            inc = m.get("incomplete", False) or ec in (50, 124)
            st_cell = "⚠️ Budget Cap" if inc else ("✅ Clean" if ec == 0 else f"⚠️ Exit {ec}")
            dur = f"{int(m.get('duration_sec', 0))}s"
            fcnt = m.get("finding_count", 0)
            lines.append(f"| `{sid}` | {st_cell} | {dur} | {fcnt} | {path_cell} |")
        lines.append("")

    if merged_findings:
        lines.extend(
            [
                "#### Discovered Security Findings",
                "| ID | Severity | CWE | Location | Shard |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for it in merged_findings[:40]:
            fid, cfile, sline, cwe, _, sev = _extract_finding_fields(it)
            loc = f"`{cfile}:{sline}`" if sline > 0 else f"`{cfile}`"
            lines.append(f"| `{(fid or 'n/a')[:8]}` | **{sev}** | `{cwe}` | {loc} | `{it.get('shard_id', '')}` |")
        if len(merged_findings) > 40:
            lines.append(f"\n*...and {len(merged_findings) - 40} additional finding(s) in `findings.json`.*")
        lines.append("")

    return "\n".join(lines)


def consolidate_directory(
    shards_root: str,
    plan_path: str,
    artifacts_dir: str,
    repo: str,
    ref: str,
) -> dict:
    """
    Consolidates local downloaded shard directories under `shards_root/<shard_id>/`
    into `artifacts_dir` (`findings.json`, `codemender.sarif`, `summary.md`, `findings-report.md`, `cm-find.log`).
    """
    os.makedirs(artifacts_dir, exist_ok=True)
    plan = {}
    if plan_path and os.path.isfile(plan_path):
        try:
            with open(plan_path, "r", encoding="utf-8") as pf:
                plan = json.load(pf)
        except Exception:
            plan = {}

    shard_payloads = []
    sarif_docs = []
    shard_metas = []
    combined_logs = []

    if os.path.isdir(shards_root):
        for shard_name in sorted(os.listdir(shards_root)):
            sdir = os.path.join(shards_root, shard_name)
            if not os.path.isdir(sdir):
                continue

            meta_p = os.path.join(sdir, "shard-meta.json")
            if os.path.isfile(meta_p):
                try:
                    with open(meta_p, "r", encoding="utf-8") as mf:
                        shard_metas.append(json.load(mf))
                except Exception:
                    pass

            f_json = os.path.join(sdir, "findings.json")
            if os.path.isfile(f_json):
                try:
                    with open(f_json, "r", encoding="utf-8") as jf:
                        shard_payloads.append((shard_name, json.load(jf)))
                except Exception:
                    pass

            f_sarif = os.path.join(sdir, "codemender.sarif")
            if os.path.isfile(f_sarif):
                try:
                    with open(f_sarif, "r", encoding="utf-8") as sf:
                        sarif_docs.append(json.load(sf))
                except Exception:
                    pass

            f_log = os.path.join(sdir, "cm-find.log")
            if os.path.isfile(f_log):
                try:
                    with open(f_log, "r", encoding="utf-8", errors="replace") as lf:
                        txt = lf.read()
                    combined_logs.append(f"===== [{shard_name}] =====\n{txt[-12000:]}\n")
                except Exception:
                    pass

    merged_findings, inc_reasons = merge_findings_lists(shard_payloads)
    merged_sarif = merge_sarif_documents(sarif_docs)
    summary_md = render_consolidated_summary(repo, ref, plan, shard_metas, merged_findings, inc_reasons)

    with open(os.path.join(artifacts_dir, "findings.json"), "w", encoding="utf-8") as f:
        json.dump(merged_findings, f, indent=2)
    with open(os.path.join(artifacts_dir, "codemender.sarif"), "w", encoding="utf-8") as f:
        json.dump(merged_sarif, f, indent=2)
    with open(os.path.join(artifacts_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary_md)
    with open(os.path.join(artifacts_dir, "findings-report.md"), "w", encoding="utf-8") as f:
        f.write(summary_md)
    if combined_logs:
        with open(os.path.join(artifacts_dir, "cm-find.log"), "w", encoding="utf-8") as f:
            f.write("\n".join(combined_logs))

    return {
        "finding_count": len(merged_findings),
        "sarif_result_count": len(merged_sarif["runs"][0]["results"]),
        "shards_consolidated": len(shard_metas) or len(shard_payloads),
        "incomplete_reasons": inc_reasons,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CodeMender Parallel Scan Consolidator")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--ref", default="main")
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--scan-run-id", required=True)
    parser.add_argument("--workspace", default="/workspace/repo")
    parser.add_argument("--artifacts-dir", default="/workspace/artifacts")
    parser.add_argument("--create-issues", default="true")
    args = parser.parse_args(argv)

    tmp_dl = tempfile.mkdtemp(prefix="cm-consolidate-")
    try:
        gcs_scan_root = f"gs://{args.bucket}/{args.repo}/scans/{args.scan_run_id}"
        plan_local = os.path.join(tmp_dl, "scan-plan.json")
        shards_local = os.path.join(tmp_dl, "shards")
        os.makedirs(shards_local, exist_ok=True)

        subprocess.run(["gcloud", "storage", "cp", f"{gcs_scan_root}/scan-plan.json", plan_local], check=False)
        subprocess.run(["gcloud", "storage", "cp", "-r", f"{gcs_scan_root}/shards/*", shards_local], check=False)

        stats = consolidate_directory(
            shards_root=shards_local,
            plan_path=plan_local,
            artifacts_dir=args.artifacts_dir,
            repo=args.repo,
            ref=args.ref,
        )
        print(
            f"✅ Consolidated {stats['shards_consolidated']} shard(s): "
            f"{stats['finding_count']} unique finding(s), {stats['sarif_result_count']} SARIF result(s)."
        )

        # Single atomic publish to codemender/artifacts branch
        attach_script = "./worker/attach_artifacts.py" if os.path.isfile("./worker/attach_artifacts.py") else "/attach_artifacts.py"
        if os.path.isfile(attach_script) and os.environ.get("GITHUB_TOKEN"):
            subprocess.run(
                ["python3", attach_script, args.repo, f"find/{args.ref}", args.workspace, args.artifacts_dir, "/tmp/cm-attached-artifacts.md"],
                check=False,
            )

        # Single deduplicated issue creation pass
        create_script = "./worker/create_issues.py" if os.path.isfile("./worker/create_issues.py") else "/create_issues.py"
        if args.create_issues.lower() != "false" and os.path.isfile(create_script) and os.environ.get("GITHUB_TOKEN"):
            env = os.environ.copy()
            env["REPO"] = args.repo
            env["REF"] = args.ref
            subprocess.run(["python3", create_script], env=env, check=False)

        # Upload consolidated artifacts to both canonical ref path and run-specific path
        subprocess.run(
            ["gcloud", "storage", "cp", "-r", f"{args.artifacts_dir}/*", f"gs://{args.bucket}/{args.repo}/{args.ref}/"],
            check=False,
        )
        subprocess.run(
            ["gcloud", "storage", "cp", "-r", f"{args.artifacts_dir}/*", f"{gcs_scan_root}/consolidated/"],
            check=False,
        )
        return 0
    finally:
        shutil.rmtree(tmp_dl, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

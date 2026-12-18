#!/usr/bin/env python3
"""
Deterministic Batch Remediation Planner for CodeMender (`plan_batch_fix.py`)

Runs inside the thin GitHub Actions `setup` job (<2s, zero AI/heavy compute) to
query open CodeMender tracking issues and group them into conflict-free, reviewable
remediation PR buckets for parallel Cloud Run `codemender-worker` execution.

Grouping Invariants:
  1. Idempotent: skips issues already labeled `codemender:fix-ready`, `codemender:dismissed`,
     or `wontfix` (unless explicitly targeted via `--vuln-id`).
  2. Hard File Lock: two findings in the same file are NEVER split across parallel PRs
     (except when explicitly requesting `per_issue`).
  3. Header Coupling: in `per_component` mode, header findings (`.h`/`.hpp`) in a directory
     are paired with source files in that directory and ordered first.
  4. Build-Manifest Discovery: walks upward from each file to the nearest build/package
     manifest (Makefile, CMakeLists.txt, *.csproj, package.json, go.mod, Cargo.toml,
     pom.xml, pyproject.toml, etc.), also recognizing `contrib/<sublib>` / `packages/<sublib>`.
  5. Sub-Clustering & Bin-Packing: splits large components by filename prefix / CWE family
     into chunks <= `max_findings_per_pr` without ever splitting a file unit.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict

SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

MANIFEST_FILES = {
    "Makefile",
    "GNUmakefile",
    "CMakeLists.txt",
    "package.json",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "pyproject.toml",
    "setup.py",
    "Gemfile",
    "composer.json",
    "BUILD",
    "BUILD.bazel",
}

SUBLIB_PARENTS = {"contrib", "packages", "plugins", "modules", "apps", "services", "examples", "vendor", "third_party"}
HEADER_EXTS = {".h", ".hpp", ".hh", ".hxx"}
SKIP_LABELS = {"codemender:fix-ready", "codemender:dismissed", "wontfix", "false-positive"}


def clean_file_path(path):
    if not path:
        return ""
    p = str(path).strip()
    for prefix in ("/workspace/repo/", "/workspace/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix) :]
    p = re.sub(r"^\.?/+", "", p)
    p = re.sub(r"^(\.\./)+", "", p)
    p = re.sub(r"\s*\(L\d+[^)]*\)\s*$", "", p).strip()
    return p


def normalize_severity(raw):
    s = re.sub(r"[^A-Za-z]", "", str(raw or "")).upper()
    for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if lvl in s:
            return lvl
    return "HIGH"


def parse_grouping_option(raw):
    """
    Parses UI dropdown strings such as:
      - 'per_component (max 5/PR)' -> ('per_component', 5)
      - 'per_component (max 8/PR)' -> ('per_component', 8)
      - 'per_file (max 5/PR)'      -> ('per_file', 5)
      - 'per_issue (1/PR)'         -> ('per_issue', 1)
      - 'single_pr (max 10)'       -> ('single_pr', 10)
    """
    s = (raw or "per_component (max 5/PR)").strip().lower()
    strategy = "per_component"
    for cand in ("per_component", "per_file", "per_issue", "single_pr"):
        if s.startswith(cand):
            strategy = cand
            break

    max_per_pr = 5
    m = re.search(r"(\d+)", s)
    if m:
        max_per_pr = max(1, int(m.group(1)))
    elif strategy == "per_issue":
        max_per_pr = 1
    elif strategy == "single_pr":
        max_per_pr = 10

    return strategy, max_per_pr


def parse_severity_option(raw):
    """
    Parses UI dropdown strings such as:
      - 'critical,high'                -> ({'CRITICAL', 'HIGH'}, False)
      - 'critical'                     -> ({'CRITICAL'}, False)
      - 'critical,high,medium'         -> ({'CRITICAL', 'HIGH', 'MEDIUM'}, False)
      - 'verified_only (critical,high)'-> ({'CRITICAL', 'HIGH'}, True)
      - 'all'                          -> ({'CRITICAL','HIGH','MEDIUM','LOW','INFO'}, False)
    """
    s = (raw or "critical,high").strip().lower()
    verified_only = "verified" in s
    if s == "all" or "(all)" in s:
        return set(SEVERITY_RANK.keys()), verified_only

    allowed = set()
    for lvl in SEVERITY_RANK:
        if lvl.lower() in s:
            allowed.add(lvl)
    if not allowed:
        allowed = {"CRITICAL", "HIGH"}
    return allowed, verified_only


def parse_explicit_filter(vuln_id_raw):
    """Parses optional comma/space-separated issue numbers (#2, 11) or finding IDs (1cc408dc)."""
    issue_nums = set()
    finding_ids = set()
    if not vuln_id_raw:
        return issue_nums, finding_ids
    for tok in re.split(r"[\s,]+", str(vuln_id_raw).strip()):
        tok = tok.strip()
        if not tok or tok.lower() == "none":
            continue
        if tok.startswith("#") and tok[1:].isdigit():
            issue_nums.add(int(tok[1:]))
        elif tok.isdigit() and len(tok) <= 6:
            issue_nums.add(int(tok))
        else:
            finding_ids.add(tok.lower())
    return issue_nums, finding_ids


def parse_issue_record(issue_obj):
    """Extracts a normalized finding record from a GitHub Issue REST API object."""
    if not isinstance(issue_obj, dict) or "pull_request" in issue_obj:
        return None
    if str(issue_obj.get("state", "open")).lower() != "open":
        return None

    number = int(issue_obj.get("number") or 0)
    title = str(issue_obj.get("title") or "").strip()
    body = str(issue_obj.get("body") or "")
    labels = {str(l.get("name", "")).strip().lower() for l in (issue_obj.get("labels") or []) if isinstance(l, dict)}

    # Must be a CodeMender tracking issue
    if "codemender" not in labels and "codemender-finding-metadata" not in body and "finding id" not in body.lower():
        return None

    file_path = ""
    start_line = 0
    end_line = 0
    finding_id = ""
    cwe = ""
    vuln_type = ""
    severity = ""

    # 1. Authoritative embedded JSON metadata block
    m_meta = re.search(r"<!--\s*codemender-finding-metadata\s*\n(.*?)\n-->", body, re.DOTALL)
    if m_meta:
        try:
            meta = json.loads(m_meta.group(1))
            file_path = clean_file_path(meta.get("file", ""))
            start_line = int(meta.get("start_line") or 0)
            end_line = int(meta.get("end_line") or start_line)
            finding_id = str(meta.get("finding_id") or "").strip()[:8]
            cwe = str(meta.get("cwe") or "").strip()
            vuln_type = str(meta.get("vuln_type") or "").strip()
            if meta.get("severity"):
                severity = normalize_severity(meta.get("severity"))
        except Exception:
            pass

    # 2. Label authority for severity (reflects any manual triage overrides)
    for lbl in labels:
        if lbl.startswith("severity:"):
            severity = normalize_severity(lbl.split(":", 1)[1])
            break

    # 3. Markdown / title fallbacks
    if not finding_id:
        m_id = re.search(r"\*\*Finding ID\*\*\s*\|\s*`?([a-f0-9]{6,36})`?", body, re.I)
        if not m_id:
            m_id = re.search(r"\(([a-f0-9]{8})\)\s*$", title)
        if m_id:
            finding_id = m_id.group(1).strip()[:8]

    if not file_path:
        m_f = re.search(r"\|\s*\*\*(?:Vulnerable File|Target File|File|Location)\*\*\s*\|\s*\[?`?([^`\]\(\)\n\r]+)", body, re.I)
        if m_f:
            file_path = clean_file_path(m_f.group(1))
    if not file_path:
        m_tf = re.search(r"\bin\s+([^\s\(\)]+\.[a-zA-Z0-9]+)", title)
        if m_tf:
            file_path = clean_file_path(m_tf.group(1))

    if start_line <= 0:
        m_ln = re.search(r"\(L(\d+)(?:[–-]L?(\d+))?\)", body)
        if m_ln:
            start_line = int(m_ln.group(1))
            end_line = int(m_ln.group(2) or start_line)

    if not cwe:
        m_cwe = re.search(r"(CWE-\d+)", body, re.I)
        if m_cwe:
            cwe = m_cwe.group(1).upper()

    if not severity:
        m_sev = re.search(r"\|\s*\*\*Severity\*\*\s*\|\s*[^\n|]*?(CRITICAL|HIGH|MEDIUM|LOW|INFO)", body, re.I)
        severity = normalize_severity(m_sev.group(1)) if m_sev else "HIGH"

    if not finding_id:
        return None

    clean_title = re.sub(r"^\[CodeMender[^\]]*\]\s*", "", title)
    clean_title = re.sub(r"\s*\([a-f0-9]{8}\)\s*$", "", clean_title).strip()

    return {
        "issue_number": number,
        "finding_id": finding_id,
        "severity": severity,
        "file": file_path or "unknown",
        "start_line": start_line,
        "end_line": max(end_line, start_line),
        "cwe": cwe,
        "vuln_type": vuln_type,
        "title": clean_title,
        "labels": sorted(labels),
        "verified": "codemender:verified" in labels,
        "skip_reason": next((lbl for lbl in sorted(SKIP_LABELS) if lbl in labels), ""),
    }


def fetch_open_issues(repo):
    """Fetches all open GitHub issues for `repo` via paginated REST API."""
    items = []
    for page in range(1, 20):
        res = subprocess.run(
            ["gh", "api", f"repos/{repo}/issues?state=open&per_page=100&page={page}"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0 or not res.stdout.strip():
            break
        try:
            batch = json.loads(res.stdout)
        except Exception:
            break
        if not isinstance(batch, list) or not batch:
            break
        items.extend(batch)
        if len(batch) < 100:
            break
    return items


def filter_eligible_findings(records, allowed_severities, verified_only=False, target_path="", explicit_vuln_ids=""):
    """Applies severity, verified, path-prefix, explicit-ID, and idempotency skip filters."""
    explicit_issues, explicit_fids = parse_explicit_filter(explicit_vuln_ids)
    has_explicit = bool(explicit_issues or explicit_fids)

    tp = (target_path or "").strip().strip("/")
    use_path_filter = tp not in ("", ".", "all", "all (parallel)", "*", "root")

    eligible = []
    skipped = []
    for rec in records:
        if has_explicit:
            id_match = (rec["issue_number"] in explicit_issues) or any(
                rec["finding_id"].lower().startswith(f) for f in explicit_fids
            )
            if not id_match:
                continue
            eligible.append(rec)
            continue

        if rec.get("skip_reason"):
            skipped.append((rec, rec["skip_reason"]))
            continue
        if rec["severity"] not in allowed_severities:
            continue
        if verified_only and not rec.get("verified"):
            skipped.append((rec, "unverified"))
            continue
        if use_path_filter:
            f_clean = rec["file"].strip("/")
            if not (f_clean == tp or f_clean.startswith(tp + "/")):
                continue
        eligible.append(rec)

    return eligible, skipped


def _dir_has_manifest(abs_dir):
    if not abs_dir or not os.path.isdir(abs_dir):
        return False
    try:
        names = os.listdir(abs_dir)
    except Exception:
        return False
    for name in names:
        if name in MANIFEST_FILES or name.endswith((".csproj", ".sln", ".fsproj")):
            return True
    return False


def discover_component(file_path, workspace_dir=""):
    """
    Maps a repo-relative file path to its logical component/subsystem without hardcoding:
      1. Walks up from dirname(file_path) to nearest package/build manifest in workspace_dir.
      2. Recognizes `<manifest_dir>/<sublib_parent>/<sublib>` (e.g. `zlib/contrib/iostream2`)
         as its own sub-component so independent contrib utilities don't collide.
      3. Falls back cleanly to directory structure when no local manifest exists.
    """
    clean = clean_file_path(file_path)
    parts = [p for p in clean.split("/") if p]
    if len(parts) <= 1:
        # Root-level file (e.g., cJSON.c)
        stem = os.path.splitext(parts[0])[0] if parts else "root"
        return f"root/{stem}"

    # Check if path passes through a sub-library container like `zlib/contrib/iostream2/...`
    for idx, seg in enumerate(parts[:-1]):
        if seg.lower() in SUBLIB_PARENTS and idx + 1 < len(parts) - 1:
            return "/".join(parts[: idx + 2])

    # Walk up directory tree for nearest build/package manifest
    if workspace_dir and os.path.isdir(workspace_dir):
        cur_parts = parts[:-1]
        while cur_parts:
            rel_dir = "/".join(cur_parts)
            if _dir_has_manifest(os.path.join(workspace_dir, rel_dir)):
                return rel_dir
            cur_parts = cur_parts[:-1]

    # Fallback: top 2 directory segments (or 1 if shallow)
    dir_parts = parts[:-1]
    return "/".join(dir_parts[:2])


def stem_bucket(file_path):
    """Derives a cohesive filename-prefix bucket inside a large component (e.g. `gelf_`, `libelf_ar`)."""
    base = os.path.basename(file_path)
    stem, ext = os.path.splitext(base)
    if ext.lower() in HEADER_EXTS:
        # Strip leading underscore so `_libelf.h` groups with `libelf_ar.c`
        return "__header__"
    tokens = [t for t in re.split(r"[_\-.]+", stem.lower()) if t]
    if len(tokens) >= 2 and tokens[0] in ("libelf", "elf", "test", "net", "http", "auth"):
        return f"{tokens[0]}_{tokens[1]}"
    return tokens[0] if tokens else stem.lower()


def is_header_file(file_path):
    return os.path.splitext(file_path)[1].lower() in HEADER_EXTS


def sort_findings_within_group(findings):
    """
    Deterministic execution order inside a single remediation branch:
      1. Header files (`.h`/`.hpp`) before implementation files
      2. Within a file (or across files): CRITICAL -> HIGH -> MEDIUM, verified first,
         wider line span first (fixes outer bug before nested overlap), then higher
         start_line first (bottom-to-top preserves line offsets for earlier hunks).
    """
    def key(f):
        span = max(0, int(f.get("end_line") or 0) - int(f.get("start_line") or 0))
        return (
            0 if is_header_file(f["file"]) else 1,
            SEVERITY_RANK.get(f["severity"], 2),
            0 if f.get("verified") else 1,
            f["file"],
            -span,
            -int(f.get("start_line") or 0),
            int(f.get("issue_number") or 0),
        )
    return sorted(findings, key=key)


def slugify(text, max_len=42):
    s = re.sub(r"[^a-zA-Z0-9]+", "-", str(text or "").lower()).strip("-")
    s = re.sub(r"-{2,}", "-", s)
    if not s:
        s = "group"
    return s[:max_len].rstrip("-")


def _pack_file_units(file_units, max_per_pr):
    """
    Packs whole file units (list of `(file_path, findings_list)`) into chunks of
    <= `max_per_pr` findings without EVER splitting a file unit across chunks.
    """
    # Keep headers attached to the largest / archive cluster first
    headers = [u for u in file_units if is_header_file(u[0])]
    sources = [u for u in file_units if not is_header_file(u[0])]

    # Group sources by stem prefix so sister files (e.g. gelf_*.c, libelf_ar*.c) stay together
    by_prefix = defaultdict(list)
    for u in sources:
        by_prefix[stem_bucket(u[0])].append(u)

    # Attach any directory headers to the matching stem bucket (e.g. _libelf.h -> libelf_ar),
    # falling back to the largest bucket if no stem prefix matches.
    ordered_buckets = sorted(
        by_prefix.items(),
        key=lambda kv: (-sum(len(u[1]) for u in kv[1]), kv[0]),
    )
    if headers:
        if ordered_buckets:
            for hdr in headers:
                h_stem = re.sub(r"^_+", "", os.path.splitext(os.path.basename(hdr[0]))[0].lower())
                target_idx = 0
                for b_idx, (b_key, _) in enumerate(ordered_buckets):
                    if h_stem and (b_key.startswith(h_stem) or h_stem.startswith(b_key)):
                        target_idx = b_idx
                        break
                k, u_list = ordered_buckets[target_idx]
                ordered_buckets[target_idx] = (k, [hdr] + u_list)
        else:
            ordered_buckets.append(("headers", headers))

    chunks = []
    leftovers = []

    for prefix, units in ordered_buckets:
        # Sort units largest-first within prefix (headers stay at index 0)
        hdrs = [u for u in units if is_header_file(u[0])]
        srcs = sorted([u for u in units if not is_header_file(u[0])], key=lambda u: (-len(u[1]), u[0]))
        ordered = hdrs + srcs
        total = sum(len(u[1]) for u in ordered)

        if total < max_per_pr and len(ordered_buckets) > 1 and not hdrs:
            leftovers.extend(ordered)
            continue

        cur = []
        cur_count = 0
        for u in ordered:
            sz = len(u[1])
            if cur and cur_count + sz > max_per_pr:
                if cur_count < max_per_pr and len(cur) == 1 and is_header_file(cur[0][0]):
                    # Keep small header spill available to bin-pack with sibling files instead of creating a 1-issue PR
                    leftovers.extend(cur)
                else:
                    chunks.append((prefix, cur))
                cur = [u]
                cur_count = sz
            else:
                cur.append(u)
                cur_count += sz
        if cur:
            if cur_count < max_per_pr and len(ordered_buckets) > 1 and not any(len(u[1]) >= max_per_pr for u in cur):
                leftovers.extend(cur)
            else:
                chunks.append((prefix, cur))

    # First-Fit Decreasing bin-pack remaining small buckets together (headers first)
    if leftovers:
        leftovers.sort(key=lambda u: (0 if is_header_file(u[0]) else 1, -len(u[1]), u[0]))
        bins = []
        for u in leftovers:
            sz = len(u[1])
            placed = False
            for b in bins:
                if b["count"] + sz <= max_per_pr:
                    b["units"].append(u)
                    b["count"] += sz
                    placed = True
                    break
            if not placed:
                bins.append({"units": [u], "count": sz})
        for b in bins:
            non_hdr = [u for u in b["units"] if not is_header_file(u[0])]
            dom = stem_bucket((non_hdr or b["units"])[0][0])
            chunks.append((dom, b["units"]))

    return chunks


def build_groups(eligible_findings, strategy="per_component", max_per_pr=5, workspace_dir=""):
    """Groups eligible findings according to strategy while enforcing the file-lock invariant."""
    if not eligible_findings:
        return []

    raw_groups = []  # list of (label, findings_list)

    if strategy == "per_issue":
        for f in sort_findings_within_group(eligible_findings):
            label = f"issue-{f['issue_number']}-{f['finding_id']}"
            raw_groups.append((label, [f]))

    elif strategy == "single_pr":
        ordered = sort_findings_within_group(eligible_findings)
        raw_groups.append(("all", ordered[:max_per_pr]))

    elif strategy == "per_file":
        by_file = defaultdict(list)
        for f in eligible_findings:
            by_file[f["file"]].append(f)
        for fp, flist in sorted(by_file.items()):
            raw_groups.append((fp, flist))

    else:  # per_component (default)
        by_comp = defaultdict(list)
        for f in eligible_findings:
            comp = discover_component(f["file"], workspace_dir=workspace_dir)
            by_comp[comp].append(f)

        for comp, comp_findings in sorted(by_comp.items()):
            by_file = defaultdict(list)
            for f in comp_findings:
                by_file[f["file"]].append(f)
            file_units = sorted(by_file.items(), key=lambda kv: (-len(kv[1]), kv[0]))

            if len(comp_findings) <= max_per_pr:
                raw_groups.append((comp, comp_findings))
            else:
                packed = _pack_file_units(file_units, max_per_pr)
                for prefix, units in packed:
                    flat = [f for _, fl in units for f in fl]
                    label = f"{comp}-{prefix}" if prefix and prefix not in comp else comp
                    raw_groups.append((label, flat))

    # Assign unique deterministic slugs, sort highest-severity groups first
    used_slugs = defaultdict(int)
    groups = []
    # Sort raw groups so Critical-bearing groups execute first
    raw_groups.sort(
        key=lambda g: (
            min(SEVERITY_RANK.get(f["severity"], 2) for f in g[1]),
            -len(g[1]),
            g[0],
        )
    )

    for label, flist in raw_groups:
        ordered_flist = sort_findings_within_group(flist)
        base_slug = slugify(label)
        used_slugs[base_slug] += 1
        slug = base_slug if used_slugs[base_slug] == 1 else f"{base_slug}-{used_slugs[base_slug]}"
        sevs = sorted({f["severity"] for f in ordered_flist}, key=lambda s: SEVERITY_RANK.get(s, 9))
        files = list(dict.fromkeys(f["file"] for f in ordered_flist))
        groups.append({
            "group_id": slug,
            "label": label,
            "branch": f"codemender/fix-batch-{slug}",
            "highest_severity": sevs[0] if sevs else "HIGH",
            "severities": sevs,
            "files": files,
            "finding_count": len(ordered_flist),
            "findings": ordered_flist,
        })

    return groups


def render_plan_markdown(plan):
    """Renders a clean Markdown preview table for GitHub Actions Job Summary (zero emoji)."""
    groups = plan.get("groups", [])
    skipped = plan.get("skipped_count", 0)
    lines = [
        "## CodeMender Batch Remediation Plan",
        "",
        "| Parameter | Value |",
        "| :--- | :--- |",
        f"| **Repository** | `{plan.get('repo', '')}` (`{plan.get('ref', 'main')}`) |",
        f"| **Grouping Strategy** | `{plan.get('strategy')}` (max `{plan.get('max_findings_per_pr')}`/PR) |",
        f"| **Severities** | `{', '.join(sorted(plan.get('allowed_severities', []), key=lambda s: SEVERITY_RANK.get(s, 9)))}` {'(verified only)' if plan.get('verified_only') else ''} |",
        f"| **Mode** | `{'DRY RUN (preview only)' if plan.get('dry_run') else 'EXECUTE'}` |",
        f"| **Eligible Findings** | **{plan.get('total_findings', 0)}** across **{len(groups)}** planned PR(s) *(skipped {skipped} already fixed/dismissed)* |",
        "",
    ]

    if not groups:
        lines.append("No eligible open findings matched the selected filters.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "### Planned Remediation Pull Requests",
        "",
        "| # | Group / Branch | Highest Severity | Issues (Execution Order) | Target Files | Count |",
        "| ---: | :--- | :--- | :--- | :--- | ---: |",
    ])
    for idx, g in enumerate(groups, 1):
        issue_refs = ", ".join(f"#{f['issue_number']} (`{f['finding_id']}`)" for f in g["findings"])
        files_str = ", ".join(f"`{fp}`" for fp in g["files"][:4])
        if len(g["files"]) > 4:
            files_str += f" (+{len(g['files']) - 4} more)"
        lines.append(
            f"| {idx} | `{g['branch']}` | **{g['highest_severity']}** | {issue_refs} | {files_str} | {g['finding_count']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Build deterministic grouped PR plan for CodeMender batch remediation.")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--ref", default="main")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--severities", default="critical,high")
    parser.add_argument("--grouping", default="per_component (max 5/PR)")
    parser.add_argument("--target-path", default="all")
    parser.add_argument("--vuln-id", default="")
    parser.add_argument("--dry-run", default="false")
    parser.add_argument("--out-plan", required=True)
    parser.add_argument("--out-summary", default="")
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    args = parser.parse_args()

    strategy, max_per_pr = parse_grouping_option(args.grouping)
    allowed_sevs, verified_only = parse_severity_option(args.severities)
    dry_run = str(args.dry_run).strip().lower() in ("true", "1", "yes")

    raw_issues = fetch_open_issues(args.repo)
    parsed = [r for r in (parse_issue_record(i) for i in raw_issues) if r is not None]
    eligible, skipped = filter_eligible_findings(
        parsed,
        allowed_severities=allowed_sevs,
        verified_only=verified_only,
        target_path=args.target_path,
        explicit_vuln_ids=args.vuln_id,
    )
    groups = build_groups(eligible, strategy=strategy, max_per_pr=max_per_pr, workspace_dir=args.workspace)

    plan = {
        "repo": args.repo,
        "ref": args.ref,
        "strategy": strategy,
        "max_findings_per_pr": max_per_pr,
        "allowed_severities": sorted(allowed_sevs, key=lambda s: SEVERITY_RANK.get(s, 9)),
        "verified_only": verified_only,
        "target_path": args.target_path,
        "vuln_id_filter": args.vuln_id,
        "dry_run": dry_run,
        "total_open_cm_issues": len(parsed),
        "total_findings": sum(g["finding_count"] for g in groups),
        "skipped_count": len(skipped),
        "groups": groups,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.out_plan)), exist_ok=True)
    with open(args.out_plan, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)

    summary_md = render_plan_markdown(plan)
    if args.out_summary:
        with open(args.out_summary, "w", encoding="utf-8") as sf:
            sf.write(summary_md)
    print(summary_md)

    group_ids = [] if dry_run else [g["group_id"] for g in groups]
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as go:
            go.write(f"batch_groups={json.dumps(group_ids)}\n")
            go.write(f"has_groups={'true' if group_ids else 'false'}\n")
            go.write(f"planned_group_count={len(groups)}\n")
            go.write(f"planned_finding_count={plan['total_findings']}\n")


if __name__ == "__main__":
    main()

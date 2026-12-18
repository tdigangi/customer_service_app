#!/usr/bin/env python3
"""
Stage 1 Parallel Initial Scan Planner (`worker/plan_scan_shards.py`)

Runs inside a Cloud Run `codemender-worker` (`CM_ACTION=plan-scan`) on a lightweight
`--filter=blob:none --no-checkout` metadata clone:
  1. Warms the GCS `_repo_profiles/<repo>/profile-<hash>.tar.zst` cache once up front
     so parallel shard workers get an instant cache hit.
  2. Discovers logical package/plugin/component roots from `git ls-tree -r HEAD`.
  3. Produces a deterministic sharded scan plan (`scan-plan.json` + `scan-plan.md`):
     - Small repos (<= 250 prod files): 1 shard (`.`), `deep_workers=6`
     - Large repos (251 - 2,500 prod files): 2..8 balanced LPT shards, 1 wave (`max-parallel: 8`)
     - Mega-monorepos (> 2,500 prod files, e.g. Kibana):
       * `auto` / `attack_surface_top_k` (default): ranks packages by security attack surface
         (`routes`, `auth`, `upload`, `download`, `plugin`, `connector`, `webhook`, `proxy`,
         `archive`, `parser`, `exec`, `crypto`, `graphql`, `sql`) and packs top packages into
         **8 parallel shards** (`max-parallel: 8`, `deep_workers=2` -> 16 global sessions).
       * `full_sharded_sweep`: bin-packs all production packages into balanced shards (~300 files/shard).
"""

import argparse
import json
import math
import os
import re
import subprocess
import sys
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import monorepo_profile

HIGH_RISK_TOKENS = {
    "auth": 6,
    "authn": 6,
    "authz": 6,
    "oauth": 6,
    "saml": 6,
    "oidc": 6,
    "jwt": 5,
    "session": 4,
    "token": 4,
    "security": 5,
    "acl": 5,
    "rbac": 5,
    "privilege": 5,
    "impersonate": 6,
    "tenant": 4,
    "sandbox": 5,
    "crypto": 4,
    "secret": 4,
    "route": 5,
    "routes": 5,
    "router": 5,
    "endpoint": 5,
    "servlet": 6,
    "servlets": 6,
    "filter": 4,
    "interceptor": 5,
    "processor": 5,
    "spoke": 5,
    "api": 4,
    "http": 5,
    "graphql": 5,
    "grpc": 4,
    "rpc": 4,
    "controller": 4,
    "handler": 4,
    "handlers": 4,
    "middleware": 4,
    "webhook": 6,
    "webhooks": 6,
    "connector": 6,
    "connectors": 6,
    "action": 3,
    "actions": 3,
    "proxy": 6,
    "ssrf": 6,
    "fetch": 4,
    "download": 6,
    "upload": 6,
    "import": 5,
    "export": 3,
    "archive": 6,
    "zip": 6,
    "tar": 5,
    "unzip": 6,
    "extract": 5,
    "plugin": 4,
    "plugins": 3,
    "install": 5,
    "fleet": 4,
    "agent": 3,
    "ingest": 4,
    "parser": 5,
    "deserialize": 6,
    "xml": 5,
    "xslt": 6,
    "xpath": 6,
    "jaxb": 5,
    "xstream": 6,
    "yaml": 3,
    "template": 5,
    "jelly": 6,
    "velocity": 5,
    "freemarker": 5,
    "render": 3,
    "script": 4,
    "scripting": 5,
    "evaluator": 6,
    "expression": 5,
    "rhino": 6,
    "groovy": 5,
    "ognl": 6,
    "spel": 6,
    "reflection": 5,
    "classloader": 6,
    "jndi": 6,
    "ldap": 6,
    "jdbc": 5,
    "eval": 6,
    "exec": 6,
    "shell": 6,
    "command": 5,
    "spawn": 6,
    "sql": 5,
    "query": 4,
    "esql": 4,
    "saved_objects": 4,
    "server": 3,
}

LOW_PRIORITY_UI_TOKENS = {
    "public",
    "components",
    "containers",
    "styles",
    "theme",
    "icons",
    "i18n",
    "translations",
}

CONTAINER_DIRS = {
    "packages",
    "plugins",
    "apps",
    "services",
    "modules",
    "contrib",
    "crates",
    "cmd",
    "internal",
    "pkg",
    "libs",
}


def normalize_strategy(raw: str) -> str:
    s = (raw or "auto").strip().lower()
    if "full" in s:
        return "full_sharded_sweep"
    if "attack" in s or "top" in s:
        return "attack_surface_top_k"
    return "auto"


def discover_component_for_tree_file(rel_path: str, manifest_dirs: set) -> str:
    """
    Maps a repo-relative production file path to its cohesive package/plugin/component directory.
    """
    parts = [p for p in rel_path.strip("/").split("/") if p]
    if len(parts) <= 1:
        return "."

    # Walk upward from file's parent directory to nearest manifest directory
    cur = parts[:-1]
    while cur:
        cand = "/".join(cur)
        if cand in manifest_dirs:
            # Avoid collapsing everything to repo root if a top-level package.json exists
            if cand != ".":
                return cand
        cur = cur[:-1]

    # Recognize common monorepo container directories (e.g. `x-pack/plugins/<name>`, `packages/<name>`)
    for idx, seg in enumerate(parts[:-1]):
        if seg.lower() in CONTAINER_DIRS and idx + 1 < len(parts) - 1:
            return "/".join(parts[: idx + 2])

    return "/".join(parts[: min(2, len(parts) - 1)])


def parse_extra_risk_tokens(raw=None) -> dict:
    """Parses comma-separated `token` or `token:weight` entries (clamped 1..10) from arg or `EXTRA_RISK_TOKENS`."""
    if raw is None:
        raw = os.environ.get("EXTRA_RISK_TOKENS", "")
    parsed = {}
    for item in str(raw).split(","):
        piece = item.strip()
        if not piece:
            continue
        if ":" in piece:
            name_part, weight_part = piece.split(":", 1)
            try:
                weight = int(weight_part.strip())
            except ValueError:
                weight = 5
        else:
            name_part, weight = piece, 5
        tok = name_part.strip().lower()
        if tok and re.match(r"^[a-z0-9_]+$", tok):
            parsed[tok] = max(1, min(10, weight))
    return parsed


def score_component_attack_surface(component_path: str, prod_files: list, risk_tokens: dict = None) -> float:
    """
    Computes a deterministic security-surface priority score for a component based on
    path/filename sink & boundary signals (server routes, auth, connectors, archives, Downloads, exec).
    """
    if risk_tokens is None:
        extra = parse_extra_risk_tokens()
        weights = {**HIGH_RISK_TOKENS, **extra} if extra else HIGH_RISK_TOKENS
    else:
        weights = risk_tokens
    comp_tokens = [t for t in re.split(r"[/_\-.]+", component_path.lower()) if t]
    dir_score = 0.0
    for tok in comp_tokens:
        dir_score += weights.get(tok, 0)
        if tok in LOW_PRIORITY_UI_TOKENS:
            dir_score -= 1.5

    file_bonus = 0.0
    high_risk_file_hits = 0
    server_files = 0
    for fp in prod_files:
        low_fp = fp.lower()
        if (
            "/server/" in low_fp
            or low_fp.startswith("server/")
            or "/src/main/java/" in low_fp
            or low_fp.startswith("src/main/java/")
            or "/src/main/kotlin/" in low_fp
            or low_fp.startswith("src/main/kotlin/")
            or "/src/main/groovy/" in low_fp
            or low_fp.startswith("src/main/groovy/")
        ):
            server_files += 1
        base = os.path.splitext(os.path.basename(low_fp))[0]
        ftoks = [t for t in re.split(r"[_\-.]+", base) if t]
        f_pts = sum(weights.get(t, 0) for t in ftoks)
        if f_pts >= 5:
            high_risk_file_hits += 1
            file_bonus += min(f_pts, 12)

    has_public_ui = "/public/" in f"/{component_path.lower()}/" and "/server/" not in f"/{component_path.lower()}/"
    server_ratio = server_files / max(1, len(prod_files))
    hit_density = high_risk_file_hits / max(4, len(prod_files))
    density_bonus = (file_bonus / max(4.0, len(prod_files))) * 8.0
    total = dir_score * 2.5 + density_bonus + (hit_density * 35.0) + (server_ratio * 12.0)
    if has_public_ui:
        total *= 0.25
    return round(max(0.1, total), 2)


def refine_oversized_component(component_path: str, prod_files: list, max_files_per_unit: int = 85) -> list:
    """
    Recursively splits oversized package/plugin trees (`> max_files_per_unit` files) deeper along
    directory boundaries so `server/routes` vs `public/components` separate cleanly and every
    shard unit stays bounded (~15–85 files).
    """
    if len(prod_files) <= max_files_per_unit or component_path == ".":
        return [(component_path, prod_files)]

    prefix = component_path.rstrip("/") + "/"
    sub_buckets = defaultdict(list)
    root_direct = []
    for fp in prod_files:
        if not fp.startswith(prefix):
            root_direct.append(fp)
            continue
        rem = fp[len(prefix) :]
        if "/" in rem:
            first_seg = rem.split("/", 1)[0]
            sub_buckets[f"{component_path}/{first_seg}"].append(fp)
        else:
            root_direct.append(fp)

    if not sub_buckets:
        return [(component_path, prod_files)]

    units = []
    for sub_p, sub_f in sorted(sub_buckets.items()):
        if len(sub_f) > max_files_per_unit:
            units.extend(refine_oversized_component(sub_p, sub_f, max_files_per_unit=max_files_per_unit))
        else:
            units.append((sub_p, sub_f))

    # Never emit parent `component_path` alongside sub-buckets (`cm find <dir>` is recursive);
    # emit substantial root-level files individually instead.
    for fp in root_direct:
        base = os.path.basename(fp).lower()
        if base not in ("index.ts", "index.tsx", "index.js", "public.ts", "server.ts"):
            units.append((fp, [fp]))
    return units


def compute_deep_workers_for_wave(num_shards: int, max_parallel: int = 8, global_session_target: int = 16) -> int:
    """
    Sizes `DEEP_WORKERS` per shard so `min(num_shards, max_parallel) * deep_workers <= global_session_target`,
    preventing Vertex AI Gemini 4 queue saturation while maximizing throughput.
    """
    active = max(1, min(int(num_shards), int(max_parallel)))
    if active == 1:
        return 6
    per_shard = max(2, global_session_target // active)
    return min(6, per_shard)


def lpt_bin_pack_units(units: list, num_shards: int) -> list:
    """
    Longest-Processing-Time (LPT) greedy bin-packing of `(target_path, file_count, score)` units
    into `num_shards` balanced shards.
    """
    k = max(1, min(int(num_shards), len(units)))
    shards = [
        {"shard_index": i + 1, "target_paths": [], "estimated_files": 0, "surface_score": 0.0}
        for i in range(k)
    ]
    sorted_units = sorted(units, key=lambda u: (-u["file_count"], -u["score"], u["path"]))
    for u in sorted_units:
        # Pick shard with fewest estimated files (tie-break by fewest paths, then shard_index)
        lightest = min(shards, key=lambda s: (s["estimated_files"], len(s["target_paths"]), s["shard_index"]))
        lightest["target_paths"].append(u["path"])
        lightest["estimated_files"] += u["file_count"]
        lightest["surface_score"] = round(lightest["surface_score"] + u["score"], 2)

    result = []
    for s in shards:
        if not s["target_paths"]:
            continue
        idx = len(result) + 1
        s["shard_id"] = f"shard-{idx:02d}"
        s["target_paths"].sort()
        result.append(s)
    return result


def build_scan_plan(
    repo: str,
    ref: str,
    entries: list,
    strategy: str = "auto",
    max_parallel: int = 8,
    top_k_shards: int = 8,
    target_files_per_top_shard: int = 75,
) -> dict:
    """
    Builds the complete Stage 1 sharded scan plan dictionary from `(rel_path, sha)` tree entries.
    """
    eff_strategy = normalize_strategy(strategy)
    all_paths_set = {p for p, _ in entries}

    # Polyglot demo repo sharding: 1 parallel shard per apps/<service>/ (with legacy dvga/juice-shop fallback)
    is_polyglot_demo = (
        repo == "cloud-gtm/codemender-actions-demo"
        or repo.endswith("/codemender-actions-demo")
        or repo.endswith("/codemender-demo-staging")
    )
    if is_polyglot_demo:
        app_dirs = sorted(
            {
                f"apps/{p.split('/', 2)[1]}"
                for p in all_paths_set
                if p.startswith("apps/") and len(p.split("/")) >= 3
            }
        )
        if not app_dirs and any(p.startswith("dvga/") for p in all_paths_set):
            app_dirs = [d for d in ("dvga", "juice-shop") if any(p.startswith(f"{d}/") for p in all_paths_set)]

        demo_shards = []
        for app_dir in app_dirs:
            cnt = sum(
                1
                for p in all_paths_set
                if p.startswith(f"{app_dir}/") and monorepo_profile.is_pruned_production_file(p)
            )
            if cnt > 0:
                idx = len(demo_shards) + 1
                slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", os.path.basename(app_dir)).strip("-") or f"app-{idx}"
                demo_shards.append(
                    {
                        "shard_id": f"shard-{idx:02d}-{slug}",
                        "shard_index": idx,
                        "target_paths": [app_dir],
                        "estimated_files": cnt,
                        "surface_score": 100.0,
                    }
                )
            if len(demo_shards) >= max(1, max_parallel):
                break
        if demo_shards:
            dw = compute_deep_workers_for_wave(len(demo_shards), max_parallel=max_parallel)
            for s in demo_shards:
                s["deep_workers"] = dw
            return {
                "repo": repo,
                "ref": ref,
                "scale_tier": "demo_multi_app",
                "requested_strategy": strategy,
                "effective_strategy": "demo_apps",
                "total_tracked_files": len(entries),
                "total_prod_files": sum(s["estimated_files"] for s in demo_shards),
                "selected_prod_files": sum(s["estimated_files"] for s in demo_shards),
                "max_parallel": max_parallel,
                "deep_workers_per_shard": dw,
                "shards": demo_shards,
            }

    prod_files = [p for p, _ in entries if monorepo_profile.is_pruned_production_file(p)]
    scale_info = monorepo_profile.classify_repo_scale(len(entries), len(prod_files))
    tier = scale_info["scale_tier"]

    # Tier 1: Small / Medium repos (<= 250 prod files) -> Single root scan, zero sharding overhead
    if len(prod_files) <= 250:
        dw = 6
        shard = {
            "shard_id": "shard-01",
            "shard_index": 1,
            "target_paths": ["."],
            "estimated_files": len(prod_files),
            "surface_score": 100.0,
            "deep_workers": dw,
        }
        return {
            "repo": repo,
            "ref": ref,
            "scale_tier": tier,
            "requested_strategy": strategy,
            "effective_strategy": "single_worker_full",
            "total_tracked_files": len(entries),
            "total_prod_files": len(prod_files),
            "selected_prod_files": len(prod_files),
            "max_parallel": max_parallel,
            "deep_workers_per_shard": dw,
            "shards": [shard],
        }

    # Discover package/component boundaries across the repository
    manifest_dirs = set()
    for p, _ in entries:
        if os.path.basename(p) in monorepo_profile.MANIFEST_FILENAMES:
            d = os.path.dirname(p)
            if d:
                manifest_dirs.add(d)

    raw_components = defaultdict(list)
    for fp in prod_files:
        comp = discover_component_for_tree_file(fp, manifest_dirs)
        raw_components[comp].append(fp)

    # Split oversized components (>120 files) one level deeper so server/ vs public/ separate cleanly
    units = []
    root_loose_files = []
    for comp, files in sorted(raw_components.items()):
        if comp == ".":
            root_loose_files.extend(files)
            continue
        for sub_path, sub_files in refine_oversized_component(comp, files, max_files_per_unit=85):
            units.append(
                {
                    "path": sub_path,
                    "file_count": len(sub_files),
                    "score": score_component_attack_surface(sub_path, sub_files),
                }
            )

    if root_loose_files:
        # Include top-level loose files only if there are no sub-units, otherwise pack explicit root files/dirs
        top_dirs = defaultdict(list)
        for fp in root_loose_files:
            if "/" in fp:
                top_dirs[fp.split("/", 1)[0]].append(fp)
            else:
                top_dirs[fp].append(fp)
        for td, tfiles in sorted(top_dirs.items()):
            units.append(
                {
                    "path": td,
                    "file_count": len(tfiles),
                    "score": score_component_attack_surface(td, tfiles),
                }
            )

    # Tier 2: Large repos (251 - 2,500 prod files) -> Full coverage across 2..8 shards in 1 wave
    if len(prod_files) <= 2500:
        desired_shards = min(max_parallel, max(2, math.ceil(len(prod_files) / 250)))
        shards = lpt_bin_pack_units(units, desired_shards)
        dw = compute_deep_workers_for_wave(len(shards), max_parallel=max_parallel)
        for s in shards:
            s["deep_workers"] = dw
        return {
            "repo": repo,
            "ref": ref,
            "scale_tier": tier,
            "requested_strategy": strategy,
            "effective_strategy": "sharded_full",
            "total_tracked_files": len(entries),
            "total_prod_files": len(prod_files),
            "selected_prod_files": sum(s["estimated_files"] for s in shards),
            "max_parallel": max_parallel,
            "deep_workers_per_shard": dw,
            "shards": shards,
        }

    # Tier 3: Mega-Monorepo (> 2,500 prod files, e.g. Kibana)
    if eff_strategy == "full_sharded_sweep":
        desired_shards = max(top_k_shards, math.ceil(len(prod_files) / 300))
        shards = lpt_bin_pack_units(units, desired_shards)
        dw = compute_deep_workers_for_wave(len(shards), max_parallel=max_parallel)
        for s in shards:
            s["deep_workers"] = dw
        return {
            "repo": repo,
            "ref": ref,
            "scale_tier": tier,
            "requested_strategy": strategy,
            "effective_strategy": "full_sharded_sweep",
            "total_tracked_files": len(entries),
            "total_prod_files": len(prod_files),
            "selected_prod_files": sum(s["estimated_files"] for s in shards),
            "max_parallel": max_parallel,
            "deep_workers_per_shard": dw,
            "shards": shards,
        }

    # Default for Mega-Monorepo (`auto` -> `attack_surface_top_k`):
    # Rank units by security attack-surface score, select top packages up to `top_k_shards * target_files_per_top_shard`
    # (~600 high-risk server/route/auth/connector/upload/archive files), and bin-pack into 1 wave of 8 shards!
    ranked_units = sorted(units, key=lambda u: (-u["score"], -u["file_count"], u["path"]))
    budget_files = top_k_shards * target_files_per_top_shard
    selected_units = []
    running_files = 0
    selected_prefixes = []

    for u in ranked_units:
        # Skip if already covered by a parent or child path in selected_units
        p = u["path"].rstrip("/")
        if any(p == sp or p.startswith(sp + "/") or sp.startswith(p + "/") for sp in selected_prefixes):
            continue
        if len(selected_units) >= top_k_shards and running_files + u["file_count"] > budget_files:
            continue
        selected_units.append(u)
        selected_prefixes.append(p)
        running_files += u["file_count"]
        if running_files >= budget_files and len(selected_units) >= top_k_shards:
            break

    if not selected_units:
        selected_units = ranked_units[:top_k_shards]

    shards = lpt_bin_pack_units(selected_units, top_k_shards)
    dw = compute_deep_workers_for_wave(len(shards), max_parallel=max_parallel)
    for s in shards:
        s["deep_workers"] = dw

    return {
        "repo": repo,
        "ref": ref,
        "scale_tier": tier,
        "requested_strategy": strategy,
        "effective_strategy": "attack_surface_top_k",
        "total_tracked_files": len(entries),
        "total_prod_files": len(prod_files),
        "selected_prod_files": sum(s["estimated_files"] for s in shards),
        "total_discovered_components": len(units),
        "selected_components": len(selected_units),
        "max_parallel": max_parallel,
        "deep_workers_per_shard": dw,
        "shards": shards,
    }


def render_scan_plan_markdown(plan: dict, profile_summary: dict = None) -> str:
    """Renders a clean GitHub Step Summary Markdown overview of the sharded scan plan."""
    shards = plan.get("shards") or []
    cache_note = ""
    if profile_summary:
        cache_note = (
            f" | Profile Cache: `{profile_summary.get('cache_status', 'ready')}` "
            f"(`{profile_summary.get('manifest_hash', '')}`, {profile_summary.get('node_alias_count', 0)} JS/TS aliases)"
        )

    lines = [
        "## 🛡️ CodeMender Parallel Scan Execution Plan",
        "",
        f"- **Repository:** `{plan['repo']}@{plan['ref']}` | **Scale Tier:** `{plan['scale_tier']}`{cache_note}",
        f"- **Strategy:** `{plan['effective_strategy']}` | **Parallel Shards:** **{len(shards)}** (`max-parallel: {plan['max_parallel']}`, `DEEP_WORKERS={plan['deep_workers_per_shard']}`/shard)",
        f"- **Candidate Scope:** **{plan['selected_prod_files']:,}** / {plan['total_prod_files']:,} production source files ({plan['total_tracked_files']:,} total tracked files)",
        "",
        "| Shard | Deep Workers | Est. Prod Files | Surface Priority | Assigned Component Paths |",
        "| :--- | :---: | ---: | ---: | :--- |",
    ]
    for s in shards:
        paths = s.get("target_paths") or []
        shown = ", ".join(f"`{p}`" for p in paths[:4])
        if len(paths) > 4:
            shown += f" *(+{len(paths) - 4} more)*"
        lines.append(
            f"| `{s['shard_id']}` | {s.get('deep_workers', plan['deep_workers_per_shard'])} | "
            f"{s['estimated_files']} | {s.get('surface_score', 0):.1f} | {shown} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CodeMender Parallel Scan Shard Planner")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--ref", default="main")
    parser.add_argument("--strategy", default="auto")
    parser.add_argument("--max-parallel", type=int, default=8)
    parser.add_argument("--top-k-shards", type=int, default=8)
    parser.add_argument("--bucket", default=os.environ.get("ARTIFACTS_BUCKET", ""))
    parser.add_argument("--scan-run-id", default=os.environ.get("SCAN_RUN_ID", ""))
    parser.add_argument("--cm-home", default=os.environ.get("CM_HOME", "/root/.codemender"))
    parser.add_argument("--out-plan", required=True)
    parser.add_argument("--out-summary", required=True)
    args = parser.parse_args(argv)

    # 1. Warm the GCS repo profile cache once up front!
    profile_summary = monorepo_profile.build_or_hydrate_profile(
        workspace_dir=args.workspace,
        repo=args.repo,
        bucket=args.bucket,
        cm_home=args.cm_home,
        install_repo_configs=False,
    )

    # 2. Build deterministic shard plan from git tree
    entries = monorepo_profile.list_git_tree_entries(args.workspace)
    plan = build_scan_plan(
        repo=args.repo,
        ref=args.ref,
        entries=entries,
        strategy=args.strategy,
        max_parallel=args.max_parallel,
        top_k_shards=args.top_k_shards,
    )
    plan["manifest_hash"] = profile_summary.get("manifest_hash", "")
    plan["profile_gcs_uri"] = profile_summary.get("gcs_uri", "")

    summary_md = render_scan_plan_markdown(plan, profile_summary)

    os.makedirs(os.path.dirname(os.path.abspath(args.out_plan)), exist_ok=True)
    with open(args.out_plan, "w", encoding="utf-8") as f:
        json.dump(plan, f, indent=2)
    with open(args.out_summary, "w", encoding="utf-8") as f:
        f.write(summary_md)

    if args.bucket and args.scan_run_id:
        gcs_base = f"gs://{args.bucket}/{args.repo}/scans/{args.scan_run_id}"
        subprocess.run(["gcloud", "storage", "cp", args.out_plan, f"{gcs_base}/scan-plan.json"], check=False)
        subprocess.run(["gcloud", "storage", "cp", args.out_summary, f"{gcs_base}/scan-plan.md"], check=False)
        print(f"📤 Uploaded sharded scan plan ({len(plan['shards'])} shard(s)) to {gcs_base}/scan-plan.json")

    return 0


if __name__ == "__main__":
    sys.exit(main())

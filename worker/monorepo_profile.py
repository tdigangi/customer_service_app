#!/usr/bin/env python3
"""
CodeMender Monorepo Environment Profiler & GCS Cache ("Prepare Once, Reuse Everywhere")

Computes a deterministic manifest fingerprint for a repository (supporting both checked-out
working trees and `--filter=blob:none --no-checkout` bare/metadata clones), hydrates or
builds a reusable CodeMender environment profile in Google Cloud Storage
(`gs://<bucket>/_repo_profiles/<repo>/profile-<hash>.tar.zst`), installs Tier-0
`.codemender/config.yaml` + `.codemender/command_policy.yaml` rules, generates a Node.js
v24 `module.registerHooks` workspace alias resolver (`cm-node-loader.mjs`), emits a
neutral ~150-token runtime context file (`runtime-context.txt` stored OUTSIDE `/workspace/repo`
to prevent `cm find` scope hijacking and Turn-1 safety stream cancellations), and provides
targeted `git sparse-checkout` scoping for mega-monorepo `verify` / `fix` / `batch-fix` runs.
"""

import argparse
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET

PROD_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".go", ".py", ".java", ".kt", ".groovy", ".jsp", ".rs",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".rb", ".php", ".cs", ".sh", ".tf",
}

EXCLUDED_SUFFIXES = (
    ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".test.mjs", ".test.py",
    ".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx", ".spec.mjs",
    ".cy.ts", ".cy.js",
    ".stories.ts", ".stories.tsx", ".stories.js", ".stories.jsx",
    ".mock.ts", ".mock.js",
    ".min.js", ".bundle.js", ".d.ts", ".snap", ".map", ".lock",
    "_test.go", "_test.py",
)

CASE_SENSITIVE_EXCLUDED_SUFFIXES = (
    "Test.java", "Tests.java", "TestCase.java", "IT.java", "ITCase.java",
    "Test.kt", "Tests.kt", "Spec.kt",
    "Test.groovy", "Spec.groovy",
)

EXCLUDED_DIRS = {
    "node_modules", "vendor", "third_party", "dist", "build", "target", "out",
    "coverage", "__pycache__", ".git", ".codemender", ".exploit", ".github",
    ".gradle", "worker", "scripts",
    "test", "tests", "__tests__", "__mocks__", "testing",
    "testsuite", "testsuites", "test_suites", "test_utils", "scout", "qa",
    "integration-test", "integration-tests", "integrationtest",
    "generated-sources", "generated-test-sources",
    "fixtures", "test_fixtures", "cypress", "playwright",
    "docs", "doc", "examples", "benchmarks", "storybook",
}

MANIFEST_FILENAMES = {
    "package.json",
    "pnpm-workspace.yaml",
    "kibana.jsonc",
    "tsconfig.json",
    "tsconfig.base.json",
    "pyproject.toml",
    "setup.py",
    "go.mod",
    "go.work",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "libs.versions.toml",
    "build.xml",
    "CMakeLists.txt",
    "Makefile",
}

_JVM_SCRIPTING_SIGNATURES = (
    ("rhino", "Mozilla Rhino"),
    ("commons-jelly", "Apache Commons Jelly"),
    ("commons-jexl", "Apache Commons JEXL"),
    ("spring-expression", "Spring Expression (SpEL)"),
    ("groovy", "Apache Groovy"),
    ("ognl", "OGNL"),
    ("freemarker", "FreeMarker"),
    ("velocity", "Apache Velocity"),
    ("nashorn", "Nashorn"),
)

GIT_EXCLUDES = (
    ".cm_project",
    ".cmignore",
    ".exploit",
    ".exploit/",
    ".codemender",
    ".codemender/",
)

BASE_CONFIG_YAML = """\
scan:
  extensions:
    include:
      - .c
      - .cc
      - .cpp
      - .cxx
      - .h
      - .hpp
      - .go
      - .py
      - .java
      - .kt
      - .groovy
      - .jsp
      - .rs
      - .js
      - .jsx
      - .mjs
      - .cjs
      - .ts
      - .tsx
      - .rb
      - .php
      - .cs
      - .sh
      - .tf
    exclude:
      - .min.js
      - .bundle.js
      - .d.ts
      - .snap
      - .map
      - .lock
      - .test.ts
      - .test.tsx
      - .test.js
      - .test.jsx
      - .spec.ts
      - .spec.tsx
      - .spec.js
      - .cy.ts
      - .cy.js
      - .mock.ts
      - .mock.js
  exclude_dirs:
    - node_modules
    - vendor
    - third_party
    - dist
    - build
    - target
    - out
    - coverage
    - __pycache__
    - .git
    - .codemender
    - .exploit
    - .gradle
    - test
    - tests
    - __tests__
    - __mocks__
    - testsuite
    - testsuites
    - test_suites
    - test_utils
    - integration-test
    - integration-tests
    - generated-sources
    - generated-test-sources
    - scout
    - qa
    - fixtures
    - test_fixtures
    - cypress
    - playwright
    - docs
    - examples
    - benchmarks
  max_file_size_kb: 500
  incremental: true
output:
  plain: true
execution:
  stall_detection: true
"""

COMMAND_POLICY_YAML = """\
block_patterns:
  - '\\bgit\\s+log\\b.*(-S|-G|--grep)'
  - '\\bgit\\s+(push|commit|rebase|reset\\s+--hard|clean)\\b'
"""


def strip_jsonc_comments(raw_text: str) -> str:
    """Strips // line comments, /* block comments */, and trailing commas from JSONC."""
    if not raw_text:
        return "{}"
    out = []
    i = 0
    n = len(raw_text)
    in_str = False
    esc = False
    while i < n:
        ch = raw_text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and raw_text[i + 1] == "/":
            i += 2
            while i < n and raw_text[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and raw_text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
    return cleaned


def is_pruned_production_file(rel_path: str) -> bool:
    """Returns True if `rel_path` survives Tier-0 CodeMender production source filtering."""
    if not rel_path:
        return False
    norm = rel_path.strip().lstrip("./")
    if not norm:
        return False
    lower = norm.lower()
    if lower.endswith(EXCLUDED_SUFFIXES):
        return False
    parts = [p for p in norm.split("/") if p]
    for seg in parts[:-1]:
        s_low = seg.lower()
        if s_low in EXCLUDED_DIRS or s_low.startswith("."):
            return False
    base = parts[-1]
    if base.startswith(".") or base.endswith(CASE_SENSITIVE_EXCLUDED_SUFFIXES):
        return False
    _, ext = os.path.splitext(base)
    return ext.lower() in PROD_EXTENSIONS


def classify_repo_scale(total_tracked_files: int, pruned_prod_files: int) -> dict:
    """Maps repository file counts to scale tier and tuned CodeMender runtime parameters."""
    if pruned_prod_files > 2500 or total_tracked_files > 10000:
        tier = "mega"
        deep_workers = 4
        diff_max_neighbors = 0
        sparse_checkout = True
    elif pruned_prod_files > 250 or total_tracked_files > 2500:
        tier = "large"
        deep_workers = 4
        diff_max_neighbors = 3
        sparse_checkout = total_tracked_files > 10000
    else:
        tier = "small"
        deep_workers = 6
        diff_max_neighbors = 10
        sparse_checkout = False

    return {
        "scale_tier": tier,
        "total_tracked_files": int(total_tracked_files),
        "pruned_prod_files": int(pruned_prod_files),
        "recommended_deep_workers": deep_workers,
        "diff_max_neighbors": diff_max_neighbors,
        "enable_sparse_checkout": sparse_checkout,
        "find_soft_duration": "45m",
        "find_hard_timeout_sec": 2820,
        "verify_soft_duration": "20m",
        "verify_hard_timeout_sec": 1320,
        "fix_soft_duration": "25m",
        "fix_hard_timeout_sec": 1620,
    }


def list_git_tree_entries(workspace_dir: str, ref: str = "HEAD") -> list:
    """
    Lists `(rel_path, blob_sha)` entries from git tree `ref` (works even in `--no-checkout` clones).
    Falls back to `os.walk` if `workspace_dir` is not a git repository.
    """
    git_dir = os.path.join(workspace_dir, ".git")
    if os.path.exists(git_dir):
        res = subprocess.run(
            ["git", "-C", workspace_dir, "ls-tree", "-r", "--full-tree", ref],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if res.returncode == 0 and res.stdout:
            entries = []
            for line in res.stdout.splitlines():
                # Format: <mode> <type> <sha>\t<path>
                if "\t" not in line:
                    continue
                meta, path = line.split("\t", 1)
                meta_parts = meta.split()
                if len(meta_parts) >= 3 and meta_parts[1] == "blob":
                    entries.append((path.strip(), meta_parts[2].strip()))
            return entries

    entries = []
    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".codemender", ".exploit")]
        for fname in sorted(files):
            abs_p = os.path.join(root, fname)
            rel_p = os.path.relpath(abs_p, workspace_dir).replace("\\", "/")
            try:
                st = os.stat(abs_p)
                pseudo = f"{st.st_size}:{int(st.st_mtime)}"
            except OSError:
                pseudo = "0"
            entries.append((rel_p, pseudo))
    entries.sort(key=lambda x: x[0])
    return entries


def compute_manifest_fingerprint(entries: list) -> tuple:
    """
    Computes `(manifest_hash_16, manifest_entries)` from `(rel_path, blob_sha)` tuples.
    """
    manifest_entries = []
    for rel_path, sha in entries:
        base = os.path.basename(rel_path)
        if base in MANIFEST_FILENAMES or base.endswith((".csproj", ".sln")):
            parts = rel_path.split("/")
            if any(p in ("node_modules", "vendor", "third_party", ".git", "fixtures", "test_fixtures") for p in parts[:-1]):
                continue
            manifest_entries.append((rel_path, sha))

    manifest_entries.sort(key=lambda x: x[0])
    h = hashlib.sha256()
    h.update(b"cm-repo-profile-v1\n")
    if manifest_entries:
        for rel_path, sha in manifest_entries:
            h.update(f"{rel_path}\t{sha}\n".encode("utf-8"))
    else:
        h.update(f"total_entries:{len(entries)}\n".encode("utf-8"))
    return h.hexdigest()[:16], manifest_entries


def _batch_checkout_partial_manifests(workspace_dir: str) -> None:
    """Batch-fetches manifest files in a `--filter=blob:none --no-checkout` partial clone.

    Running `git cat-file --batch` against thousands of unfetched promisor blobs causes Git
    to issue sequential HTTPS fetches; checking out only manifest patterns via `--no-cone`
    sparse-checkout downloads them in a single packfile (~2s on Kibana).
    """
    patterns = []
    for name in sorted(MANIFEST_FILENAMES):
        patterns.extend([f"/{name}", f"/**/{name}"])
    patterns.extend(["/*.csproj", "/**/*.csproj", "/*.sln", "/**/*.sln"])
    try:
        init_res = subprocess.run(
            ["git", "-C", workspace_dir, "sparse-checkout", "init", "--no-cone"],
            capture_output=True,
        )
        if init_res.returncode != 0:
            return
        set_res = subprocess.run(
            ["git", "-C", workspace_dir, "sparse-checkout", "set", "--no-cone", "--stdin"],
            input=("\n".join(patterns) + "\n").encode("utf-8"),
            capture_output=True,
        )
        if set_res.returncode != 0:
            return
        subprocess.run(["git", "-C", workspace_dir, "checkout", "-q", "HEAD"], capture_output=True)
    except Exception:
        pass


def _read_manifest_blobs(workspace_dir: str, manifest_entries: list) -> dict:
    """
    Reads manifest contents keyed by `rel_path`. Uses direct file reads when checked out,
    batch sparse-checkout prefetch for partial (`promisor=true`) clones, and `git cat-file --batch`
    for any remaining un-checked-out blobs.
    """
    contents = {}
    missing = []
    for rel_path, sha in manifest_entries:
        abs_p = os.path.join(workspace_dir, rel_path)
        if os.path.isfile(abs_p):
            try:
                with open(abs_p, "r", encoding="utf-8", errors="replace") as f:
                    contents[rel_path] = f.read()
                continue
            except OSError:
                pass
        if re.match(r"^[0-9a-f]{40}$", sha or ""):
            missing.append((rel_path, sha))

    if missing and os.path.exists(os.path.join(workspace_dir, ".git")):
        promisor_res = subprocess.run(
            ["git", "-C", workspace_dir, "config", "--get", "remote.origin.promisor"],
            capture_output=True,
            text=True,
        )
        if promisor_res.returncode == 0 and promisor_res.stdout.strip().lower() == "true":
            _batch_checkout_partial_manifests(workspace_dir)
            still_missing = []
            for rel_path, sha in missing:
                abs_p = os.path.join(workspace_dir, rel_path)
                if os.path.isfile(abs_p):
                    try:
                        with open(abs_p, "r", encoding="utf-8", errors="replace") as f:
                            contents[rel_path] = f.read()
                        continue
                    except OSError:
                        pass
                still_missing.append((rel_path, sha))
            missing = still_missing

    if missing and os.path.exists(os.path.join(workspace_dir, ".git")):
        sha_to_paths = {}
        for rel_path, sha in missing:
            sha_to_paths.setdefault(sha, []).append(rel_path)
        stdin_payload = "".join(f"{sha}\n" for sha in sha_to_paths).encode("utf-8")
        res = subprocess.run(
            ["git", "-C", workspace_dir, "cat-file", "--batch"],
            input=stdin_payload,
            capture_output=True,
        )
        if res.returncode == 0 and res.stdout:
            buf = res.stdout
            pos = 0
            total = len(buf)
            while pos < total:
                nl = buf.find(b"\n", pos)
                if nl == -1:
                    break
                header = buf[pos:nl].decode("utf-8", errors="replace").strip().split()
                pos = nl + 1
                if len(header) >= 3 and header[1] == "blob":
                    sha = header[0]
                    size = int(header[2])
                    body = buf[pos : pos + size].decode("utf-8", errors="replace")
                    pos += size + 1  # trailing LF
                    for rp in sha_to_paths.get(sha, ()):
                        contents[rp] = body
                else:
                    # e.g. "<sha> missing"
                    continue
    return contents


def _resolve_package_entrypoint(pkg_dir: str, all_files_set: set, candidates: list) -> str:
    """Finds the best existing source entrypoint inside `pkg_dir`."""
    for cand in candidates:
        if not cand or not isinstance(cand, str):
            continue
        clean_c = cand.strip().lstrip("./")
        full_rel = f"{pkg_dir}/{clean_c}".strip("/") if pkg_dir else clean_c
        if full_rel in all_files_set:
            return full_rel
        # Map built dist/target paths back to src/ TypeScript sources when unbuilt
        for prefix in ("target/public/", "target/node/", "target/", "dist/", "lib/", "build/"):
            if clean_c.startswith(prefix):
                tail = clean_c[len(prefix) :]
                stem, _ = os.path.splitext(tail)
                for src_cand in (f"src/{stem}.ts", f"src/{stem}.tsx", f"{stem}.ts", f"{stem}.js"):
                    mapped = f"{pkg_dir}/{src_cand}".strip("/") if pkg_dir else src_cand
                    if mapped in all_files_set:
                        return mapped
    default_fallbacks = (
        "src/index.ts",
        "src/index.tsx",
        "index.ts",
        "public/index.ts",
        "server/index.ts",
        "common/index.ts",
        "src/index.js",
        "index.js",
    )
    for fb in default_fallbacks:
        full_rel = f"{pkg_dir}/{fb}".strip("/") if pkg_dir else fb
        if full_rel in all_files_set:
            return full_rel
    return ""


def _strip_xml_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _resolve_pom_props(value: str, props: dict) -> str:
    resolved = (value or "").strip()
    if not resolved or "${" not in resolved:
        return resolved
    for _ in range(3):
        updated = re.sub(
            r"\$\{([A-Za-z0-9_.-]+)\}",
            lambda m: props.get(m.group(1), m.group(0)),
            resolved,
        )
        if updated == resolved:
            break
        resolved = updated
    return resolved


def _detect_jvm_scripting_tokens(text: str) -> list:
    low = (text or "").lower()
    return [label for needle, label in _JVM_SCRIPTING_SIGNATURES if needle in low]


def _parse_pom_metadata(raw_xml: str) -> dict:
    """Parses Maven `pom.xml` coordinates, `<parent>` relativePath, properties, modules, and deps."""
    empty = {
        "group_id": "",
        "artifact_id": "",
        "packaging": "jar",
        "parent": None,
        "modules": [],
        "dependencies": [],
        "scripting_engines": [],
    }
    try:
        root = ET.fromstring(raw_xml)
    except Exception:
        return empty
    group_id = ""
    artifact_id = ""
    packaging = "jar"
    parent_info = None
    props = {}
    modules = []
    raw_dep_nodes = []
    for child in root:
        cname = _strip_xml_ns(child.tag)
        if cname == "groupId" and child.text:
            group_id = child.text.strip()
        elif cname == "artifactId" and child.text:
            artifact_id = child.text.strip()
        elif cname == "packaging" and child.text:
            packaging = child.text.strip() or "jar"
        elif cname == "parent":
            p_gid = ""
            p_aid = ""
            rel_path = "../pom.xml"
            has_rel_tag = False
            for pchild in child:
                pname = _strip_xml_ns(pchild.tag)
                if pname == "groupId" and pchild.text:
                    p_gid = pchild.text.strip()
                elif pname == "artifactId" and pchild.text:
                    p_aid = pchild.text.strip()
                elif pname == "relativePath":
                    has_rel_tag = True
                    rel_path = (pchild.text or "").strip()
            if p_gid or p_aid or has_rel_tag:
                parent_info = {
                    "group_id": p_gid,
                    "artifact_id": p_aid,
                    "relative_path": rel_path,
                    "has_relative_path_tag": has_rel_tag,
                }
        elif cname == "properties":
            for prop in child:
                key = _strip_xml_ns(prop.tag)
                if key and prop.text is not None:
                    props[key] = prop.text.strip()
        elif cname == "modules":
            for mod in child:
                if _strip_xml_ns(mod.tag) == "module" and mod.text and mod.text.strip():
                    modules.append(mod.text.strip())
        elif cname == "dependencies":
            raw_dep_nodes.extend(dep for dep in child if _strip_xml_ns(dep.tag) == "dependency")
        elif cname == "dependencyManagement":
            for dm_child in child:
                if _strip_xml_ns(dm_child.tag) != "dependencies":
                    continue
                for dep in dm_child:
                    if _strip_xml_ns(dep.tag) != "dependency":
                        continue
                    dtype = ""
                    dscope = ""
                    for dchild in dep:
                        dn = _strip_xml_ns(dchild.tag)
                        if dn == "type" and dchild.text:
                            dtype = dchild.text.strip().lower()
                        elif dn == "scope" and dchild.text:
                            dscope = dchild.text.strip().lower()
                    if dtype == "pom" and dscope == "import":
                        raw_dep_nodes.append(dep)
    parent_gid = (parent_info or {}).get("group_id", "")
    effective_gid = group_id or parent_gid
    if effective_gid:
        props.setdefault("project.groupId", effective_gid)
        props.setdefault("pom.groupId", effective_gid)
    if parent_gid:
        props.setdefault("project.parent.groupId", parent_gid)
    if artifact_id:
        props.setdefault("project.artifactId", artifact_id)
    deps = []
    scripting = set()
    for dep in raw_dep_nodes:
        d_gid = ""
        d_aid = ""
        for dchild in dep:
            dn = _strip_xml_ns(dchild.tag)
            if dn == "groupId" and dchild.text:
                d_gid = _resolve_pom_props(dchild.text, props)
            elif dn == "artifactId" and dchild.text:
                d_aid = _resolve_pom_props(dchild.text, props)
        if not d_aid or "${" in d_aid:
            continue
        if "${" in d_gid:
            d_gid = ""
        deps.append((d_gid, d_aid))
        scripting.update(_detect_jvm_scripting_tokens(f"{d_gid}:{d_aid}"))
    return {
        "group_id": _resolve_pom_props(effective_gid, props),
        "artifact_id": _resolve_pom_props(artifact_id, props),
        "packaging": packaging,
        "parent": parent_info,
        "modules": modules,
        "dependencies": deps,
        "scripting_engines": sorted(scripting),
    }


def _parse_pom_artifact_and_deps(raw_xml: str) -> tuple:
    """Extracts `(artifact_id, direct_dep_artifact_ids)` from a Maven `pom.xml`."""
    meta = _parse_pom_metadata(raw_xml)
    return meta["artifact_id"], [aid for _, aid in meta["dependencies"]]


def _extract_gradle_includes(raw_text: str) -> list:
    """Extracts project paths (e.g. `:core:api` -> `core/api`) from `settings.gradle(.kts)`."""
    paths = []
    for m in re.finditer(r"\binclude\s*(?:\(([^)]*)\)|([^\n;]+))", raw_text):
        body = m.group(1) if m.group(1) is not None else m.group(2)
        for q in re.findall(r"""['"]([^'"]+)['"]""", body or ""):
            rel = q.strip().lstrip(":").replace(":", "/").strip("/")
            if rel:
                paths.append(rel)
    return paths


def _extract_gradle_project_deps(raw_text: str) -> list:
    """Extracts sibling `project(':mod:sub')` paths from `build.gradle(.kts)`."""
    deps = []
    for q in re.findall(r"""\bproject\s*\(\s*['"](:[^'"]+)['"]\s*\)""", raw_text):
        rel = q.strip().lstrip(":").replace(":", "/").strip("/")
        if rel:
            deps.append(rel)
    return deps


def extract_workspace_metadata(workspace_dir: str, entries: list, manifest_entries: list) -> dict:
    """
    Extracts JS/TS module aliases (`package.json`, `kibana.jsonc`, `tsconfig*.json`),
    Python `PYTHONPATH` roots (`pyproject.toml`/`setup.py`), Go module roots (`go.mod`),
    Maven/Gradle module roots, and 1-hop sibling package dependency maps (`package_deps`).
    """
    all_files_set = {p for p, _ in entries}
    manifest_texts = _read_manifest_blobs(workspace_dir, manifest_entries)

    node_aliases = {}
    package_roots = {}  # pkg_name -> pkg_dir
    python_roots = set()
    go_modules = {}
    java_modules = {}  # artifactId or gradle :path -> pkg_dir
    java_coordinates = {}  # groupId:artifactId -> pkg_dir
    java_artifact_dirs = {}  # artifactId -> [pkg_dir, ...]
    java_parents = {}  # pkg_dir -> parent_dir
    maven_build_roots = set()
    jvm_scripting_engines = set()
    raw_js_deps = {}  # pkg_dir -> set of dep names
    raw_kbn_deps = {}  # pkg_dir -> set of plugin/bundle ids
    raw_pom_deps = {}  # pkg_dir -> list of (groupId, artifactId)
    raw_pom_parents = {}  # pkg_dir -> parent dict
    raw_gradle_deps = {}  # pkg_dir -> list of rel dirs
    gradle_modules = set()

    # 1. Kibana `kibana.jsonc` modules (explicit `@kbn/*` IDs and server/public subpaths)
    for rel_path, raw in manifest_texts.items():
        if os.path.basename(rel_path) != "kibana.jsonc":
            continue
        pkg_dir = os.path.dirname(rel_path)
        try:
            data = json.loads(strip_jsonc_comments(raw))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        mod_id = str(data.get("id") or "").strip()
        if not mod_id:
            continue
        package_roots[mod_id] = pkg_dir
        entry = _resolve_package_entrypoint(pkg_dir, all_files_set, [])
        if entry:
            node_aliases[mod_id] = entry
        for sub in ("server", "public", "common"):
            sub_idx = f"{pkg_dir}/{sub}/index.ts".strip("/")
            if sub_idx in all_files_set:
                node_aliases[f"{mod_id}/{sub}"] = sub_idx
        if pkg_dir:
            kdeps = raw_kbn_deps.setdefault(pkg_dir, set())
            for field in ("requiredPlugins", "optionalPlugins", "requiredBundles"):
                vals = data.get(field)
                if isinstance(vals, list):
                    for v in vals:
                        if isinstance(v, str) and v.strip():
                            kdeps.add(v.strip())

    # 2. Standard `package.json` workspaces / packages
    for rel_path, raw in manifest_texts.items():
        if os.path.basename(rel_path) != "package.json":
            continue
        pkg_dir = os.path.dirname(rel_path)
        try:
            data = json.loads(raw)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        name = str(data.get("name") or "").strip()
        if not name or not pkg_dir:
            continue
        package_roots.setdefault(name, pkg_dir)
        jdeps = raw_js_deps.setdefault(pkg_dir, set())
        for dep_field in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            dep_obj = data.get(dep_field)
            if isinstance(dep_obj, dict):
                for dname in dep_obj.keys():
                    if isinstance(dname, str) and dname.strip():
                        jdeps.add(dname.strip())
        cands = []
        exports_field = data.get("exports")
        if isinstance(exports_field, str):
            cands.append(exports_field)
        elif isinstance(exports_field, dict):
            dot = exports_field.get(".")
            if isinstance(dot, str):
                cands.append(dot)
            elif isinstance(dot, dict):
                for k in ("source", "types", "import", "default", "require"):
                    if isinstance(dot.get(k), str):
                        cands.append(dot[k])
        for field in ("source", "module", "main", "types"):
            if isinstance(data.get(field), str):
                cands.append(data[field])
        entry = _resolve_package_entrypoint(pkg_dir, all_files_set, cands)
        if entry and name not in node_aliases:
            node_aliases[name] = entry

    # 3. Root `tsconfig.json` / `tsconfig.base.json` `compilerOptions.paths`
    for ts_name in ("tsconfig.base.json", "tsconfig.json"):
        raw = manifest_texts.get(ts_name)
        if not raw:
            continue
        try:
            data = json.loads(strip_jsonc_comments(raw))
        except Exception:
            continue
        compiler_opts = (data or {}).get("compilerOptions") or {}
        base_url = str(compiler_opts.get("baseUrl") or ".").strip().strip("/")
        if base_url == ".":
            base_url = ""
        paths_map = compiler_opts.get("paths") or {}
        if not isinstance(paths_map, dict):
            continue
        for alias_pat, targets in paths_map.items():
            if not isinstance(targets, list) or not targets:
                continue
            target0 = str(targets[0] or "").strip().lstrip("./")
            if not target0:
                continue
            full_target = f"{base_url}/{target0}".strip("/") if base_url else target0
            if "*" in alias_pat:
                continue
            if full_target in all_files_set:
                node_aliases.setdefault(alias_pat, full_target)
            else:
                entry = _resolve_package_entrypoint(full_target, all_files_set, [])
                if entry:
                    node_aliases.setdefault(alias_pat, entry)

    # 4. Python roots, Go modules, and Maven/Gradle modules
    for rel_path, raw in manifest_texts.items():
        base = os.path.basename(rel_path)
        pkg_dir = os.path.dirname(rel_path)
        if base in ("pyproject.toml", "setup.py"):
            src_dir = f"{pkg_dir}/src".strip("/") if pkg_dir else "src"
            if any(f.startswith(src_dir + "/") for f in all_files_set):
                python_roots.add(src_dir)
            elif pkg_dir:
                python_roots.add(pkg_dir)
        elif base == "go.mod":
            m = re.search(r"^\s*module\s+(\S+)", raw, re.MULTILINE)
            if m:
                go_modules[m.group(1).strip()] = pkg_dir or "."
        elif base == "pom.xml":
            pmeta = _parse_pom_metadata(raw)
            gid = pmeta["group_id"]
            art_id = pmeta["artifact_id"]
            mod_dir = pkg_dir or "."
            if pmeta["modules"] or mod_dir == ".":
                maven_build_roots.add(mod_dir)
            if art_id and pkg_dir:
                java_modules.setdefault(art_id, pkg_dir)
                java_artifact_dirs.setdefault(art_id, []).append(pkg_dir)
                package_roots.setdefault(f"maven:{art_id}", pkg_dir)
            if gid and art_id:
                coord = f"{gid}:{art_id}"
                java_coordinates.setdefault(coord, mod_dir)
                if pkg_dir:
                    package_roots.setdefault(f"maven:{coord}", pkg_dir)
            if pkg_dir and pmeta["dependencies"]:
                raw_pom_deps[pkg_dir] = pmeta["dependencies"]
            if pkg_dir and pmeta["parent"]:
                raw_pom_parents[pkg_dir] = pmeta["parent"]
            jvm_scripting_engines.update(pmeta["scripting_engines"])
        elif base in ("settings.gradle", "settings.gradle.kts"):
            for mod_rel in _extract_gradle_includes(raw):
                full_mod = f"{pkg_dir}/{mod_rel}".strip("/") if pkg_dir else mod_rel
                gradle_modules.add(full_mod)
                java_modules.setdefault(f":{mod_rel.replace('/', ':')}", full_mod)
        elif base in ("build.gradle", "build.gradle.kts"):
            jvm_scripting_engines.update(_detect_jvm_scripting_tokens(raw))
            if pkg_dir:
                gdeps = _extract_gradle_project_deps(raw)
                if gdeps:
                    raw_gradle_deps[pkg_dir] = gdeps

    # 5. Build 1-hop sibling package dependency map (`pkg_dir -> [dep_dir, ...]`)
    package_deps_sets = {}

    def _add_dep(src_dir: str, dep_dir: str) -> None:
        if src_dir and dep_dir and dep_dir != src_dir and dep_dir != ".":
            package_deps_sets.setdefault(src_dir, set()).add(dep_dir)

    for src_dir, dnames in raw_js_deps.items():
        for dname in dnames:
            dep_dir = package_roots.get(dname, "")
            _add_dep(src_dir, dep_dir)

    for src_dir, kids in raw_kbn_deps.items():
        for kid in kids:
            for cand_key in (kid, f"@kbn/{kid}", f"@kbn/{kid}-plugin"):
                dep_dir = package_roots.get(cand_key, "")
                if dep_dir:
                    _add_dep(src_dir, dep_dir)
                    break

    for src_dir, dep_coords in raw_pom_deps.items():
        for d_gid, d_aid in dep_coords:
            dep_dir = java_coordinates.get(f"{d_gid}:{d_aid}", "") if d_gid else ""
            if not dep_dir:
                cands = java_artifact_dirs.get(d_aid) or []
                if len(cands) == 1:
                    dep_dir = cands[0]
                elif cands and not d_gid:
                    dep_dir = java_modules.get(d_aid, "")
            _add_dep(src_dir, dep_dir)

    for src_dir, pinfo in raw_pom_parents.items():
        parent_dir = ""
        rel_path = (pinfo.get("relative_path") or "").strip().replace("\\", "/")
        if rel_path:
            joined = posixpath.normpath(posixpath.join(src_dir, rel_path))
            if not joined.startswith(".."):
                if joined in ("pom.xml", ".") and "pom.xml" in all_files_set:
                    parent_dir = "."
                elif joined.endswith("/pom.xml") and joined in all_files_set:
                    parent_dir = posixpath.dirname(joined)
                elif f"{joined}/pom.xml" in all_files_set:
                    parent_dir = joined
        if not parent_dir and pinfo.get("group_id") and pinfo.get("artifact_id"):
            parent_dir = java_coordinates.get(f"{pinfo['group_id']}:{pinfo['artifact_id']}", "")
        if not parent_dir and pinfo.get("artifact_id"):
            cands = java_artifact_dirs.get(pinfo["artifact_id"]) or []
            if len(cands) == 1:
                parent_dir = cands[0]
        if parent_dir:
            java_parents[src_dir] = parent_dir
            if parent_dir != "." and not src_dir.startswith(parent_dir.rstrip("/") + "/"):
                _add_dep(src_dir, parent_dir)

    for src_dir, g_rels in raw_gradle_deps.items():
        for g_rel in g_rels:
            if g_rel in gradle_modules or any(
                f"{g_rel}/{m}" in all_files_set for m in ("build.gradle", "build.gradle.kts")
            ):
                _add_dep(src_dir, g_rel)

    package_deps = {k: sorted(v) for k, v in sorted(package_deps_sets.items()) if v}

    return {
        "node_aliases": dict(sorted(node_aliases.items())),
        "package_roots": dict(sorted(package_roots.items())),
        "package_deps": package_deps,
        "python_roots": sorted(python_roots),
        "go_modules": dict(sorted(go_modules.items())),
        "java_modules": dict(sorted(java_modules.items())),
        "java_coordinates": dict(sorted(java_coordinates.items())),
        "java_parents": dict(sorted(java_parents.items())),
        "maven_build_roots": sorted(maven_build_roots),
        "jvm_scripting_engines": sorted(jvm_scripting_engines),
    }


def render_node_loader_mjs() -> str:
    """
    Renders a Node.js v22.15+/v24 `module.registerHooks` ESM loader that resolves
    workspace package aliases from `module-map.json`, maps `.js` relative imports
    in TypeScript ESM files back to `.ts`/`.tsx` sources when `node_modules` is absent,
    and optionally auto-stubs missing third-party packages when `CM_AUTO_STUB_MISSING=1`.
    """
    return """\
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { registerHooks } from 'node:module';

const profileDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = process.env.CM_REPO_ROOT || '/workspace/repo';
const STUB_PREFIX = 'cm-stub:';
let aliases = {};
let packageRoots = {};

try {
  const raw = JSON.parse(fs.readFileSync(path.join(profileDir, 'module-map.json'), 'utf8'));
  aliases = raw.node_aliases || {};
  packageRoots = raw.package_roots || {};
} catch {
  // Proceed with empty map if missing
}

function tryFileCandidates(absBase) {
  const candidates = [
    absBase,
    `${absBase}.ts`,
    `${absBase}.tsx`,
    `${absBase}.js`,
    `${absBase}.mjs`,
    `${absBase}.cjs`,
    path.join(absBase, 'index.ts'),
    path.join(absBase, 'index.tsx'),
    path.join(absBase, 'index.js'),
  ];
  for (const cand of candidates) {
    try {
      if (fs.statSync(cand).isFile()) {
        return pathToFileURL(cand).href;
      }
    } catch {
      // continue
    }
  }
  return null;
}

if (typeof registerHooks === 'function') {
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (aliases[specifier]) {
        const hit = tryFileCandidates(path.join(repoRoot, aliases[specifier]));
        if (hit) return { url: hit, shortCircuit: true };
      }

      for (const [pkgName, pkgDir] of Object.entries(packageRoots)) {
        if (specifier.startsWith(`${pkgName}/`)) {
          const rest = specifier.slice(pkgName.length + 1);
          const hit = tryFileCandidates(path.join(repoRoot, pkgDir, rest));
          if (hit) return { url: hit, shortCircuit: true };
        }
      }

      if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL?.startsWith('file:')) {
        const parentDir = path.dirname(fileURLToPath(context.parentURL));
        const stripped = specifier.endsWith('.js') ? specifier.slice(0, -3) : specifier;
        const hit = tryFileCandidates(path.resolve(parentDir, stripped));
        if (hit) return { url: hit, shortCircuit: true };
      }

      try {
        return nextResolve(specifier, context);
      } catch (err) {
        if (process.env.CM_AUTO_STUB_MISSING === '1' && !specifier.startsWith('node:')) {
          return { shortCircuit: true, url: STUB_PREFIX + encodeURIComponent(specifier), format: 'module' };
        }
        throw err;
      }
    },
    load(url, context, nextLoad) {
      if (url.startsWith(STUB_PREFIX)) {
        return {
          shortCircuit: true,
          format: 'module',
          source: `
const makeProxy = () => new Proxy(function () { return makeProxy(); }, {
  get(_t, prop) { return prop === 'then' ? undefined : makeProxy(); },
  apply() { return makeProxy(); },
  construct() { return makeProxy(); }
});
export default makeProxy();
`,
        };
      }
      return nextLoad(url, context);
    },
  });
}
"""


def build_neutral_runtime_context(scale_info: dict, workspace_meta: dict, loader_path: str) -> str:
    """
    Constructs a compact, strictly neutral runtime profile note (<170 tokens).
    Invariants:
      1. NEVER mention repo-relative `.ts`/`.js`/`.py` source paths (prevents `cm find -c` scope hijacking).
      2. NEVER use offensive/exploit phrasing (prevents Turn-1 safety stream cancellations).
    """
    parts = [
        f"Environment Profile: Repository root is /workspace/repo ({scale_info['scale_tier']} repository, "
        f"{scale_info['pruned_prod_files']} production source files)."
    ]
    parts.append(
        "Search & Navigation: Prefer `git grep` or `rg` for fast code search; avoid full-history `git log -S` scans. "
        "When scanning a subdirectory, pass absolute paths under /workspace/repo/ if reading cross-package files."
    )
    if scale_info.get("enable_sparse_checkout"):
        parts.append(
            "Sparse Checkout: If an imported sibling package directory is absent, run `git sparse-checkout add <dir>` to materialize it."
        )
    alias_count = len(workspace_meta.get("node_aliases") or {})
    if alias_count > 0:
        parts.append(
            f"TypeScript/Node Runtime: Node v24 executes TypeScript natively. To resolve workspace package imports "
            f"({alias_count} mapped aliases) without full install, pass `--import {loader_path}` to `node` "
            f"(add `CM_AUTO_STUB_MISSING=1` to stub absent third-party packages)."
        )
    py_roots = workspace_meta.get("python_roots") or []
    if py_roots:
        sample_py = ":".join(f"/workspace/repo/{r}" for r in py_roots[:8])
        parts.append(f"Python Runtime: Set PYTHONPATH={sample_py} when running standalone verification checks.")
    java_mods = workspace_meta.get("java_modules") or {}
    if java_mods:
        parts.append(
            f"JVM Runtime: {len(java_mods)} Maven/Gradle modules mapped; prefer scoped `mvn -B -nsu -pl <module> -am test-compile -DskipTests` or `javac`."
        )
    jvm_scripts = workspace_meta.get("jvm_scripting_engines") or []
    if jvm_scripts:
        parts.append(f"JVM Scripting: {', '.join(jvm_scripts[:5])} detected (JVM-hosted, not Node.js).")
    return " ".join(parts)


def ensure_git_excludes(workspace_dir: str) -> None:
    """Ensures CodeMender metadata directories (including `.codemender/`) are protected in `.git/info/exclude`."""
    git_dir = os.path.join(workspace_dir, ".git")
    if not os.path.isdir(git_dir):
        return
    exclude_path = os.path.join(git_dir, "info", "exclude")
    os.makedirs(os.path.dirname(exclude_path), exist_ok=True)
    existing = set()
    if os.path.isfile(exclude_path):
        try:
            with open(exclude_path, "r", encoding="utf-8") as f:
                existing = {ln.strip() for ln in f}
        except OSError:
            pass
    missing = [item for item in GIT_EXCLUDES if item not in existing]
    if missing:
        with open(exclude_path, "a", encoding="utf-8") as f:
            f.write("\n" + "\n".join(missing) + "\n")


def _sanitize_project_config_yaml(raw_yaml: str) -> str:
    """Strips user-only keys that `cm` ignores in repo-level `.codemender/config.yaml`.

    `cm` v0.25+/v0.26+ emits `[WARN] project config cannot disable ... ignored` when
    `tools.confirm_commands`, `tools.confirm_writes`, or `execution.interactive_mode`
    appear in `<repo>/.codemender/config.yaml`. Keep those in user-level `~/.codemender/config.yaml`.
    """
    out = []
    skip_tools = False
    for line in raw_yaml.splitlines(keepends=True):
        stripped = line.strip()
        is_top_level = bool(line) and not line[0].isspace() and not stripped.startswith("#")
        if is_top_level:
            skip_tools = False
        if is_top_level and re.match(r"^tools\s*:\s*$", stripped):
            skip_tools = True
            continue
        if skip_tools:
            if not stripped or re.match(r"^(?:confirm_commands|confirm_writes)\s*:", stripped):
                continue
            out.append("tools:\n")
            skip_tools = False
        if re.match(r"^\s*(?:confirm_commands|confirm_writes|interactive_mode)\s*:", line):
            continue
        out.append(line)
    return "".join(out)


def install_workspace_codemender_configs(workspace_dir: str, profile_dir: str) -> None:
    """Installs repo-safe `.codemender/config.yaml` and `.codemender/command_policy.yaml` if not customized."""
    if not os.path.isdir(workspace_dir):
        return
    cm_dir = os.path.join(workspace_dir, ".codemender")
    os.makedirs(cm_dir, exist_ok=True)

    cfg_src = os.path.join(profile_dir, "config.yaml")
    cfg_dst = os.path.join(cm_dir, "config.yaml")
    if os.path.isfile(cfg_src) and not os.path.isfile(cfg_dst):
        with open(cfg_src, "r", encoding="utf-8") as sf:
            sanitized = _sanitize_project_config_yaml(sf.read())
        with open(cfg_dst, "w", encoding="utf-8") as df:
            df.write(sanitized)

    pol_src = os.path.join(profile_dir, "command_policy.yaml")
    pol_dst = os.path.join(cm_dir, "command_policy.yaml")
    if os.path.isfile(pol_src) and not os.path.isfile(pol_dst):
        shutil.copy2(pol_src, pol_dst)

    ensure_git_excludes(workspace_dir)


def _gcs_profile_uri(bucket: str, repo: str, manifest_hash: str) -> str:
    return f"gs://{bucket}/_repo_profiles/{repo}/profile-{manifest_hash}.tar.zst"


def _try_download_profile_from_gcs(gcs_uri: str, profile_dir: str) -> bool:
    tmp_dir = tempfile.mkdtemp(prefix="cm-prof-dl-")
    archive_path = os.path.join(tmp_dir, "profile.tar.zst")
    try:
        res = subprocess.run(
            ["gcloud", "storage", "cp", gcs_uri, archive_path],
            capture_output=True,
            text=True,
            timeout=45,
        )
        if res.returncode != 0 or not os.path.isfile(archive_path):
            return False
        os.makedirs(profile_dir, exist_ok=True)
        if shutil.which("zstd"):
            dec = subprocess.run(
                ["tar", "--zstd", "-xf", archive_path, "-C", profile_dir],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if dec.returncode == 0:
                return os.path.isfile(os.path.join(profile_dir, "profile-summary.json"))
        with tarfile.open(archive_path, "r:*") as tf:
            tf.extractall(profile_dir)
        return os.path.isfile(os.path.join(profile_dir, "profile-summary.json"))
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _upload_profile_to_gcs(gcs_uri: str, profile_dir: str) -> bool:
    tmp_dir = tempfile.mkdtemp(prefix="cm-prof-ul-")
    archive_path = os.path.join(tmp_dir, "profile.tar.zst")
    try:
        if shutil.which("zstd"):
            enc = subprocess.run(
                ["tar", "--zstd", "-cf", archive_path, "-C", profile_dir, "."],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if enc.returncode != 0:
                return False
        else:
            with tarfile.open(archive_path, "w:gz") as tf:
                for name in os.listdir(profile_dir):
                    tf.add(os.path.join(profile_dir, name), arcname=name)
        up = subprocess.run(
            ["gcloud", "storage", "cp", archive_path, gcs_uri],
            capture_output=True,
            text=True,
            timeout=45,
        )
        return up.returncode == 0
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def build_or_hydrate_profile(
    workspace_dir: str,
    repo: str = "",
    bucket: str = "",
    cm_home: str = "/root/.codemender",
    install_repo_configs: bool = True,
) -> dict:
    """
    Computes the repository's manifest hash, restores from GCS if cached, or builds and
    uploads the profile once (0 LLM tokens). Returns the profile summary dict.
    """
    entries = list_git_tree_entries(workspace_dir)
    total_tracked = len(entries)
    pruned_prod = sum(1 for rel_p, _ in entries if is_pruned_production_file(rel_p))
    scale_info = classify_repo_scale(total_tracked, pruned_prod)
    manifest_hash, manifest_entries = compute_manifest_fingerprint(entries)

    profile_dir = os.path.join(cm_home, "profile")
    os.makedirs(profile_dir, exist_ok=True)
    loader_path = os.path.join(profile_dir, "cm-node-loader.mjs")
    context_path = os.path.join(profile_dir, "runtime-context.txt")
    summary_path = os.path.join(profile_dir, "profile-summary.json")

    gcs_uri = _gcs_profile_uri(bucket, repo, manifest_hash) if (bucket and repo) else ""
    cache_status = "local_build"

    if gcs_uri and _try_download_profile_from_gcs(gcs_uri, profile_dir):
        try:
            with open(summary_path, "r", encoding="utf-8") as sf:
                cached = json.load(sf)
            cached["cache_status"] = "gcs_hit"
            cached["gcs_uri"] = gcs_uri
            cached["runtime_context_path"] = context_path
            cached["node_loader_path"] = loader_path
            if install_repo_configs:
                install_workspace_codemender_configs(workspace_dir, profile_dir)
            return cached
        except Exception:
            pass

    workspace_meta = extract_workspace_metadata(workspace_dir, entries, manifest_entries)

    with open(os.path.join(profile_dir, "module-map.json"), "w", encoding="utf-8") as f:
        json.dump(workspace_meta, f, indent=2)
    with open(loader_path, "w", encoding="utf-8") as f:
        f.write(render_node_loader_mjs())

    runtime_context = build_neutral_runtime_context(scale_info, workspace_meta, loader_path)
    with open(context_path, "w", encoding="utf-8") as f:
        f.write(runtime_context + "\n")

    base_cfg = "/etc/codemender/base-config.yaml"
    if os.path.isfile(base_cfg):
        with open(base_cfg, "r", encoding="utf-8") as bf:
            cfg_content = _sanitize_project_config_yaml(bf.read())
    else:
        cfg_content = BASE_CONFIG_YAML
    with open(os.path.join(profile_dir, "config.yaml"), "w", encoding="utf-8") as f:
        f.write(cfg_content)

    base_pol = "/etc/codemender/command_policy.yaml"
    if os.path.isfile(base_pol):
        with open(base_pol, "r", encoding="utf-8") as pf:
            pol_content = pf.read()
    else:
        pol_content = COMMAND_POLICY_YAML
    with open(os.path.join(profile_dir, "command_policy.yaml"), "w", encoding="utf-8") as f:
        f.write(pol_content)

    summary = {
        "repo": repo,
        "manifest_hash": manifest_hash,
        "manifest_count": len(manifest_entries),
        "node_alias_count": len(workspace_meta.get("node_aliases") or {}),
        "python_root_count": len(workspace_meta.get("python_roots") or []),
        "go_module_count": len(workspace_meta.get("go_modules") or {}),
        "java_module_count": len(workspace_meta.get("java_modules") or {}),
        "runtime_context": runtime_context,
        "runtime_context_path": context_path,
        "node_loader_path": loader_path,
        "gcs_uri": gcs_uri,
        **scale_info,
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    if gcs_uri and _upload_profile_to_gcs(gcs_uri, profile_dir):
        cache_status = "gcs_uploaded"
    summary["cache_status"] = cache_status

    if install_repo_configs:
        install_workspace_codemender_configs(workspace_dir, profile_dir)

    return summary


def compute_sparse_checkout_patterns(
    target_files: list,
    entries: list,
    package_roots: dict = None,
    package_deps: dict = None,
    max_extra_dirs: int = 25,
) -> list:
    """
    Computes `--no-cone` git sparse-checkout patterns covering:
      - Root manifests & instruction files (`/*`, `!/node_modules/`)
      - CodeMender worker scripts (`worker/`, `scripts/`, `.github/`)
      - The enclosing package/component tree for each target file (e.g. `x-pack/plugins/fleet/`)
      - Up to `max_extra_dirs` 1-hop sibling workspace dependencies from `package_deps`
    """
    patterns = [
        "/*",
        "!/node_modules/",
        "/worker/**",
        "/scripts/**",
        "/.github/**",
    ]
    seen = set(patterns)
    matched_dirs = []

    manifest_dirs = set()
    for rel_p, _ in entries:
        base = os.path.basename(rel_p)
        if base in MANIFEST_FILENAMES:
            d = os.path.dirname(rel_p)
            if d:
                manifest_dirs.add(d)

    if package_roots:
        for d in package_roots.values():
            if d:
                manifest_dirs.add(d)

    all_paths = {rel_p for rel_p, _ in entries}
    for raw_f in target_files:
        clean = str(raw_f or "").strip().lstrip("./")
        for prefix in ("workspace/repo/", "/workspace/repo/"):
            if clean.startswith(prefix):
                clean = clean[len(prefix) :]
        clean = clean.strip("/")
        if not clean:
            continue

        parts = clean.split("/")
        matched_dir = ""
        cur = parts if clean in manifest_dirs else parts[:-1]
        while cur:
            cand = "/".join(cur)
            if cand in manifest_dirs:
                matched_dir = cand
                break
            cur = cur[:-1]

        if not matched_dir:
            matched_dir = "/".join(parts[: min(3, max(1, len(parts) - 1))])

        if matched_dir:
            matched_dirs.append(matched_dir)
            pat = f"/{matched_dir}/**"
            if pat not in seen:
                patterns.append(pat)
                seen.add(pat)
            # Materialize ancestor Maven/Gradle aggregator manifests for multi-module builds.
            anc_parts = matched_dir.split("/")[:-1]
            while anc_parts:
                anc = "/".join(anc_parts)
                for mf in ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"):
                    cand_mf = f"{anc}/{mf}"
                    if cand_mf in all_paths and f"/{cand_mf}" not in seen:
                        patterns.append(f"/{cand_mf}")
                        seen.add(f"/{cand_mf}")
                anc_parts = anc_parts[:-1]
        else:
            pat = f"/{clean}"
            if pat not in seen:
                patterns.append(pat)
                seen.add(pat)

    for wdir in (".mvn", "gradle"):
        if any(p.startswith(f"{wdir}/") for p in all_paths) and f"/{wdir}/**" not in seen:
            patterns.append(f"/{wdir}/**")
            seen.add(f"/{wdir}/**")

    if package_deps and max_extra_dirs > 0:
        added_extra = 0
        for mdir in matched_dirs:
            for dep_dir in package_deps.get(mdir) or ():
                dep_clean = str(dep_dir or "").strip().strip("/")
                if not dep_clean:
                    continue
                pat = f"/{dep_clean}/**"
                if pat in seen:
                    continue
                patterns.append(pat)
                seen.add(pat)
                added_extra += 1
                if added_extra >= max_extra_dirs:
                    return patterns

    return patterns


def apply_sparse_checkout_for_targets(
    workspace_dir: str,
    target_files: list,
    cm_home: str = "/root/.codemender",
    threshold_files: int = 10000,
) -> dict:
    """
    Applies `git sparse-checkout set --no-cone` when `workspace_dir` exceeds `threshold_files`
    and non-empty `target_files` are known. Cuts `cm fix` / `cm verify` pre-session indexing
    on 100k+ file monorepos from ~7 minutes down to ~6 seconds.
    """
    valid_targets = [t for t in (target_files or []) if t and str(t).strip() not in ("", ".", "unknown")]
    if not valid_targets or not os.path.isdir(os.path.join(workspace_dir, ".git")):
        return {"applied": False, "reason": "no_target_files"}

    entries = list_git_tree_entries(workspace_dir)
    if len(entries) < threshold_files:
        return {"applied": False, "reason": "below_threshold", "total_tracked_files": len(entries)}

    package_roots = {}
    package_deps = {}
    mod_map_path = os.path.join(cm_home, "profile", "module-map.json")
    if os.path.isfile(mod_map_path):
        try:
            with open(mod_map_path, "r", encoding="utf-8") as mf:
                mod_data = json.load(mf) or {}
                package_roots = mod_data.get("package_roots") or {}
                package_deps = mod_data.get("package_deps") or {}
        except Exception:
            package_roots = {}
            package_deps = {}

    patterns = compute_sparse_checkout_patterns(valid_targets, entries, package_roots, package_deps)
    init_res = subprocess.run(
        ["git", "-C", workspace_dir, "sparse-checkout", "init", "--no-cone"],
        capture_output=True,
        text=True,
    )
    if init_res.returncode != 0:
        return {"applied": False, "reason": f"init_failed:{init_res.stderr.strip()[:120]}"}

    set_res = subprocess.run(
        ["git", "-C", workspace_dir, "sparse-checkout", "set", "--no-cone", "--stdin"],
        input="\n".join(patterns) + "\n",
        capture_output=True,
        text=True,
    )
    if set_res.returncode != 0:
        return {"applied": False, "reason": f"set_failed:{set_res.stderr.strip()[:120]}"}

    # Re-install `.codemender/` files in case git sparse-checkout pruned untracked dirs
    profile_dir = os.path.join(cm_home, "profile")
    if os.path.isdir(profile_dir):
        install_workspace_codemender_configs(workspace_dir, profile_dir)

    return {
        "applied": True,
        "total_tracked_files": len(entries),
        "patterns": patterns,
    }


def write_env_exports(summary: dict, out_env_path: str) -> None:
    """Writes bash-sourceable environment variables for `worker/entrypoint.sh`."""
    exports = {
        "CM_REPO_SCALE_TIER": summary.get("scale_tier", "small"),
        "CM_TOTAL_TRACKED_FILES": str(summary.get("total_tracked_files", 0)),
        "CM_PRUNED_PROD_FILES": str(summary.get("pruned_prod_files", 0)),
        "CM_RECOMMENDED_DEEP_WORKERS": str(summary.get("recommended_deep_workers", 4)),
        "CM_DIFF_MAX_NEIGHBORS": str(summary.get("diff_max_neighbors", 10)),
        "CM_ENABLE_SPARSE_CHECKOUT": "true" if summary.get("enable_sparse_checkout") else "false",
        "CM_FIND_SOFT_DURATION": summary.get("find_soft_duration", "45m"),
        "CM_FIND_HARD_TIMEOUT_SEC": str(summary.get("find_hard_timeout_sec", 2820)),
        "CM_VERIFY_SOFT_DURATION": summary.get("verify_soft_duration", "20m"),
        "CM_VERIFY_HARD_TIMEOUT_SEC": str(summary.get("verify_hard_timeout_sec", 1320)),
        "CM_FIX_SOFT_DURATION": summary.get("fix_soft_duration", "25m"),
        "CM_FIX_HARD_TIMEOUT_SEC": str(summary.get("fix_hard_timeout_sec", 1620)),
        "CM_RUNTIME_CONTEXT_FILE": summary.get("runtime_context_path", ""),
        "CM_NODE_LOADER_PATH": summary.get("node_loader_path", ""),
        "CM_PROFILE_CACHE_STATUS": summary.get("cache_status", ""),
        "CM_MANIFEST_HASH": summary.get("manifest_hash", ""),
    }
    with open(out_env_path, "w", encoding="utf-8") as f:
        for k, v in exports.items():
            f.write(f"{k}={shlex.quote(str(v))}\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CodeMender Monorepo Profile Builder & Sparse-Checkout Helper")
    sub = parser.add_subparsers(dest="subcmd")

    p_hyd = sub.add_parser("hydrate", help="Hydrate from GCS or build & cache repo profile")
    p_hyd.add_argument("--workspace", required=True)
    p_hyd.add_argument("--repo", default="")
    p_hyd.add_argument("--bucket", default="")
    p_hyd.add_argument("--cm-home", default=os.environ.get("CM_HOME", "/root/.codemender"))
    p_hyd.add_argument("--no-install-configs", action="store_true")
    p_hyd.add_argument("--out-env", default="")
    p_hyd.add_argument("--out-json", default="")

    p_sp = sub.add_parser("sparse-checkout", help="Apply targeted git sparse-checkout on mega-monorepos")
    p_sp.add_argument("--workspace", required=True)
    p_sp.add_argument("--target-files", required=True, help="Comma-separated repo-relative file paths")
    p_sp.add_argument("--cm-home", default=os.environ.get("CM_HOME", "/root/.codemender"))
    p_sp.add_argument("--threshold", type=int, default=10000)

    args = parser.parse_args(argv)
    if args.subcmd == "hydrate":
        summary = build_or_hydrate_profile(
            workspace_dir=args.workspace,
            repo=args.repo,
            bucket=args.bucket,
            cm_home=args.cm_home,
            install_repo_configs=not args.no_install_configs,
        )
        if args.out_env:
            write_env_exports(summary, args.out_env)
        if args.out_json:
            with open(args.out_json, "w", encoding="utf-8") as f:
                json.dump(summary, f, indent=2)
        print(
            f"📦 Repo profile ready: tier={summary['scale_tier']} "
            f"(tracked={summary['total_tracked_files']}, prod={summary['pruned_prod_files']}, "
            f"aliases={summary['node_alias_count']}, cache={summary['cache_status']})"
        )
        return 0

    if args.subcmd == "sparse-checkout":
        targets = [p.strip() for p in args.target_files.split(",") if p.strip()]
        res = apply_sparse_checkout_for_targets(
            workspace_dir=args.workspace,
            target_files=targets,
            cm_home=args.cm_home,
            threshold_files=args.threshold,
        )
        print(json.dumps(res))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())

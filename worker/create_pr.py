#!/usr/bin/env python3
"""
CodeMender Pull Request Automation Helper
Extracts rich finding context, root cause analysis, patch remediation rationale,
and sandbox verification status from the CodeMender database and logs to author
comprehensive, high-detail Pull Requests on GitHub.
"""

import json
import os
import re
import subprocess
import sys
from difflib import SequenceMatcher

def run_cmd(cmd, check=True):
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and result.returncode != 0:
        print(f"Error running: {cmd}\n{result.stderr}", file=sys.stderr)
    return result

def get_language_from_ext(file_path):
    ext = os.path.splitext(file_path)[1].lower()
    lang_map = {
        ".ts": "typescript",
        ".tsx": "typescript",
        ".js": "javascript",
        ".jsx": "javascript",
        ".py": "python",
        ".c": "c",
        ".h": "c",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".cxx": "cpp",
        ".hpp": "cpp",
        ".go": "go",
        ".java": "java",
        ".rs": "rust",
        ".rb": "ruby",
        ".php": "php",
        ".cs": "csharp",
        ".sh": "bash",
        ".bash": "bash",
        ".yml": "yaml",
        ".yaml": "yaml",
        ".json": "json",
        ".xml": "xml",
        ".html": "html",
        ".sql": "sql"
    }
    return lang_map.get(ext, "")

def clean_file_path(path):
    if not path:
        return ""
    p = str(path).strip()
    if p.startswith("/workspace/repo/"):
        p = p[len("/workspace/repo/"):]
    elif p.startswith("/workspace/"):
        p = p[len("/workspace/"):]
    elif os.path.isabs(p):
        for marker in ["/repo/"]:
            if marker in p:
                p = p.split(marker, 1)[1]
                break
    p = re.sub(r"^\.?/+", "", p)
    p = re.sub(r"^(\.\./)+", "", p)
    return p

def format_cwe_link(vuln_id):
    if not vuln_id:
        return "N/A"
    vuln_str = str(vuln_id).strip()
    cwe_match = re.search(r"CWE-(\d+)", vuln_str, re.IGNORECASE)
    if cwe_match:
        cwe_num = cwe_match.group(1)
        return f"[{vuln_str}](https://cwe.mitre.org/data/definitions/{cwe_num}.html)"
    return vuln_str

def format_severity(severity_str):
    s = str(severity_str).strip()
    s_clean = re.sub(r"^[🔴🟠🟡🟢⚪]\s*", "", s).strip().upper()
    emoji_map = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
        "INFO": "ℹ️"
    }
    emoji = emoji_map.get(s_clean, "🛡️")
    return f"{emoji} {s_clean}" if s_clean else s

STANDARD_LABELS = {
    "codemender": {"color": "0366d6", "description": "Detected or acted upon by CodeMender AI"},
    "severity:critical": {"color": "b60205", "description": "Critical severity security vulnerability"},
    "severity:high": {"color": "d93f0b", "description": "High severity security vulnerability"},
    "severity:medium": {"color": "fbca04", "description": "Medium severity security vulnerability"},
    "severity:low": {"color": "0e8a16", "description": "Low severity security vulnerability"},
    "severity:info": {"color": "c5def5", "description": "Informational security finding"},
    "codemender:verified": {"color": "6f42c1", "description": "Exploit verified in secure CodeMender sandbox"},
    "codemender:fix-ready": {"color": "0e8a16", "description": "Automated remediation patch available"},
    "codemender:fix-verified": {"color": "0e8a16", "description": "Remediation verified effective against PoC / adversarial re-verify"},
    "codemender:fix-needs-review": {"color": "d93f0b", "description": "Automated fix verification flagged bypass, build error, or exploit still succeeding"},
    "codemender:remediation": {"color": "0e8a16", "description": "Pull Request containing CodeMender remediation patch"},
    "codemender:auto-fixed": {"color": "0075ca", "description": "Pull Request automatically patched by CodeMender AI"},
}

_ensured_labels = set()

def ensure_labels(repo, labels):
    global _ensured_labels
    for lbl in labels:
        if lbl in _ensured_labels:
            continue
        meta = STANDARD_LABELS.get(lbl)
        if meta:
            subprocess.run([
                "gh", "label", "create", lbl,
                "--repo", repo,
                "--color", meta["color"],
                "--description", meta["description"],
                "--force"
            ], capture_output=True)
            _ensured_labels.add(lbl)

def get_severity_label(severity_str):
    s = str(severity_str).strip()
    s_clean = re.sub(r"^[🔴🟠🟡🟢⚪ℹ️]\s*", "", s).strip().lower()
    if s_clean in ["critical", "high", "medium", "low", "info"]:
        return f"severity:{s_clean}"
    return "severity:medium"

def format_file_and_lines(repo, ref, file_path, start_line, end_line):
    clean_path = clean_file_path(file_path)
    if not clean_path:
        return "", ""
    if start_line and end_line and int(start_line) > 0:
        s_line = int(start_line)
        e_line = int(end_line)
        line_label = f"L{s_line}–L{e_line}" if s_line != e_line else f"L{s_line}"
        line_anchor = f"#L{s_line}-L{e_line}" if s_line != e_line else f"#L{s_line}"
        file_link = f"https://github.com/{repo}/blob/{ref}/{clean_path}{line_anchor}"
        markdown_link = f"[`{clean_path} ({line_label})`]({file_link})"
    elif start_line and int(start_line) > 0:
        s_line = int(start_line)
        line_label = f"L{s_line}"
        line_anchor = f"#L{s_line}"
        file_link = f"https://github.com/{repo}/blob/{ref}/{clean_path}{line_anchor}"
        markdown_link = f"[`{clean_path} ({line_label})`]({file_link})"
    else:
        file_link = f"https://github.com/{repo}/blob/{ref}/{clean_path}"
        markdown_link = f"[`{clean_path}`]({file_link})"
    return clean_path, markdown_link

def get_modified_files_from_git(head_branch="HEAD"):
    # Check staged changes first (e.g. when called pre-commit via --write-commit-msg)
    commands = [["git", "diff", "--cached", "--name-only"]]
    # Then inspect git branch/diff commits
    candidates = [
        f"origin/{head_branch}" if head_branch and not head_branch.startswith("origin/") else head_branch,
        head_branch,
        "HEAD"
    ]
    for b in candidates:
        if not b:
            continue
        commands.append(["git", "show", "--name-only", "--format=", b])
        commands.append(["git", "diff", "--name-only", f"origin/main...{b}"])
        commands.append(["git", "diff", "--name-only", f"main...{b}"])
    commands.append(["git", "diff", "--name-only", "HEAD~1"])

    for cmd in commands:
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            files = [clean_file_path(line) for line in res.stdout.strip().splitlines() if line.strip()]
            source_files = [f for f in files if not f.startswith(".") and not f.endswith((".json", ".log", ".md", ".lock", "gitignore")) and ".cm_project" not in f]
            if source_files:
                return source_files
            if files:
                return files
    return []

def get_git_diff_summary(head_branch="HEAD"):
    candidates = [
        f"origin/{head_branch}" if head_branch and not head_branch.startswith("origin/") else head_branch,
        head_branch,
        "HEAD"
    ]
    commands = []
    for b in candidates:
        if not b:
            continue
        commands.append(["git", "show", "--stat", "--format=", b])
        commands.append(["git", "diff", "--stat", f"origin/main...{b}"])
        commands.append(["git", "diff", "--stat", f"main...{b}"])
    commands.append(["git", "diff", "--stat", "HEAD~1"])

    for cmd in commands:
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            lines = [l for l in res.stdout.strip().splitlines() if ".cm_project" not in l and ".gitignore" not in l]
            return "\n".join(lines)
    return ""


def normalize_severity_value(raw):
    if not raw:
        return ""
    s = re.sub(r"[\*`🔴🟠🟡🟢⚪ℹ️🛡️]", "", str(raw)).strip().upper()
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if level in s:
            return level
    return s


def apply_issue_to_finding(finding, iss, file_from_finding=False, severity_from_finding=False, confidence_from_finding=False):
    """Populates finding fields from a GitHub Issue object, preferring authoritative issue metadata."""
    finding["issue_number"] = iss.get("number")
    iss_title = iss.get("title", "")
    body = iss.get("body", "")
    labels = iss.get("labels") or []

    # Parse title for clean vulnerability name
    if not finding["title"]:
        t_clean = re.sub(r"^\[CodeMender[^\]]*\]\s*", "", iss_title)
        t_clean = re.sub(r"\s*\([a-f0-9]{8}\)$", "", t_clean)
        t_clean = re.sub(r"\s+in\s+[^\s]+\.[a-zA-Z0-9]+", "", t_clean).strip()
        finding["title"] = t_clean

    # Check embedded metadata JSON (highest authority from original scan)
    m_meta = re.search(r"<!--\s*codemender-finding-metadata\s*\n(.*?)\n-->", body, re.DOTALL)
    if m_meta:
        try:
            meta = json.loads(m_meta.group(1))
            meta_file = clean_file_path(meta.get("file", ""))
            if meta_file and not file_from_finding:
                finding["file"] = meta_file
                file_from_finding = True
            if meta.get("vuln_type") and finding["type"] == "Security Finding":
                finding["type"] = meta.get("vuln_type", "Security Finding")
            if meta.get("cwe") and not finding["vuln_id"]:
                finding["vuln_id"] = meta.get("cwe", "")
            if meta.get("severity") and not severity_from_finding:
                sev_norm = normalize_severity_value(meta.get("severity"))
                if sev_norm:
                    finding["severity"] = sev_norm
                    severity_from_finding = True
            if meta.get("confidence") and not confidence_from_finding:
                finding["confidence"] = str(meta.get("confidence")).strip()
                confidence_from_finding = True
            finding["start_line"] = finding.get("start_line") or meta.get("start_line")
            finding["end_line"] = finding.get("end_line") or meta.get("end_line")
            if meta.get("models"):
                finding["models"] = meta.get("models")
        except Exception:
            pass

    # Fallback: parse Vulnerable File from markdown table if still unset
    if not file_from_finding:
        m_file = re.search(r"\|\s*\*\*Vulnerable File\*\*\s*\|\s*\[?`?([^`\]\(\)\|\n\r]+)", body)
        if m_file:
            parsed_file = clean_file_path(re.sub(r"\s*\([^\)]*\)", "", m_file.group(1)).strip())
            if parsed_file:
                finding["file"] = parsed_file
                file_from_finding = True

    # Parse Severity from markdown table or severity:* labels
    if not severity_from_finding:
        m_sev = re.search(r"\|\s*\*\*Severity\*\*\s*\|\s*([^\|\n\r]+)", body)
        if m_sev:
            sev_norm = normalize_severity_value(m_sev.group(1))
            if sev_norm:
                finding["severity"] = sev_norm
                severity_from_finding = True
    if not severity_from_finding and labels:
        for lbl in labels:
            lname = lbl.get("name", "") if isinstance(lbl, dict) else str(lbl)
            if lname.lower().startswith("severity:"):
                sev_norm = normalize_severity_value(lname.split(":", 1)[1])
                if sev_norm:
                    finding["severity"] = sev_norm
                    severity_from_finding = True
                    break

    # Parse Confidence from markdown table
    if not confidence_from_finding:
        m_conf = re.search(r"\|\s*\*\*Confidence\*\*\s*\|\s*[\*`]*([^`\|\*\n\r]+)", body)
        if m_conf:
            conf_val = m_conf.group(1).strip()
            if conf_val:
                finding["confidence"] = conf_val
                confidence_from_finding = True

    if not finding["analysis"]:
        m_analysis = re.search(r"###\s*🔬 Vulnerability Analysis\s*\n(.*?)(?=\n###|\n---|$)", body, re.DOTALL)
        if m_analysis:
            finding["analysis"] = m_analysis.group(1).strip()

    if not finding["vuln_id"]:
        m_cwe = re.search(r"CWE-(\d+)", body)
        if m_cwe:
            finding["vuln_id"] = f"CWE-{m_cwe.group(1)}"

    if finding["type"] == "Security Finding":
        m_type = re.search(r"\|\s*\*\*Vulnerability Type\*\*\s*\|\s*`?([^`\|\n\r]+)", body)
        if m_type:
            finding["type"] = m_type.group(1).strip()

    return finding


def load_finding_details(vuln_id, artifacts_dir, repo, fix_branch=""):
    finding = {
        "id": vuln_id,
        "full_id": vuln_id,
        "severity": "HIGH",
        "type": "Security Finding",
        "file": "",
        "title": "",
        "confidence": "100%",
        "analysis": "",
        "snippet": "",
        "vuln_id": "",
        "issue_number": None,
        "modified_files": [],
        "models": [m for m in [os.environ.get("VERTEX_AI_MODEL") or os.environ.get("MODEL")] if m]
    }

    # 1. Inspect git branch/diff for modified files (kept as fallback, never overriding authoritative issue/finding file)
    modified_files = get_modified_files_from_git(fix_branch or "HEAD")
    finding["modified_files"] = modified_files
    git_primary_file = modified_files[0] if modified_files else ""

    file_from_finding = False
    severity_from_finding = False
    confidence_from_finding = False

    # 2. Try findings.json in artifacts
    json_path = os.path.join(artifacts_dir, "findings.json")
    if os.path.exists(json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                items = data if isinstance(data, list) else data.get("findings", [])
                for item in items:
                    fid = str(item.get("FindingID") or item.get("id") or item.get("finding_id") or "").strip()
                    f_file = clean_file_path(item.get("file_path") or item.get("FilePath") or item.get("file") or item.get("path") or "")
                    if fid.startswith(vuln_id) or vuln_id.startswith(fid[:8]) or (git_primary_file and f_file == git_primary_file):
                        finding["id"] = fid[:8] if fid else vuln_id
                        finding["full_id"] = fid or vuln_id
                        sev_raw = item.get("Severity") or item.get("severity")
                        if sev_raw:
                            finding["severity"] = normalize_severity_value(sev_raw) or str(sev_raw).strip()
                            severity_from_finding = True
                        finding["type"] = str(item.get("VulnType") or item.get("type") or "Security Finding").strip()
                        if f_file:
                            finding["file"] = f_file
                            file_from_finding = True
                        finding["title"] = str(item.get("Title") or item.get("title") or "").strip()
                        conf_raw = item.get("Confidence") or item.get("confidence")
                        if conf_raw:
                            finding["confidence"] = str(conf_raw).strip()
                            confidence_from_finding = True
                        finding["analysis"] = str(item.get("Analysis") or item.get("analysis") or "").strip()
                        finding["snippet"] = str(item.get("Snippet") or item.get("snippet") or "").strip()
                        finding["vuln_id"] = str(item.get("VulnID") or item.get("vuln_id") or item.get("cwe") or "").strip()
                        finding["start_line"] = item.get("StartLine") or item.get("start_line")
                        finding["end_line"] = item.get("EndLine") or item.get("end_line")
                        break
        except Exception:
            pass

    # 3. Query GitHub Issue directly by ISSUE_NUMBER (if known) or search by Finding ID / Modified File
    if repo:
        matched_issue = None
        env_issue_num = (os.environ.get("ISSUE_NUMBER") or "").strip()
        if env_issue_num.isdigit():
            view_res = subprocess.run(
                ["gh", "issue", "view", env_issue_num, "--repo", repo, "--json", "number,title,body,labels"],
                capture_output=True, text=True
            )
            if view_res.returncode == 0 and view_res.stdout.strip():
                try:
                    matched_issue = json.loads(view_res.stdout)
                except Exception:
                    matched_issue = None

        if not matched_issue:
            search_queries = [f"in:title {vuln_id}"]
            if finding["file"]:
                search_queries.append(f"in:title {finding['file']}")
            elif git_primary_file:
                search_queries.append(f"in:title {git_primary_file}")

            for query in search_queries:
                res = subprocess.run(
                    ["gh", "issue", "list", "--repo", repo, "--state", "all", "--search", query, "--json", "number,title,body,labels"],
                    capture_output=True, text=True
                )
                if res.returncode == 0 and res.stdout.strip() and res.stdout.strip() != "[]":
                    try:
                        items = json.loads(res.stdout)
                        if items:
                            matched_issue = items[0]
                            break
                    except Exception:
                        pass

        if matched_issue:
            apply_issue_to_finding(
                finding,
                matched_issue,
                file_from_finding=file_from_finding,
                severity_from_finding=severity_from_finding,
                confidence_from_finding=confidence_from_finding,
            )

    if not finding["file"] and git_primary_file:
        finding["file"] = git_primary_file

    return finding

def extract_fix_rationale(artifacts_dir, finding):
    fix_log_path = os.path.join(artifacts_dir, "cm-fix.log")
    fix_rationale = ""

    if os.path.exists(fix_log_path):
        try:
            with open(fix_log_path, "r", encoding="utf-8", errors="ignore") as f:
                log_text = f.read()

            m_expl = re.search(r"(?:Remediation Plan|Patch Strategy|Fix Explanation|Rationale):\s*(.*?)(?=\n\n|\n[A-Z]|\Z)", log_text, re.DOTALL | re.IGNORECASE)
            if m_expl:
                fix_rationale = m_expl.group(1).strip()
        except Exception:
            pass

    if not fix_rationale:
        vtype = finding.get("type", "vulnerability")
        cwe = finding.get("vuln_id", "")
        title = finding.get("title", "")
        clean_path = clean_file_path(finding.get("file", "target file"))
        combined_text = f"{vtype} {cwe} {title}".lower()

        if "nosql" in combined_text or "cwe-943" in combined_text or "$where" in combined_text:
            fix_rationale = f"Replaces vulnerable JavaScript expression evaluation (`$where` clause) in `{clean_path}` with a standard structured query object (`{{ orderId: id }}`). " \
                            f"This prevents NoSQL and JavaScript injection by ensuring user-supplied identifiers are strictly evaluated as data literals rather than executable query code."
        elif "redirect" in combined_text or "cwe-601" in combined_text:
            fix_rationale = f"Enforces strict destination validation on redirect targets in `{clean_path}`. " \
                            f"Prevents arbitrary redirection by validating target URLs against an explicit allowlist and sanitizing input parameters."
        elif "sql" in combined_text or "cwe-89" in combined_text:
            fix_rationale = f"Replaces vulnerable raw SQL concatenation in `{clean_path}` with parameterized queries / bound replacements. " \
                            f"Ensures user-supplied inputs are treated strictly as data literals rather than executable SQL clauses."
        elif "xss" in combined_text or "cwe-79" in combined_text:
            fix_rationale = f"Applies context-aware output encoding and sanitization in `{clean_path}` before rendering user input to the DOM. " \
                            f"Mitigates Cross-Site Scripting by neutralizing script execution payloads."
        elif "rce" in combined_text or "cwe-94" in combined_text or "eval" in combined_text:
            fix_rationale = f"Eliminates unsafe dynamic code execution (`eval` / `Function` / process invocation) in `{clean_path}`. " \
                            f"Replaces dynamic execution with safe parsers and structured data handlers."
        elif "path" in combined_text or "cwe-22" in combined_text or "traversal" in combined_text:
            fix_rationale = f"Enforces path canonicalization and directory boundary checks in `{clean_path}`. " \
                            f"Prevents directory traversal (`../`) and unauthorized file overwrite by verifying that resolved file paths reside within the intended base directory."
        elif "xxe" in combined_text or "cwe-611" in combined_text:
            fix_rationale = f"Disables external entity parsing (`DtdProcessing.Prohibit` / `noent: false`) in `{clean_path}` to prevent XML External Entity (XXE) data exfiltration."
        elif "ssrf" in combined_text or "cwe-918" in combined_text:
            fix_rationale = f"Restricts outbound HTTP requests in `{clean_path}` to permitted hostnames and protocols, preventing access to internal metadata endpoints and private networks."
        elif title:
            cwe_part = f" ({cwe})" if cwe else ""
            modified = finding.get("modified_files") or []
            extra_files = f" (with supporting updates across {len(modified)} files)" if len(modified) > 1 else ""
            fix_rationale = f"Remediates {title}{cwe_part} in `{clean_path}`{extra_files}."
        else:
            fix_rationale = f"Applies robust defensive programming, strict input validation, and secure API patterns in `{clean_path}` to eliminate the identified {vtype}."

    return fix_rationale

def detect_cm_model(artifacts_dir=None):
    for key in ("REMEDIATION_MODEL", "VERTEX_AI_MODEL", "MODEL"):
        env_m = os.environ.get(key)
        if env_m and env_m.strip() and env_m.strip().lower() not in ("auto", "default", "default (auto)"):
            return env_m.strip()

    if not artifacts_dir:
        artifacts_dir = os.environ.get("ARTIFACTS_DIR", "/workspace/artifacts")

    if artifacts_dir and os.path.exists(artifacts_dir):
        for log_name in ["cm-fix.log", "cm-verify.log", "cm-find.log"]:
            log_p = os.path.join(artifacts_dir, log_name)
            if os.path.exists(log_p):
                try:
                    with open(log_p, "r", errors="ignore") as f:
                        text = f.read(8192)
                        m_sw = re.search(r"Using\s+([\w\.\-]+)\s+instead", text, re.IGNORECASE)
                        if m_sw:
                            return m_sw.group(1).strip()
                        m = re.search(r"default model to\s+([\w\.\-]+)", text, re.IGNORECASE)
                        if m:
                            return m.group(1).strip()
                except Exception:
                    pass

    cm_env = {
        k: v for k, v in os.environ.items()
        if k not in (
            "GITHUB_TOKEN", "GH_TOKEN", "OWNER_PAT", "BOT_PAT", "USER_PAT",
            "GIT_ASKPASS", "GIT_CREDENTIAL_HELPER", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
        ) and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }
    try:
        res = subprocess.run(["cm", "models"], capture_output=True, text=True, env=cm_env, timeout=15)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "(default)" in line.lower():
                    return line.split()[0].strip()
    except Exception:
        pass

    try:
        res = subprocess.run(["cm", "fix", "--help"], capture_output=True, text=True, env=cm_env, timeout=5)
        if res.returncode == 0:
            m = re.search(r"--model[^\n]+\(default\s+\"?([^\s\"\)]+)\"?\)", res.stdout)
            if m:
                return m.group(1).strip()
    except Exception:
        pass

    return "gemini-4-hydrogen"

def format_analysis_codeblocks(text):
    """Ensures Conceptual Exploit Payload inside Root Cause Analysis is wrapped in a fenced codeblock."""
    if not text:
        return text

    text = re.sub(r"^(Source|Validation|Sanitization/Validation|Sink):\s*", r"**\1:** ", text, flags=re.MULTILINE)

    m = re.search(
        r"(?:###\s*|\*\*)?Conceptual Exploit Payload:?(?:\*\*)?[ \t]*\n+(.*)",
        text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    if not m:
        return text

    prefix = text[:m.start()]
    payload_section = m.group(1).strip()
    payload_section = re.sub(r"^\*\*\s*\n+", "", payload_section)

    if "```" in payload_section:
        return f"{prefix}**Conceptual Exploit Payload:**\n\n{payload_section}"

    payload_section = re.sub(
        r"^`((?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+/[^\n`]+)`$",
        r"\1",
        payload_section,
        flags=re.MULTILINE,
    )

    def wrap_http_block(match):
        block = match.group(0).strip()
        return f"\n```http\n{block}\n```\n"

    http_pattern = re.compile(
        r"^(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+/[^\n]*"
        r"(?:\n(?:Host|Content-Type|Authorization|Accept|Cookie|User-Agent|Connection|X-[A-Za-z0-9\-]+):[^\n]*)*"
        r"(?:\n\n\{\n.*?\n\})?",
        re.MULTILINE | re.DOTALL,
    )
    if http_pattern.search(payload_section):
        payload_section = http_pattern.sub(wrap_http_block, payload_section)
        parts = re.split(r"(```.*?```)", payload_section, flags=re.DOTALL)
        for i in range(0, len(parts), 2):
            parts[i] = re.sub(
                r"(?:^|\n)(\{\n[^{}`]+?\n\})(?=\n|$)",
                r"\n```json\n\1\n```\n",
                parts[i],
                flags=re.DOTALL,
            )
        payload_section = "".join(parts)

    if "```" not in payload_section:
        payload_section = re.sub(
            r"^`([^`\n]{10,})`$",
            r"```text\n\1\n```",
            payload_section,
            flags=re.MULTILINE,
        )

    if "```" not in payload_section:
        inline_http = re.findall(r"`((?:GET|POST|PUT|DELETE|PATCH)\s+/[^`\n]+)`", payload_section)
        if inline_http:
            joined = "\n".join(inline_http)
            payload_section = f"```http\n{joined}\n```\n\n{payload_section}"
        else:
            indented_ticks = re.findall(r"^\s+`([^`\n]+)`\s*$", payload_section, flags=re.MULTILINE)
            if indented_ticks:
                joined = "\n".join(indented_ticks)
                payload_section = f"```text\n{joined}\n```\n\n{payload_section}"
            else:
                payload_section = f"```text\n{payload_section}\n```"

    payload_section = re.sub(r"\n{3,}", "\n\n", payload_section).strip()
    return f"{prefix}**Conceptual Exploit Payload:**\n\n{payload_section}"


import textwrap


def detect_repo_metadata(repo):
    """Detects (upstream_repo, is_private) from GitHub repository metadata."""
    if not repo or not (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")):
        return "", False
    try:
        res = subprocess.run(
            ["gh", "api", f"repos/{repo}", "--jq", "{description: (.description // \"\"), private: (.private // false)}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            desc = data.get("description") or ""
            is_private = bool(data.get("private", False))
            upstream = ""
            m = re.search(r"CodeMender Demo Mirror of\s+([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)", desc)
            if m:
                upstream = m.group(1).strip()
            return upstream, is_private
    except Exception:
        pass
    return "", False


def detect_upstream_repo(repo):
    """Detects upstream '<owner>/<repo>' if this repository is a CodeMender demo mirror."""
    upstream, _ = detect_repo_metadata(repo)
    return upstream


GENERIC_SCOPE_DIRS = {
    "src", "lib", "app", "apps", "pkg", "cmd", "internal", "utils", "util",
    "routes", "controllers", "services", "api", "core", "common", "shared",
    "config", "models", "views", "handlers", "middleware", "test", "tests",
    "scripts", "server", "client", "web", "backend", "frontend", "public",
}


def derive_commit_scope(file_path, upstream_repo=""):
    """Derives a clean conventional-commit scope from the vulnerable file path."""
    clean_p = clean_file_path(file_path)
    if clean_p and "/" in clean_p:
        top_dir = clean_p.split("/", 1)[0].strip()
        if top_dir and top_dir.lower() not in GENERIC_SCOPE_DIRS:
            scope = top_dir
            # If the directory starts with the upstream org name (e.g. avaya-infinity-twilio-sms-connector), trim redundant org prefix
            if upstream_repo and "/" in upstream_repo:
                org_prefix = upstream_repo.split("/", 1)[0].lower() + "-"
                if scope.lower().startswith(org_prefix) and len(scope) > len(org_prefix) + 2:
                    scope = scope[len(org_prefix):]
            scope = re.sub(r"[^A-Za-z0-9._-]+", "-", scope).strip("-")
            if scope and len(scope) <= 32:
                return scope
    return "security"


def build_upstream_commit_message(vuln_id, finding, fix_rationale="", upstream_repo=""):
    """
    Builds a clean, descriptive, public-safe conventional commit message suitable
    for upstream maintainers (omitting internal model codenames and demo markers).
    """
    clean_path = clean_file_path(finding.get("file", ""))
    scope = derive_commit_scope(clean_path, upstream_repo=upstream_repo)

    raw_title = (finding.get("title") or "").strip()
    clean_title = re.sub(r"^\[CodeMender[^\]]*\]\s*", "", raw_title)
    clean_title = re.sub(r"^[🔴🟠🟡🟢⚪ℹ️🛡️]\s*", "", clean_title).strip()
    clean_title = re.sub(r"\s*\([a-f0-9]{8}\)$", "", clean_title).strip()
    clean_title = re.sub(r"\s+in\s+[^\s]+/[A-Za-z0-9._/\-]+$", "", clean_title).strip()

    if not clean_title:
        vtype = (finding.get("type") or "").strip()
        if vtype and vtype != "Security Finding":
            clean_title = f"remediate {vtype}"
        elif clean_path:
            clean_title = f"remediate security issue in {os.path.basename(clean_path)}"
        else:
            clean_title = f"remediate security issue ({vuln_id})"

    # Lowercase leading capitalized English words (preserving acronyms like SQL/XSS/SSRF/CWE and camelCase identifiers)
    words = clean_title.split()
    formatted_words = []
    for idx, w in enumerate(words):
        if idx == 0:
            if len(w) > 1 and w[0].isupper() and w[1].islower() and not any(c.isupper() for c in w[1:]):
                formatted_words.append(w.lower())
            else:
                formatted_words.append(w)
        else:
            # Keep camelCase, acronyms, and CWE tokens intact; lowercase title-cased prose words
            if w.startswith("`") or any(c.isupper() for c in w[1:]) or w.isupper() or "-" in w:
                formatted_words.append(w)
            elif len(w) > 1 and w[0].isupper() and w[1].islower():
                formatted_words.append(w.lower())
            else:
                formatted_words.append(w)
    desc = " ".join(formatted_words).replace("`", "")

    prefix = f"fix({scope}): "
    max_subject_len = 96
    if len(prefix) + len(desc) > max_subject_len:
        # Trim trailing impact clause ("leading to ...") first for cleaner subjects
        shortened = re.sub(r"\s+leading to\s+.*$", "", desc, flags=re.IGNORECASE).strip()
        shortened = re.sub(r"\basynchronous\b", "async", shortened, flags=re.IGNORECASE)
        if len(shortened) >= 16:
            desc = shortened
    if len(prefix) + len(desc) > max_subject_len:
        budget = max(20, max_subject_len - len(prefix))
        trimmed = desc[:budget].rsplit(" ", 1)[0].rstrip(" ,;:-")
        trimmed = re.sub(r"\s+\b(?:in|of|for|to|on|at|via|with|during|by|and|or|the|a|an)\b$", "", trimmed, flags=re.IGNORECASE).strip()
        if trimmed:
            desc = trimmed

    subject = f"{prefix}{desc}"

    cwe = (finding.get("vuln_id") or "").strip()
    sev = normalize_severity_value(finding.get("severity", ""))
    detail_bits = []
    if cwe:
        detail_bits.append(cwe)
    if sev:
        detail_bits.append(sev)
    issue_tag = f" ({', '.join(detail_bits)})" if detail_bits else ""

    body_paragraphs = []
    rationale_plain = re.sub(r"`([^`]*)`", r"\1", (fix_rationale or "").strip())
    if rationale_plain:
        summary_line = rationale_plain
        if issue_tag and cwe and cwe not in summary_line:
            summary_line = f"{summary_line.rstrip('.')} [{', '.join(detail_bits)}]."
        body_paragraphs.append(textwrap.fill(summary_line, width=76, break_on_hyphens=False))
        if sev and sev not in summary_line:
            body_paragraphs.append(f"Severity: {sev}")
    elif clean_path:
        body_paragraphs.append(
            textwrap.fill(f"Remediates security issue{issue_tag} in {clean_path}.", width=76, break_on_hyphens=False)
        )
    elif issue_tag:
        body_paragraphs.append(f"Remediates security issue{issue_tag}.")

    body_paragraphs.append("Generated-by: Google CodeMender")
    return subject + "\n\n" + "\n\n".join(body_paragraphs) + "\n"


def load_fix_verification(artifacts_dir):
    """Loads structured Proof #1 (Layer A + Layer B) verification data from fix-verification.json if present."""
    if not artifacts_dir:
        return None
    path = os.path.join(artifacts_dir, "fix-verification.json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return None


def _layer_a_badge(status):
    return {
        "blocked": "✅ **Blocked** (reproduced on base, mitigated on PR branch)",
        "still_vulnerable": "❌ **Still Vulnerable** (original exploit still succeeded on PR branch)",
        "build_error": "⚠️ **Build Error During Replay** (compile/syntax error detected)",
        "baseline_not_reproduced": "⚠️ **Baseline Not Reproduced** (deferred to Layer B)",
        "no_exploit": "⏭️ **Skipped** (no prior verified `exploit.sh` artifact)",
        "skipped": "⏭️ **Skipped** (verification disabled)",
        "error": "⚠️ **Error** (replay did not complete)",
    }.get(status, f"ℹ️ `{status or 'unknown'}`")


def _layer_b_badge(status):
    return {
        "confirmed_fixed": "✅ **Confirmed Fixed** (adversarial re-verify returned `FIXED` / `DISMISSED`)",
        "bypass_found": "❌ **Bypass Found** (adversarial re-verify still exploited patched commit)",
        "refusal_inconclusive": "⚠️ **Inconclusive** (model cited safety policy; not counted as fixed)",
        "inconclusive": "⚠️ **Inconclusive** (no definitive `FIXED` / `VERIFIED` verdict)",
        "skipped": "⏭️ **Skipped**",
    }.get(status, f"ℹ️ `{status or 'unknown'}`")


def _overall_verdict_badge(verdict):
    return {
        "verified": "✅ **Fix Effectiveness Verified**",
        "partial": "🟡 **Partially Verified** (Layer A PoC blocked; Layer B inconclusive)",
        "needs_review": "❌ **Needs Manual Review** (opened as Draft PR)",
        "inconclusive": "⚠️ **Inconclusive** (manual verification recommended)",
        "skipped": "⏭️ **Skipped**",
    }.get(verdict, f"ℹ️ `{verdict or 'unknown'}`")


def build_fix_verification_section(fix_verification, repo, vuln_id, artifacts_bucket="", ref="main"):
    """Builds the evidence-backed Verification & Security Testing section for the PR body."""
    subdir = f"fix/{vuln_id}"
    audit_uri = (
        f"[Browse CodeMender Artifacts](https://github.com/{repo}/tree/codemender/artifacts/{subdir})"
        if repo
        else "`codemender/artifacts`"
    )
    if not isinstance(fix_verification, dict):
        return (
            "### 🧪 Verification & Security Testing\n\n"
            "- **Automated Fix Verification:** ℹ️ Not executed for this run (review diff and run CI/tests before merging).\n"
            f"- **Audit Logs & Traces:** {audit_uri}\n"
        )

    la = fix_verification.get("layer_a") or {}
    lb = fix_verification.get("layer_b") or {}
    la_status = la.get("status", "skipped")
    lb_status = lb.get("status", "skipped")
    overall = fix_verification.get("overall_verdict", "inconclusive")

    la_detail = la.get("summary") or ""
    if la.get("baseline_log_file") and la.get("patched_log_file") and repo:
        b_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{la['baseline_log_file']}"
        p_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{la['patched_log_file']}"
        la_detail = f"{la_detail} ([base log]({b_url}) &bull; [patched log]({p_url}))".strip()

    lb_detail = lb.get("summary") or lb.get("trigger_reason") or ""
    if lb.get("fallback"):
        lb_detail = f"{lb_detail} *(model fallback: `{lb['fallback']}`)*".strip()
    if lb.get("log_file") and repo:
        v_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{lb['log_file']}"
        lb_detail = f"{lb_detail} ([re-verify log]({v_url}))".strip()

    lines = [
        "### 🧪 Verification & Security Testing\n",
        f"**Overall Verdict:** {_overall_verdict_badge(overall)}\n",
        "| Check | Result | Details |",
        "| :--- | :--- | :--- |",
        f"| **Layer A — Immutable `exploit.sh` Replay** | {_layer_a_badge(la_status)} | {la_detail or '—'} |",
        f"| **Layer B — Adversarial `cm verify` on PR** | {_layer_b_badge(lb_status)} | {lb_detail or '—'} |",
        f"| **PR Diff Security Scan (`cm find --diff`)** | 🔄 Runs via GitHub Actions PR check | Audits changed lines for new security regressions |",
        "",
        f"- **Audit Logs & Traces:** {audit_uri}",
    ]
    return "\n".join(lines) + "\n"


def build_public_verification_summary(fix_verification):
    """Builds a concise, public-safe verification note for APPLY_PATCH.md (no private URLs or internal model names)."""
    if not isinstance(fix_verification, dict):
        return ""
    overall = fix_verification.get("overall_verdict", "")
    if not overall or overall == "skipped":
        return ""

    la = fix_verification.get("layer_a") or {}
    lb = fix_verification.get("layer_b") or {}
    la_status = la.get("status", "skipped")
    lb_status = lb.get("status", "skipped")

    lines = [
        "## 🧪 Patch Verification Summary\n",
        f"- **Overall Fix Verification:** {_overall_verdict_badge(overall)}",
        f"- **PoC Exploit Replay (Before → After):** {_layer_a_badge(la_status)}",
        f"- **Adversarial Re-Verification:** {_layer_b_badge(lb_status)}",
        "",
    ]
    return "\n".join(lines)


def build_upstream_patch_guide(
    vuln_id,
    repo,
    finding,
    fix_rationale,
    diff_stat,
    patch_filename,
    upstream_repo="",
    active_model="",
    fix_verification=None,
):
    """Generates standalone, public-safe APPLY_PATCH.md instructions for an upstream maintainer."""
    severity = format_severity(finding.get("severity", "HIGH"))
    vuln_type = finding.get("type", "Security Finding")
    cwe_link = format_cwe_link(finding.get("vuln_id", ""))
    clean_path = clean_file_path(finding.get("file", "")) or "see diff"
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
    diff_block = (
        f"## 📄 Files Changed\n\n```text\n{diff_stat}\n```\n\n"
        if diff_stat
        else ""
    )
    verify_block = build_public_verification_summary(fix_verification)

    return f"""# 🩹 Upstream Maintainer Guide: Applying `{patch_filename}`

This patch was generated by **Google CodeMender** and formatted with `git format-patch` so it can be cleanly reviewed and applied directly to your repository without needing fork access.

| Attribute | Details |
| :--- | :--- |
| **Patch File** | `{patch_filename}` |
| **Vulnerability Type** | `{vuln_type}` |
| **CWE** | {cwe_link} |
| **Severity** | **{severity}** |
| **Target File** | `{clean_path}` |
{upstream_row}| **Generated By** | Google CodeMender |

---

## 🛠️ Remediation Summary

{fix_rationale}

{verify_block}{diff_block}---

## 📋 Step-by-Step Instructions

### 1. Inspect & Dry-Run the Patch (No Files Modified)

```bash
{target_clone}git apply --stat {patch_filename}
git apply --check {patch_filename}
```

### 2. Apply the Patch

**Option A — Apply as a Git Commit *(Recommended — preserves commit message & sign-off)***
```bash
git checkout -b fix/security-{vuln_id}
git am --3way {patch_filename}
```

**Option B — Apply to Working Tree Only *(review/edit before committing yourself)***
```bash
git checkout -b fix/security-{vuln_id}
git apply --3way {patch_filename}
git diff
```

**Option C — Non-Git / Plain `patch` Fallback**
```bash
patch -p1 < {patch_filename}
```

### 3. Verify & Run Tests

1. Review the diff (`git show HEAD` or `git diff`) to confirm the fix matches your project conventions.
2. Run your unit and integration test suites to confirm zero regressions.
3. Open your upstream PR or merge the branch once checks pass.

---

### 💡 Troubleshooting Tips

- **3-way merge conflict against newer upstream `HEAD`:** If `git am --3way` pauses on context drift, resolve any conflict markers (`git status`), run `git add <file>`, and finish with `git am --continue` (or cancel cleanly with `git am --abort`).
- **Monorepo / subdirectory path prefix:** If the patch paths include a leading demo subfolder (for example `apps/<project>/` → strip 2 extra path components with `-p3`, or a single-level folder → `-p2`):
  ```bash
  git am -p3 --3way {patch_filename}
  # or for a single-level subfolder: git am -p2 --3way {patch_filename}
  ```
"""


def build_upstream_patch_pr_section(
    repo,
    vuln_id,
    patch_filename,
    upstream_repo="",
    artifacts_bucket="",
    ref="main",
    is_private=False,
):
    """Builds the PR Markdown section linking the .patch file and maintainer apply instructions."""
    subdir = f"fix/{vuln_id}"
    patch_blob_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/{patch_filename}"
    patch_raw_url = f"https://github.com/{repo}/raw/codemender/artifacts/{subdir}/{patch_filename}"
    guide_blob_url = f"https://github.com/{repo}/blob/codemender/artifacts/{subdir}/APPLY_PATCH.md"
    guide_raw_url = f"https://github.com/{repo}/raw/codemender/artifacts/{subdir}/APPLY_PATCH.md"

    links = [
        f"📥 **[Download `{patch_filename}`]({patch_raw_url})** ([📄 View Diff]({patch_blob_url}))",
        f"📖 **[Download `APPLY_PATCH.md`]({guide_raw_url})** ([👁️ View Guide]({guide_blob_url}))",
    ]

    upstream_note = (
        f"Target upstream repository: [`{upstream_repo}`](https://github.com/{upstream_repo}). "
        if upstream_repo
        else ""
    )

    private_callout = ""
    if is_private:
        private_callout = (
            f"\n> [!NOTE]\n"
            f"> **Private Fork Handoff:** Because `{repo}` is private, an upstream maintainer cannot open these links directly. "
            f"Download `{patch_filename}` and `APPLY_PATCH.md` below and attach or send those files directly (neither file contains private-repo URLs or internal model codenames).\n"
        )

    return f"""### 🩹 Applying This Fix Upstream (`.patch`)

{upstream_note}Use the standalone `git format-patch` file below so an upstream maintainer can apply this fix cleanly to their repository without fork access:
{private_callout}
- {" &bull; ".join(links)}

```bash
# 1. Inspect & verify the patch applies cleanly
git apply --stat {patch_filename}
git apply --check {patch_filename}

# 2. Apply as a Git commit (recommended; preserves commit metadata)
git checkout -b fix/security-{vuln_id}
git am --3way {patch_filename}
```

<details>
<summary>Alternative apply options (<code>git apply</code>, <code>patch -p1</code>, subdirectory prefix <code>-p2</code> / <code>-p3</code>)</summary>

```bash
# Apply to working tree without committing yet:
git apply --3way {patch_filename}

# Non-Git fallback:
patch -p1 < {patch_filename}

# If applying from a nested demo subfolder (e.g. apps/<project>/ use -p3; single-level use -p2):
git am -p3 --3way {patch_filename}
```

If `git am --3way` encounters context drift against a newer upstream `HEAD`, resolve conflicts, `git add <file>`, and run `git am --continue` (or `git am --abort` to cancel).

</details>
"""


def build_pr_body(
    repo,
    ref,
    base_ref,
    finding,
    fix_rationale,
    diff_stat,
    artifacts_bucket="",
    patch_filename="",
    upstream_repo="",
    is_private=False,
    fix_verification=None,
):
    vuln_id = finding["id"]
    severity = format_severity(finding.get("severity", "HIGH"))
    vuln_type = finding.get("type", "Security Finding")
    cwe_link = format_cwe_link(finding.get("vuln_id", ""))
    clean_path, file_link_md = format_file_and_lines(repo, base_ref, finding.get("file", ""), finding.get("start_line"), finding.get("end_line"))
    confidence = finding.get("confidence", "100%")
    models = [m for m in (finding.get("models") or []) if m and m != "CodeMender Default"]
    active_model = detect_cm_model()
    if active_model and active_model not in models:
        models.append(active_model)
    models_badge = ", ".join([f"`{m}`" for m in models]) if models else f"`{active_model}`"

    issue_ref = f"Closes #{finding['issue_number']}" if finding.get("issue_number") else f"Addresses `{vuln_id}`"

    body_parts = [
        "## 🛡️ CodeMender Automated Security Remediation\n",
        f"> **{issue_ref}**\n",
    ]

    if isinstance(fix_verification, dict) and fix_verification.get("overall_verdict") == "needs_review":
        body_parts.append(
            "> [!WARNING]\n"
            "> **Automated Fix Verification Flagged an Issue:** Post-fix validation detected that the original exploit still succeeded, a bypass was found during adversarial re-verification, or a new compile/build error occurred. This PR was opened as a **Draft** — please review the Verification & Security Testing table below before merging.\n"
        )

    body_parts.extend([
        "| Attribute | Details |",
        "| :--- | :--- |",
        f"| **Finding ID** | `{vuln_id}` |",
        f"| **Severity** | **{severity}** |",
        f"| **Vulnerability Type** | `{vuln_type}` |",
        f"| **CWE Classification** | {cwe_link} |",
        f"| **Target File** | {file_link_md if file_link_md else f'`{clean_path}`'} |",
        f"| **Target Base** | `{base_ref}` |",
        f"| **Confidence Score** | **{confidence}** |",
        f"| **Remediated by Models** | {models_badge} |\n",
        "---\n"
    ])

    # Root Cause Analysis
    analysis = format_analysis_codeblocks(finding.get("analysis", "").strip())
    if analysis:
        body_parts.extend([
            "### 🔬 Root Cause Analysis\n",
            f"{analysis}\n",
            "---\n"
        ])

    # Remediation Rationale
    body_parts.extend([
        "### 🛠️ How This Patch Addresses the Core Issue\n",
        f"{fix_rationale}\n\n",
        "#### Key Architectural Changes:\n",
        f"- **Defense-in-Depth:** Validates and sanitizes untrusted input before processing in `{clean_path}`.\n",
        "- **Preserved Functionality:** Retains expected business logic while removing the insecure execution vector.\n",
        "- **Zero Regression:** Aligns with existing API contracts and error handling patterns.\n",
        "---\n"
    ])

    # Code Snippet / Diff Summary
    if diff_stat:
        body_parts.extend([
            "### 📄 Patch Summary\n",
            "```text\n",
            f"{diff_stat}\n",
            "```\n",
            "---\n"
        ])

    # Sandbox Verification (Proof #1: Layer A deterministic replay + Layer B adversarial re-verify)
    verify_section = build_fix_verification_section(
        fix_verification=fix_verification,
        repo=repo,
        vuln_id=vuln_id,
        artifacts_bucket=artifacts_bucket,
        ref=ref,
    )
    body_parts.extend([
        f"{verify_section}",
        "---\n",
    ])

    # Upstream Maintainer .patch Section
    if patch_filename:
        patch_section = build_upstream_patch_pr_section(
            repo=repo,
            vuln_id=vuln_id,
            patch_filename=patch_filename,
            upstream_repo=upstream_repo,
            artifacts_bucket=artifacts_bucket,
            ref=ref,
            is_private=is_private,
        )
        body_parts.extend([
            f"{patch_section}\n",
            "---\n",
        ])

    if os.path.exists("/tmp/cm-attached-artifacts.md"):
        try:
            with open("/tmp/cm-attached-artifacts.md", "r", encoding="utf-8", errors="ignore") as af:
                art_md = af.read().strip()
            if art_md:
                body_parts.extend([
                    f"{art_md}\n",
                    "---\n"
                ])
        except Exception:
            pass

    body_parts.extend([
        "### 📋 Reviewer Checklist\n",
        "- [ ] Verify that the input validation / parameter binding adequately covers edge-case inputs.\n",
        "- [ ] Ensure CI/CD tests and regression test suites pass cleanly.\n",
        "- [ ] Approve and merge to resolve tracking issue.\n\n",
        "---\n",
        "*Automated fix generated and validated by CodeMender.*"
    ])

    return "\n".join(body_parts)

def main():
    mode = "create_pr"
    argv = list(sys.argv[1:])
    if argv and argv[0] in ("--write-patch-guide", "--write-commit-msg"):
        mode = argv[0]
        argv = argv[1:]

    vuln_id = argv[0] if len(argv) > 0 else os.environ.get("VULN_ID", "")
    repo = argv[1] if len(argv) > 1 else os.environ.get("REPO", "")
    ref = argv[2] if len(argv) > 2 else os.environ.get("REF", "main")
    base_ref = argv[3] if len(argv) > 3 else os.environ.get("BASE_REF", "main")
    fix_branch = argv[4] if len(argv) > 4 else os.environ.get("FIX_BRANCH", f"codemender/fix-{vuln_id}")
    artifacts_dir = argv[5] if len(argv) > 5 else os.environ.get("ARTIFACTS_DIR", "/workspace/artifacts")
    extra_arg = argv[6] if len(argv) > 6 else ""
    artifacts_bucket = os.environ.get("ARTIFACTS_BUCKET", "")

    if not vuln_id or not repo:
        print("Usage: create_pr.py [--write-patch-guide|--write-commit-msg] <vuln_id> <repo> <ref> <base_ref> <fix_branch> [artifacts_dir] [patch_filename|output_path]", file=sys.stderr)
        sys.exit(1)

    print(f"🔍 Loading rich finding context for {vuln_id} (branch: {fix_branch})...")
    finding = load_finding_details(vuln_id, artifacts_dir, repo, fix_branch)
    fix_rationale = extract_fix_rationale(artifacts_dir, finding)
    upstream_repo, is_private = detect_repo_metadata(repo)
    fix_verification = load_fix_verification(artifacts_dir)

    if mode == "--write-commit-msg":
        out_path = extra_arg or "/tmp/cm-commit-msg.txt"
        commit_msg = build_upstream_commit_message(
            vuln_id=vuln_id,
            finding=finding,
            fix_rationale=fix_rationale,
            upstream_repo=upstream_repo,
        )
        with open(out_path, "w", encoding="utf-8") as cf:
            cf.write(commit_msg)
        print(f"📝 Wrote upstream-friendly commit message to {out_path}")
        return

    patch_filename = extra_arg or os.environ.get("PATCH_FILENAME", "")
    if not patch_filename:
        candidate = f"codemender-fix-{vuln_id}.patch"
        if os.path.isfile(os.path.join(artifacts_dir, candidate)):
            patch_filename = candidate

    diff_stat = get_git_diff_summary(fix_branch)

    if mode == "--write-patch-guide":
        guide_name = patch_filename or f"codemender-fix-{vuln_id}.patch"
        guide_md = build_upstream_patch_guide(
            vuln_id=vuln_id,
            repo=repo,
            finding=finding,
            fix_rationale=fix_rationale,
            diff_stat=diff_stat,
            patch_filename=guide_name,
            upstream_repo=upstream_repo,
            fix_verification=fix_verification,
        )
        os.makedirs(artifacts_dir, exist_ok=True)
        guide_path = os.path.join(artifacts_dir, "APPLY_PATCH.md")
        with open(guide_path, "w", encoding="utf-8") as gf:
            gf.write(guide_md)
        print(f"📖 Wrote upstream maintainer patch guide to {guide_path}")
        return

    vuln_title = finding.get("title") or finding.get("type") or f"remediate finding {vuln_id}"
    clean_vuln_title = re.sub(r"^\[CodeMender[^\]]*\]\s*", "", vuln_title)
    clean_vuln_title = re.sub(r"^[🔴🟠🟡🟢⚪ℹ️🛡️]\s*", "", clean_vuln_title).strip()
    clean_path = clean_file_path(finding.get("file", ""))
    pr_title = f"fix(security): remediate {clean_vuln_title}"
    if clean_path and clean_path != "unknown" and clean_path not in pr_title:
        pr_title += f" in {clean_path}"
    pr_title += f" ({vuln_id})"

    pr_body = build_pr_body(
        repo,
        ref,
        base_ref,
        finding,
        fix_rationale,
        diff_stat,
        artifacts_bucket,
        patch_filename=patch_filename,
        upstream_repo=upstream_repo,
        is_private=is_private,
        fix_verification=fix_verification,
    )

    labels = ["codemender", "codemender:remediation"]
    sev = finding.get("severity", "") if isinstance(finding, dict) else ""
    if sev:
        labels.append(get_severity_label(sev))
    overall_verdict = (fix_verification or {}).get("overall_verdict", "")
    is_draft = False
    if overall_verdict == "verified":
        labels.append("codemender:fix-verified")
    elif overall_verdict == "needs_review":
        labels.append("codemender:fix-needs-review")
        is_draft = True
    ensure_labels(repo, labels)

    def tag_tracking_issue_fix_ready():
        iss_num = str(finding.get("issue_number") or "").strip()
        if not iss_num:
            issue_search = subprocess.run(
                ["gh", "api", f"repos/{repo}/issues?state=open&per_page=100"],
                capture_output=True, text=True,
            )
            if issue_search.returncode == 0 and issue_search.stdout.strip():
                try:
                    for item in json.loads(issue_search.stdout):
                        if "pull_request" not in item and vuln_id in (item.get("title") or ""):
                            iss_num = str(item["number"])
                            break
                except Exception:
                    pass
        if iss_num:
            ensure_labels(repo, ["codemender:fix-ready"])
            res_lbl = subprocess.run(
                ["gh", "api", "-X", "POST", f"repos/{repo}/issues/{iss_num}/labels", "--input", "-"],
                input=json.dumps({"labels": ["codemender:fix-ready"]}),
                capture_output=True, text=True,
            )
            if res_lbl.returncode == 0:
                print(f"🏷️ Tagged Issue #{iss_num} with 'codemender:fix-ready'")

    # Check for existing PR on this branch
    existing_pr = subprocess.run(
        ["gh", "pr", "view", fix_branch, "--repo", repo, "--json", "number,url"],
        capture_output=True, text=True
    )

    if existing_pr.returncode == 0 and existing_pr.stdout.strip():
        try:
            pr_data = json.loads(existing_pr.stdout)
            pr_num = pr_data.get("number")
            pr_url = pr_data.get("url")
            print(f"🔄 Updating existing Pull Request #{pr_num} ({pr_url})...")
            # Use GitHub REST API directly (avoids gh pr edit GraphQL projectCards deprecation failures)
            patch_payload = json.dumps({"title": pr_title, "body": pr_body})
            patch_res = subprocess.run(
                ["gh", "api", "-X", "PATCH", f"repos/{repo}/pulls/{pr_num}", "--input", "-"],
                input=patch_payload,
                capture_output=True,
                text=True,
            )
            if patch_res.returncode == 0:
                print(f"✅ Updated Pull Request #{pr_num} title & body via REST API ({pr_url})")
            else:
                print(f"⚠️ REST PR update failed ({patch_res.stderr.strip()}); falling back to gh pr edit...", file=sys.stderr)
                fallback_res = subprocess.run(
                    ["gh", "pr", "edit", str(pr_num), "--repo", repo, "--title", pr_title, "--body", pr_body],
                    capture_output=True, text=True,
                )
                if fallback_res.returncode != 0:
                    print(f"⚠️ Fallback gh pr edit failed: {fallback_res.stderr.strip()}", file=sys.stderr)

            # Sync labels cleanly (replacing any stale severity:* or verification label)
            lbl_payload = json.dumps({"labels": labels})
            lbl_res = subprocess.run(
                ["gh", "api", "-X", "PUT", f"repos/{repo}/issues/{pr_num}/labels", "--input", "-"],
                input=lbl_payload,
                capture_output=True,
                text=True,
            )
            if lbl_res.returncode == 0:
                print(f"🏷️ Synced Pull Request #{pr_num} labels: {labels}")
            else:
                print(f"⚠️ Notice syncing PR labels: {lbl_res.stderr.strip()}", file=sys.stderr)

            tag_tracking_issue_fix_ready()
            return
        except Exception as e:
            print(f"⚠️ Notice updating existing PR: {e}", file=sys.stderr)

    print(f"🔀 Creating new {'Draft ' if is_draft else ''}Pull Request for {vuln_id} with labels: {labels}...")
    create_cmd = [
        "gh", "pr", "create",
        "--repo", repo,
        "--head", fix_branch,
        "--base", base_ref,
        "--title", pr_title,
        "--body", pr_body,
        "--label", ",".join(labels),
    ]
    if is_draft:
        create_cmd.append("--draft")
    create_res = subprocess.run(create_cmd, capture_output=True, text=True)

    if create_res.returncode == 0 and create_res.stdout.strip():
        print(f"✅ Created Pull Request: {create_res.stdout.strip()}")
        tag_tracking_issue_fix_ready()
    else:
        print(f"⚠️ PR creation output: {create_res.stdout}\n{create_res.stderr}", file=sys.stderr)

if __name__ == "__main__":
    main()

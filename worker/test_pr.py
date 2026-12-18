#!/usr/bin/env python3
import unittest
from unittest import mock
from create_pr import (
    apply_issue_to_finding,
    build_pr_body,
    build_upstream_commit_message,
    build_upstream_patch_guide,
    derive_commit_scope,
    format_severity,
    format_cwe_link,
    extract_fix_rationale,
    clean_file_path
)
import attach_artifacts
import os
import tempfile

class TestCreatePR(unittest.TestCase):

    def test_build_pr_body_structure(self):
        finding = {
            "id": "a4058a05",
            "full_id": "a4058a0512345678",
            "severity": "MEDIUM",
            "type": "Open Redirect",
            "vuln_id": "CWE-601",
            "file": "routes/redirect.ts",
            "title": "Open Redirect via Unvalidated `to` Query Parameter",
            "confidence": "100%",
            "analysis": "User input passed to `res.redirect()` is not validated against the whitelist of allowed targets.",
            "start_line": 14,
            "end_line": 20,
            "issue_number": 170,
            "models": ["gemini-3.8-flash", "gemini-3.8-pro"]
        }

        rationale = extract_fix_rationale("/nonexistent", finding)
        body = build_pr_body("cloud-gtm/codemender-actions-demo", "main", "main", finding, rationale, "1 file changed, 4 insertions(+), 2 deletions(-)")

        print("\n--- SAMPLE GENERATED PR BODY ---")
        print(body[:600] + "\n...\n")

        self.assertIn("## 🛡️ CodeMender Automated Security Remediation", body)
        self.assertIn("Closes #170", body)
        self.assertIn("CWE-601", body)
        self.assertIn("routes/redirect.ts", body)
        self.assertIn("### 🔬 Root Cause Analysis", body)
        self.assertIn("### 🛠️ How This Patch Addresses the Core Issue", body)
        self.assertIn("### 🧪 Verification & Security Testing", body)
        self.assertIn("gemini-3.8-flash", body)
        self.assertIn("gemini-3.8-pro", body)

    def test_build_pr_body_default_model(self):
        finding = {
            "id": "b5059b06",
            "full_id": "b5059b0612345678",
            "severity": "HIGH",
            "type": "Command Injection",
            "vuln_id": "CWE-78",
            "file": "utils/diagnostics.py",
            "title": "Command Injection in test_host_connectivity",
            "confidence": "100%",
            "analysis": "Unsanitized user input passed to subprocess.",
            "start_line": 10,
            "end_line": 15
        }
        with mock.patch.dict(os.environ, {"REMEDIATION_MODEL": "", "VERTEX_AI_MODEL": "", "MODEL": ""}, clear=False), \
             mock.patch("create_pr.subprocess.run", side_effect=FileNotFoundError("cm not installed")):
            rationale = extract_fix_rationale("/nonexistent", finding)
            body = build_pr_body("cloud-gtm/codemender-actions-demo", "main", "main", finding, rationale, "1 file changed")
        self.assertIn("gemini-4-hydrogen", body)

    def test_upstream_patch_pr_section_and_guide(self):
        finding = {
            "id": "a4058a05",
            "full_id": "a4058a0512345678",
            "severity": "HIGH",
            "type": "Command Injection",
            "vuln_id": "CWE-78",
            "file": "utils/diagnostics.py",
            "title": "OS Command Injection",
            "confidence": "100%",
            "analysis": "Shell command built with untrusted host input.",
            "start_line": 12,
            "end_line": 18,
            "models": ["gemini-4-carbon"],
        }
        rationale = extract_fix_rationale("/nonexistent", finding)
        body = build_pr_body(
            "collinfr/acme-app-codemender",
            "main",
            "main",
            finding,
            rationale,
            " utils/diagnostics.py | 4 ++--",
            artifacts_bucket="codemender-artifacts-cm-gh-506516",
            patch_filename="codemender-fix-a4058a05.patch",
            upstream_repo="acme/app",
        )
        self.assertIn("### 🩹 Applying This Fix Upstream (`.patch`)", body)
        self.assertIn("codemender-fix-a4058a05.patch", body)
        self.assertIn("APPLY_PATCH.md", body)
        self.assertIn("git am --3way codemender-fix-a4058a05.patch", body)
        self.assertIn("git apply --check codemender-fix-a4058a05.patch", body)
        self.assertIn("acme/app", body)

        guide = build_upstream_patch_guide(
            vuln_id="a4058a05",
            repo="collinfr/acme-app-codemender",
            finding=finding,
            fix_rationale=rationale,
            diff_stat=" utils/diagnostics.py | 4 ++--",
            patch_filename="codemender-fix-a4058a05.patch",
            upstream_repo="acme/app",
            active_model="gemini-4-carbon",
        )
        self.assertIn("git clone https://github.com/acme/app.git", guide)
        self.assertIn("git am --3way codemender-fix-a4058a05.patch", guide)
        self.assertIn("patch -p1 < codemender-fix-a4058a05.patch", guide)
        self.assertIn("Google CodeMender", guide)
        # Ensure external APPLY_PATCH.md omits internal model codenames and private repo URLs
        self.assertNotIn("gemini-4-carbon", guide)
        self.assertNotIn("collinfr/acme-app-codemender", guide)

    def test_private_repo_handoff_note_in_pr_body(self):
        finding = {
            "id": "4da58d88",
            "severity": "MEDIUM",
            "type": "Security Finding",
            "vuln_id": "CWE-755",
            "file": "avaya-infinity-twilio-sms-connector/src/controllers/configController.js",
            "title": "Unhandled Promise Rejection During Asynchronous Service Reinitialization in setConfig",
            "confidence": "90%",
            "models": ["gemini-4-argon"],
        }
        body = build_pr_body(
            "collinfr/Avaya-Infinity-sample-applications-codemender",
            "main",
            "main",
            finding,
            "Awaits async reinitialization.",
            " 4 files changed, 15 insertions(+), 6 deletions(-)",
            patch_filename="codemender-fix-4da58d88.patch",
            upstream_repo="Avaya-Infinity/sample-applications",
            is_private=True,
        )
        self.assertIn("Private Fork Handoff", body)
        self.assertIn("Download `APPLY_PATCH.md`", body)

    def test_issue_metadata_overrides_alphabetical_git_file_and_parses_severity(self):
        # Regression test for Avaya Issue #12 where config/environment.js sorted before configController.js
        finding = {
            "id": "4da58d88",
            "full_id": "4da58d88",
            "severity": "HIGH",
            "type": "Security Finding",
            "file": "",
            "title": "",
            "confidence": "100%",
            "analysis": "",
            "snippet": "",
            "vuln_id": "",
            "issue_number": None,
            "modified_files": [
                "avaya-infinity-twilio-sms-connector/src/config/environment.js",
                "avaya-infinity-twilio-sms-connector/src/controllers/configController.js",
            ],
            "models": ["gemini-4-argon"],
        }
        issue_obj = {
            "number": 12,
            "title": "Unhandled Promise Rejection During Asynchronous Service Reinitialization in setConfig Leading to Denial of Service in avaya-infinity-twilio-sms-connector/src/controllers/configController.js (4da58d88)",
            "labels": [{"name": "codemender"}, {"name": "severity:medium"}],
            "body": (
                '<!-- codemender-finding-metadata\n'
                '{\n'
                '  "file": "avaya-infinity-twilio-sms-connector/src/controllers/configController.js",\n'
                '  "vuln_type": "Security Finding",\n'
                '  "cwe": "CWE-755",\n'
                '  "start_line": 40,\n'
                '  "end_line": 85,\n'
                '  "finding_id": "4da58d88",\n'
                '  "confidence": "90%",\n'
                '  "models": ["gemini-4-argon"]\n'
                '}\n'
                '-->\n\n'
                '| **Severity** | **🟡 MEDIUM** |\n'
                '| **Confidence** | **90%** |\n'
            ),
        }
        apply_issue_to_finding(finding, issue_obj)
        self.assertEqual(finding["file"], "avaya-infinity-twilio-sms-connector/src/controllers/configController.js")
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["confidence"], "90%")
        self.assertEqual(finding["vuln_id"], "CWE-755")

        # Verify descriptive upstream commit message omits [CodeMender], hash, and internal model codenames
        rationale = extract_fix_rationale("/nonexistent", finding)
        msg = build_upstream_commit_message(
            "4da58d88", finding, fix_rationale=rationale, upstream_repo="Avaya-Infinity/sample-applications"
        )
        subject = msg.splitlines()[0]
        self.assertTrue(subject.startswith("fix(twilio-sms-connector): "), f"Unexpected subject: {subject}")
        self.assertIn("unhandled promise rejection", subject)
        self.assertNotIn("[CodeMender]", msg)
        self.assertNotIn("gemini-4-argon", msg)
        self.assertNotIn("4da58d88", subject)
        self.assertIn("Generated-by: Google CodeMender", msg)
        self.assertIn("CWE-755", msg)
        self.assertIn("MEDIUM", msg)
        self.assertIn("configController.js", msg)

    def test_attach_artifacts_prioritizes_patch_and_guide(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "cm-fix.log"), "w") as f:
                f.write("fix log\n")
            with open(os.path.join(tmpdir, "codemender-fix-a4058a05.patch"), "w") as f:
                f.write("From 0000000 Mon Sep 17 00:00:00 2001\n")
            with open(os.path.join(tmpdir, "APPLY_PATCH.md"), "w") as f:
                f.write("# Guide\n")

            entries = attach_artifacts.list_artifact_files(tmpdir)
            self.assertEqual(entries[0][0], "codemender-fix-a4058a05.patch")
            self.assertEqual(entries[1][0], "APPLY_PATCH.md")
            self.assertIn("Patch", attach_artifacts.categorize_artifact("codemender-fix-a4058a05.patch"))

            attach_artifacts.write_directory_readme("collinfr/acme-app-codemender", "fix/a4058a05", tmpdir)
            with open(os.path.join(tmpdir, "README.md")) as rf:
                readme = rf.read()
            self.assertIn("Download Upstream Maintainer Patch", readme)
            self.assertIn("APPLY_PATCH.md", readme)
            self.assertIn("Fix Verification", attach_artifacts.categorize_artifact("fix-verification.json"))
            self.assertIn("Exploit Replay", attach_artifacts.categorize_artifact("fix-verify-patched-exploit.log"))
            self.assertIn("Post-Fix Adversarial", attach_artifacts.categorize_artifact("cm-verify-postfix.log"))

    def test_pr_body_and_patch_guide_with_fix_verification(self):
        finding = {
            "id": "1cc408dc",
            "full_id": "1cc408dc9999",
            "severity": "CRITICAL",
            "type": "Buffer Overflow",
            "vuln_id": "CWE-120",
            "file": "zlib/contrib/iostream2/zstream.h",
            "title": "Unbounded Buffer Overflow in izstream::operator>>",
            "confidence": "100%",
            "analysis": "Unbounded copy into stack buffer.",
            "start_line": 138,
            "end_line": 143,
            "issue_number": 2,
            "models": ["gemini-4-neon"],
        }
        verified_data = {
            "overall_verdict": "verified",
            "layer_a": {
                "status": "blocked",
                "summary": "Original `exploit.sh` reproduced on base (exit 0) and was blocked on patched PR commit (exit 1).",
                "baseline_log_file": "fix-verify-baseline-exploit.log",
                "patched_log_file": "fix-verify-patched-exploit.log",
            },
            "layer_b": {
                "status": "confirmed_fixed",
                "summary": "Adversarial `cm verify` on patched commit confirmed the vulnerability is remediated (`FIXED`).",
                "fallback": "gemini-4-neon → gemini-3.8-flash-cyber",
                "log_file": "cm-verify-postfix.log",
            },
        }
        rationale = extract_fix_rationale("/nonexistent", finding)
        body = build_pr_body(
            "collinfr/elastic-quark-codemender", "main", "main",
            finding, rationale, "1 file changed, 12 insertions(+), 2 deletions(-)",
            fix_verification=verified_data,
        )
        self.assertIn("Fix Effectiveness Verified", body)
        self.assertIn("Layer A — Immutable `exploit.sh` Replay", body)
        self.assertIn("Layer B — Adversarial `cm verify` on PR", body)
        self.assertIn("fix-verify-baseline-exploit.log", body)
        self.assertIn("cm-verify-postfix.log", body)
        self.assertNotIn("[!WARNING]", body)

        # Public-safe APPLY_PATCH.md includes verification summary without internal model codenames or private URLs
        guide = build_upstream_patch_guide(
            "1cc408dc", "collinfr/elastic-quark-codemender", finding, rationale,
            "1 file changed", "codemender-fix-1cc408dc.patch",
            upstream_repo="elastic/quark", fix_verification=verified_data,
        )
        self.assertIn("Patch Verification Summary", guide)
        self.assertIn("Fix Effectiveness Verified", guide)
        self.assertNotIn("gemini-4-neon", guide)
        self.assertNotIn("gemini-3.8-flash-cyber", guide)
        self.assertNotIn("collinfr/elastic-quark-codemender", guide)

        # Needs-review (bypass / still vulnerable) adds WARNING banner
        failed_data = {
            "overall_verdict": "needs_review",
            "layer_a": {"status": "still_vulnerable", "summary": "Exploit still returned exit 0."},
            "layer_b": {"status": "skipped", "summary": "Skipped — Layer A already failed"},
        }
        body_fail = build_pr_body(
            "collinfr/elastic-quark-codemender", "main", "main",
            finding, rationale, "1 file changed",
            fix_verification=failed_data,
        )
        self.assertIn("[!WARNING]", body_fail)
        self.assertIn("Needs Manual Review", body_fail)
        self.assertIn("Still Vulnerable", body_fail)

    def test_user_facing_links_use_github_storage_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "report.html"), "w") as f:
                f.write("<html><body>report</body></html>\n")
            with open(os.path.join(tmpdir, "codemender-fix-a4058a05.patch"), "w") as f:
                f.write("From 0000000 Mon Sep 17 00:00:00 2001\n")
            attach_artifacts.write_directory_readme("collinfr/acme-app-codemender", "fix/a4058a05", tmpdir)
            with open(os.path.join(tmpdir, "README.md")) as rf:
                readme = rf.read()
            self.assertIn("https://github.com/collinfr/acme-app-codemender/raw/codemender/artifacts/fix/a4058a05/report.html", readme)
            self.assertNotIn("storage.cloud.google.com", readme)
            self.assertNotIn("console.cloud.google.com/storage", readme)
            self.assertNotIn("gs://", readme)

            section = attach_artifacts.build_artifacts_section(
                "collinfr/acme-app-codemender", "fix/a4058a05", tmpdir, published_to_gh=False
            )
            self.assertNotIn("console.cloud.google.com/storage", section)
            self.assertNotIn("gs://", section)

        finding = {
            "id": "a4058a05",
            "full_id": "a4058a05",
            "severity": "HIGH",
            "type": "Command Injection",
            "vuln_id": "CWE-78",
            "file": "app.py",
            "title": "OS Command Injection",
            "confidence": "95%",
            "analysis": "Shell metacharacters passed to os.system.",
            "start_line": 10,
            "end_line": 20,
            "issue_number": 5,
            "models": ["gemini-4-hydrogen"],
        }
        body = build_pr_body(
            "collinfr/acme-app-codemender", "main", "main",
            finding, "Use subprocess list args.", "1 file changed",
            patch_filename="codemender-fix-a4058a05.patch",
            artifacts_bucket="codemender-artifacts-cm-gh-506516",
        )
        self.assertIn("https://github.com/collinfr/acme-app-codemender/tree/codemender/artifacts/fix/a4058a05", body)
        self.assertNotIn("storage.cloud.google.com", body)
        self.assertNotIn("GCS Copy", body)
        self.assertNotIn("gs://", body)

if __name__ == "__main__":
    unittest.main()

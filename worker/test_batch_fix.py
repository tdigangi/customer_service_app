#!/usr/bin/env python3
"""Unit tests for worker/batch_fix.py (multi-commit patch export, verdicts, PR body, APPLY_PATCH.md)."""

import os
import subprocess
import tempfile
import unittest

import batch_fix


class TestBatchFix(unittest.TestCase):
    def test_group_overall_verdict_logic(self):
        # All included verified -> verified (even if another finding was cleanly quarantined/excluded)
        results = [
            {"included": True, "overall_verdict": "verified"},
            {"included": True, "overall_verdict": "verified"},
            {"included": False, "overall_verdict": "needs_review", "status": "quarantined"},
        ]
        self.assertEqual(batch_fix.compute_group_overall_verdict(results), "verified")

        # Any included needs_review -> needs_review (opens as Draft PR)
        results_bad = [
            {"included": True, "overall_verdict": "verified"},
            {"included": True, "overall_verdict": "needs_review"},
        ]
        self.assertEqual(batch_fix.compute_group_overall_verdict(results_bad), "needs_review")

        # Verified + inconclusive -> partial
        results_part = [
            {"included": True, "overall_verdict": "verified"},
            {"included": True, "overall_verdict": "inconclusive"},
        ]
        self.assertEqual(batch_fix.compute_group_overall_verdict(results_part), "partial")

        # Zero included -> no_changes
        self.assertEqual(batch_fix.compute_group_overall_verdict([{"included": False}]), "no_changes")

    def test_export_batch_patch_series_mbox_squashed_and_individual(self):
        """Creates a real 2-commit git repo editing adjacent lines and confirms mbox + squashed diff both apply cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            art_dir = os.path.join(tmp, "artifacts")
            os.makedirs(repo_dir)
            subprocess.run(["git", "init", repo_dir], check=True, capture_output=True)
            subprocess.run(["git", "-C", repo_dir, "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", repo_dir, "config", "user.email", "test@example.com"], check=True)

            target = os.path.join(repo_dir, "zstream.h")
            with open(target, "w") as f:
                f.write("line1\nline2\nline3\nline4\n")
            subprocess.run(["git", "-C", repo_dir, "add", "."], check=True)
            subprocess.run(["git", "-C", repo_dir, "commit", "-m", "initial"], check=True, capture_output=True)
            base_sha = subprocess.check_output(["git", "-C", repo_dir, "rev-parse", "HEAD"], text=True).strip()

            # Commit 1 edits line2
            with open(target, "w") as f:
                f.write("line1\nline2_fixed_A\nline3\nline4\n")
            subprocess.run(["git", "-C", repo_dir, "commit", "-am", "fix(iostream2): bound read_string"], check=True, capture_output=True)

            # Commit 2 edits adjacent line3 (overlapping hunk context!)
            with open(target, "w") as f:
                f.write("line1\nline2_fixed_A\nline3_fixed_B\nline4\n")
            subprocess.run(["git", "-C", repo_dir, "commit", "-am", "fix(iostream2): check gzread length"], check=True, capture_output=True)

            exports = batch_fix.export_batch_patch_series(repo_dir, base_sha, art_dir, "zlib-iostream2")
            self.assertEqual(exports["mbox_patch"], "codemender-fix-batch-zlib-iostream2.patch")
            self.assertEqual(exports["squashed_diff"], "codemender-fix-batch-zlib-iostream2.diff")
            self.assertEqual(len(exports["individual_patches"]), 2)

            # Test applying BOTH formats cleanly to fresh clones at base_sha!
            # 1. git am --3way on mbox .patch replays both atomic commits cleanly
            clone_am = os.path.join(tmp, "clone_am")
            subprocess.run(["git", "clone", repo_dir, clone_am], check=True, capture_output=True)
            subprocess.run(["git", "-C", clone_am, "config", "user.name", "Maintainer"], check=True)
            subprocess.run(["git", "-C", clone_am, "config", "user.email", "m@example.com"], check=True)
            subprocess.run(["git", "-C", clone_am, "checkout", base_sha], check=True, capture_output=True)
            res_am = subprocess.run(
                ["git", "-C", clone_am, "am", "--3way", os.path.join(art_dir, exports["mbox_patch"])],
                capture_output=True, text=True,
            )
            self.assertEqual(res_am.returncode, 0, res_am.stderr)
            cnt = subprocess.check_output(["git", "-C", clone_am, "rev-list", "--count", f"{base_sha}..HEAD"], text=True).strip()
            self.assertEqual(cnt, "2")

            # 2. git apply --check on squashed .diff succeeds cleanly despite overlapping hunk lines!
            clone_apply = os.path.join(tmp, "clone_apply")
            subprocess.run(["git", "clone", repo_dir, clone_apply], check=True, capture_output=True)
            subprocess.run(["git", "-C", clone_apply, "checkout", base_sha], check=True, capture_output=True)
            res_chk = subprocess.run(
                ["git", "-C", clone_apply, "apply", "--check", os.path.join(art_dir, exports["squashed_diff"])],
                capture_output=True, text=True,
            )
            self.assertEqual(res_chk.returncode, 0, res_chk.stderr)

    def test_batch_pr_body_and_public_safe_apply_guide(self):
        group = {
            "group_id": "elftoolchain-libelf-ar",
            "label": "elftoolchain/libelf/libelf_ar",
            "branch": "codemender/fix-batch-elftoolchain-libelf-ar",
            "highest_severity": "CRITICAL",
        }
        finding_results = [
            {
                "issue_number": 4,
                "finding_id": "24a20191",
                "severity": "CRITICAL",
                "file": "elftoolchain/libelf/libelf_ar.c",
                "cwe": "CWE-190",
                "title": "Integer overflow in _libelf_ar_process_svr4_symtab",
                "status": "committed",
                "included": True,
                "commit_sha": "abc12345",
                "commit_subject": "fix(libelf): prevent integer overflow in svr4 symtab",
                "layer_a": {"status": "blocked", "patched_log_file": "fix-verify-patched-24a20191.log"},
                "layer_b": {"status": "confirmed_fixed", "fallback": "gemini-4-neon → gemini-3.8-flash-cyber", "log_file": "cm-verify-postfix-24a20191.log"},
                "overall_verdict": "verified",
            },
            {
                "issue_number": 26,
                "finding_id": "e156d1af",
                "severity": "HIGH",
                "file": "elftoolchain/libelf/libelf_ar.c",
                "cwe": "CWE-125",
                "title": "OOB read in _libelf_ar_process_svr4_symtab",
                "status": "subsumed_verified",
                "included": True,
                "commit_sha": "abc12345",
                "commit_subject": "Subsumed by earlier commit in this PR",
                "layer_a": {"status": "blocked"},
                "layer_b": {"status": "skipped"},
                "overall_verdict": "verified",
            },
            {
                "issue_number": 23,
                "finding_id": "d92a5259",
                "severity": "HIGH",
                "file": "elftoolchain/libelf/libelf_ar.c",
                "cwe": "CWE-191",
                "title": "Integer underflow in _libelf_ar_open_member",
                "status": "quarantined",
                "included": False,
                "reason": "Rolled back commit (build_error)",
                "overall_verdict": "needs_review",
            },
        ]
        exports = {
            "mbox_patch": "codemender-fix-batch-elftoolchain-libelf-ar.patch",
            "squashed_diff": "codemender-fix-batch-elftoolchain-libelf-ar.diff",
            "individual_patches": ["patches/0001-fix-libelf.patch"],
            "diff_stat": "elftoolchain/libelf/libelf_ar.c | 24 ++++++++++++++----",
        }

        body = batch_fix.build_batch_pr_body(
            repo="collinfr/elastic-quark-codemender",
            ref="main",
            base_ref="main",
            group=group,
            finding_results=finding_results,
            patch_exports=exports,
            upstream_repo="elastic/quark",
            is_private=True,
            model_used="gemini-4-neon",
        )
        # Only included issues in Closes line (never quarantined #23!)
        self.assertIn("Closes #4, Closes #26", body)
        self.assertNotIn("Closes #23", body)
        self.assertIn("Skipped / Quarantined Findings", body)
        self.assertIn("git am --3way codemender-fix-batch-elftoolchain-libelf-ar.patch", body)
        self.assertIn("git apply --check codemender-fix-batch-elftoolchain-libelf-ar.diff", body)
        self.assertIn("Private Fork Handoff", body)
        # Ensure verdict badge is not double-bolded (**✅ **...****)
        self.assertNotIn("****", body)

        # Public-safe APPLY_PATCH.md MUST NOT leak internal model codenames or private fork URLs!
        guide = batch_fix.build_batch_apply_patch_guide(group, finding_results, exports, upstream_repo="elastic/quark")
        self.assertIn("git am --3way codemender-fix-batch-elftoolchain-libelf-ar.patch", guide)
        self.assertIn("git apply --check codemender-fix-batch-elftoolchain-libelf-ar.diff", guide)
        self.assertNotIn("gemini-4-neon", guide)
        self.assertNotIn("gemini-3.8-flash-cyber", guide)
        self.assertNotIn("collinfr/elastic-quark-codemender", guide)
        self.assertIn("elastic/quark", guide)

    def test_parse_cli_args_preserves_model_flags_json(self):
        args = batch_fix.parse_cli_args([
            "--plan-uri", "gs://bucket/plan-1.json",
            "--group-id", "cjson-c",
            "--repo", "collinfr/elastic-quark-codemender",
            "--model-flags-json", '["--model", "gemini-4-neon"]',
        ])
        self.assertEqual(args.resolved_model_flags, ["--model", "gemini-4-neon"])

    def test_compute_verdict_surfaces_fix_error(self):
        self.assertEqual(
            batch_fix.compute_group_overall_verdict([
                {"included": False, "status": "fix_error", "overall_verdict": "inconclusive"},
                {"included": False, "status": "fix_error", "overall_verdict": "inconclusive"},
            ]),
            "error",
        )

    def test_resolve_finding_disambiguates_multiple_same_file_imports(self):
        from unittest import mock
        import resolve_finding

        cm_db = []
        imported_ids = iter(["id111111", "id222222", "id333333"])

        def fake_query(project_dir="."):
            return list(cm_db)

        def fake_import(finding_dict, project_dir="."):
            cm_db.append({
                "finding_id": next(imported_ids),
                "file_path": finding_dict["file_path"],
                "start_line": finding_dict["line"],
                "title": finding_dict["title"],
            })
            return True

        issues = {
            4: {"number": 4, "title": "[CodeMender CRITICAL] Issue A in elftoolchain/libelf/libelf_ar.c (24a20191)", "body": "| **Vulnerable File** | `elftoolchain/libelf/libelf_ar.c` (L435) |"},
            23: {"number": 23, "title": "[CodeMender HIGH] Issue B in elftoolchain/libelf/libelf_ar.c (d92a5259)", "body": "| **Vulnerable File** | `elftoolchain/libelf/libelf_ar.c` (L212) |"},
            24: {"number": 24, "title": "[CodeMender HIGH] Issue C in elftoolchain/libelf/libelf_ar.c (b2ecde49)", "body": "| **Vulnerable File** | `elftoolchain/libelf/libelf_ar.c` (L341) |"},
        }

        with mock.patch.object(resolve_finding, "query_cm_findings", side_effect=fake_query), \
             mock.patch.object(resolve_finding, "import_finding_to_codemender", side_effect=fake_import), \
             mock.patch.object(resolve_finding, "fetch_issue_data", side_effect=lambda repo, num, vid: issues[int(num)]), \
             mock.patch.object(resolve_finding, "extract_original_scan_artifacts", return_value=None):
            r1 = resolve_finding.resolve_and_import("24a20191", 4, "org/repo", ".", "/tmp")
            r2 = resolve_finding.resolve_and_import("d92a5259", 23, "org/repo", ".", "/tmp")
            r3 = resolve_finding.resolve_and_import("b2ecde49", 24, "org/repo", ".", "/tmp")

        self.assertEqual([r1, r2, r3], ["id111111", "id222222", "id333333"])

    def test_ensure_git_excludes_keeps_cm_project_out_of_commits_and_intact(self):
        import shutil
        tmp = tempfile.mkdtemp(prefix="cm-exclude-test-")
        try:
            subprocess.run(["git", "init", tmp], check=True, capture_output=True)
            subprocess.run(["git", "-C", tmp, "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", tmp, "config", "user.email", "test@example.com"], check=True, capture_output=True)
            with open(os.path.join(tmp, "app.c"), "w", encoding="utf-8") as f:
                f.write("int main(void) { return 0; }\n")
            subprocess.run(["git", "-C", tmp, "add", "app.c"], check=True, capture_output=True)
            subprocess.run(["git", "-C", tmp, "commit", "-m", "init"], check=True, capture_output=True)

            batch_fix.ensure_git_excludes(tmp)
            cm_proj = os.path.join(tmp, ".cm_project")
            with open(cm_proj, "w", encoding="utf-8") as f:
                f.write('{"project_id": "abc"}\n')
            with open(os.path.join(tmp, "app.c"), "w", encoding="utf-8") as f:
                f.write("int main(void) { return 1; }\n")

            status = subprocess.check_output(["git", "-C", tmp, "status", "--porcelain"], text=True)
            self.assertNotIn(".cm_project", status)
            self.assertIn("app.c", status)

            subprocess.run(["git", "-C", tmp, "add", "-A"], check=True, capture_output=True)
            staged = subprocess.check_output(["git", "-C", tmp, "diff", "--cached", "--name-only"], text=True)
            self.assertEqual(staged.strip(), "app.c")
            self.assertTrue(os.path.isfile(cm_proj))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

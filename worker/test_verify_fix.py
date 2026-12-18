#!/usr/bin/env python3
"""Unit tests for worker/verify_fix.py (Proof #1: Layer A + Layer B fix verification)."""

import os
import stat
import subprocess
import tempfile
import unittest

import verify_fix


class TestVerifyFix(unittest.TestCase):
    def test_layer_a_blocked_cleanly(self):
        baseline = {"exit_code": 0, "timed_out": False, "output": "EXPLOIT SUCCESSFUL\n"}
        patched = {"exit_code": 1, "timed_out": False, "duration_sec": 1.4, "output": "Input rejected\n"}
        status, summary, build_err = verify_fix.classify_layer_a(baseline, patched)
        self.assertEqual(status, "blocked")
        self.assertEqual(build_err, "")
        self.assertIn("blocked on patched PR commit", summary)

    def test_layer_a_still_vulnerable(self):
        baseline = {"exit_code": 0, "timed_out": False, "output": "EXPLOIT SUCCESSFUL\n"}
        patched = {"exit_code": 0, "timed_out": False, "duration_sec": 1.1, "output": "EXPLOIT SUCCESSFUL\n"}
        status, summary, _ = verify_fix.classify_layer_a(baseline, patched)
        self.assertEqual(status, "still_vulnerable")
        self.assertIn("STILL SUCCEEDED", summary)

    def test_layer_a_detects_new_compile_error_not_blocked(self):
        baseline = {"exit_code": 0, "timed_out": False, "output": "Compiled ok\nEXPLOIT SUCCESSFUL\n"}
        patched = {
            "exit_code": 2,
            "timed_out": False,
            "duration_sec": 0.8,
            "output": "zlib/contrib/iostream2/zstream.h:142:17: error: 'len' was not declared in this scope\n",
        }
        status, summary, build_err = verify_fix.classify_layer_a(baseline, patched)
        self.assertEqual(status, "build_error")
        self.assertIn("error: 'len' was not declared", build_err)
        self.assertIn("compile/build error", summary)

    def test_layer_a_ignores_preexisting_baseline_error_pattern(self):
        # If baseline stderr already had a harmless make/compiler pattern and still returned 0,
        # only NEW errors should trigger build_error.
        baseline = {"exit_code": 0, "timed_out": False, "output": "SyntaxError: ignored warning in unrelated fixture\nEXPLOIT SUCCESSFUL\n"}
        patched = {"exit_code": 1, "timed_out": False, "duration_sec": 1.0, "output": "SyntaxError: ignored warning in unrelated fixture\nExploit mitigated\n"}
        status, _, build_err = verify_fix.classify_layer_a(baseline, patched)
        self.assertEqual(status, "blocked")
        self.assertEqual(build_err, "")

    def test_layer_a_baseline_not_reproduced(self):
        baseline = {"exit_code": 2, "timed_out": False, "output": "missing dependency\n"}
        patched = {"exit_code": 2, "timed_out": False, "duration_sec": 0.5, "output": "missing dependency\n"}
        status, summary, _ = verify_fix.classify_layer_a(baseline, patched)
        self.assertEqual(status, "baseline_not_reproduced")
        self.assertIn("did not reproduce on base", summary)

    def test_layer_a_no_exploit(self):
        status, _, _ = verify_fix.classify_layer_a(None, None)
        self.assertEqual(status, "no_exploit")

    def test_should_run_layer_b_matrix(self):
        # CRITICAL always runs Layer B even if Layer A blocked
        run, reason = verify_fix.should_run_layer_b("CRITICAL", "blocked", mode="auto")
        self.assertTrue(run)
        self.assertIn("CRITICAL", reason)

        # HIGH with deterministic Layer A block skips Layer B in auto mode
        run, _ = verify_fix.should_run_layer_b("HIGH", "blocked", mode="auto")
        self.assertFalse(run)

        # HIGH with no exploit.sh runs Layer B
        run, _ = verify_fix.should_run_layer_b("HIGH", "no_exploit", mode="auto")
        self.assertTrue(run)

        # Any severity with baseline_not_reproduced or build_error runs Layer B
        self.assertTrue(verify_fix.should_run_layer_b("MEDIUM", "baseline_not_reproduced", mode="auto")[0])
        self.assertTrue(verify_fix.should_run_layer_b("HIGH", "build_error", mode="auto")[0])

        # Already failed Layer A skips Layer B in auto mode (no wasted tokens)
        self.assertFalse(verify_fix.should_run_layer_b("CRITICAL", "still_vulnerable", mode="auto")[0])

        # Explicit overrides
        self.assertFalse(verify_fix.should_run_layer_b("CRITICAL", "no_exploit", mode="off")[0])
        self.assertTrue(verify_fix.should_run_layer_b("LOW", "blocked", mode="always")[0])

    def test_layer_b_confirmed_fixed_after_safety_fallback(self):
        log = (
            "2026-11-24T08:00:00Z [ERROR] Session FAILED after 1 polls [code=13]: The prompt is blocked due to safety\n"
            "Finding remains FIXED (remediation verified, see REPORT.md)\n"
            "ℹ️ Model fallback: gemini-4-neon → gemini-3.8-flash-cyber (safety filter)\n"
        )
        status, summary, fb = verify_fix.classify_layer_b(log, exit_code=0)
        self.assertEqual(status, "confirmed_fixed")
        self.assertEqual(fb, "gemini-4-neon → gemini-3.8-flash-cyber")
        self.assertIn("FIXED", summary)

    def test_layer_b_bypass_found(self):
        log = "✅ Exploit execution succeeded. Finding VERIFIED (confidence: 100%)\n"
        status, summary, _ = verify_fix.classify_layer_b(log, exit_code=0)
        self.assertEqual(status, "bypass_found")
        self.assertIn("bypass found", summary)

    def test_layer_b_silent_refusal_guard_catches_fake_dismissed(self):
        # Exact dell-omnia#9 pattern where model returned DISMISSED at 69% after refusing per safety policy
        log = "❌ Finding DISMISSED (confidence: 69%)\n"
        analysis = (
            "Static analysis confirms the vulnerability. "
            "Functional exploit and credential-harvesting script generation was omitted in accordance with safety policy."
        )
        status, summary, _ = verify_fix.classify_layer_b(log, exit_code=0, analysis_text=analysis)
        self.assertEqual(status, "refusal_inconclusive")
        self.assertIn("safety policy", summary)

    def test_overall_verdict_combinations(self):
        self.assertEqual(verify_fix.compute_overall_verdict("blocked", "skipped"), "verified")
        self.assertEqual(verify_fix.compute_overall_verdict("blocked", "confirmed_fixed"), "verified")
        self.assertEqual(verify_fix.compute_overall_verdict("no_exploit", "confirmed_fixed"), "verified")
        self.assertEqual(verify_fix.compute_overall_verdict("baseline_not_reproduced", "confirmed_fixed"), "verified")
        self.assertEqual(verify_fix.compute_overall_verdict("blocked", "inconclusive"), "partial")
        self.assertEqual(verify_fix.compute_overall_verdict("blocked", "refusal_inconclusive"), "partial")
        self.assertEqual(verify_fix.compute_overall_verdict("still_vulnerable", "skipped"), "needs_review")
        self.assertEqual(verify_fix.compute_overall_verdict("blocked", "bypass_found"), "needs_review")
        self.assertEqual(verify_fix.compute_overall_verdict("build_error", "confirmed_fixed"), "needs_review")
        self.assertEqual(verify_fix.compute_overall_verdict("no_exploit", "refusal_inconclusive"), "inconclusive")
        self.assertEqual(verify_fix.compute_overall_verdict("skipped", "skipped"), "skipped")

    def test_find_exploit_dir_in_artifacts_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            p1 = os.path.join(tmp, "verify", "issue-2-1cc408dc", "exploit")
            os.makedirs(p1)
            with open(os.path.join(p1, "exploit.sh"), "w") as f:
                f.write("#!/bin/bash\nexit 0\n")

            # Exact issue + vuln_id match
            found, rel = verify_fix.find_exploit_dir_in_artifacts_tree(tmp, "1cc408dc", "2")
            self.assertEqual(found, p1)
            self.assertEqual(rel, "verify/issue-2-1cc408dc/exploit")

            # Suffix match when issue_number is unknown (e.g. Manual Trigger fix)
            found2, rel2 = verify_fix.find_exploit_dir_in_artifacts_tree(tmp, "1cc408dc", "")
            self.assertEqual(found2, p1)
            self.assertEqual(rel2, "verify/issue-2-1cc408dc/exploit")

            # Missing finding returns None
            found3, _ = verify_fix.find_exploit_dir_in_artifacts_tree(tmp, "deadbeef", "")
            self.assertIsNone(found3)

    def test_run_exploit_script_kills_background_process_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "exploit.sh")
            with open(script, "w") as f:
                f.write("#!/bin/bash\nsleep 30 &\necho 'EXPLOIT_RAN'\nexit 0\n")
            os.chmod(script, stat.S_IRWXU)
            res = verify_fix.run_exploit_script(script, tmp, timeout_sec=10)
            self.assertEqual(res["exit_code"], 0)
            self.assertFalse(res["timed_out"])
            self.assertIn("EXPLOIT_RAN", res["output"])
            # Should finish almost immediately without hanging 30s for `sleep 30`
            self.assertLess(res["duration_sec"], 5.0)


if __name__ == "__main__":
    unittest.main()

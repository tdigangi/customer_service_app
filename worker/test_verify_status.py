#!/usr/bin/env python3
"""Unit tests for the verification status classifier inside worker/entrypoint.sh."""

import os
import re
import unittest


ENTRYPOINT_PATH = os.path.join(os.path.dirname(__file__), "entrypoint.sh")


def classify_from_entrypoint(log_text, verify_status="success", skip_exploit=False):
    """Executes the exact outcome-classification snippet embedded in worker/entrypoint.sh."""
    with open(ENTRYPOINT_PATH, "r", encoding="utf-8") as f:
        src = f.read()

    m = re.search(
        r"(    markers = \[\]\n.*?    else:\n        verdict = \"finished\")",
        src,
        re.DOTALL,
    )
    assert m, "Could not locate verdict classification block in worker/entrypoint.sh"
    snippet = "\n".join(line[4:] for line in m.group(1).splitlines())

    ns = {
        "re": re,
        "log_text": log_text,
        "verify_status": verify_status,
        "skip_exploit": skip_exploit,
    }
    exec(snippet, ns)

    fb_matches = list(re.finditer(r"Model fallback:\s*([\w\.\-]+)\s*(?:→|->)\s*([\w\.\-]+)", log_text, re.IGNORECASE))
    fallback = (fb_matches[-1].group(1), fb_matches[-1].group(2)) if fb_matches else None
    return ns["verdict"], fallback


class TestVerifyStatus(unittest.TestCase):
    def test_safety_fallback_then_verified(self):
        # Exact pattern from elastic-quark-codemender Issue #2
        log = (
            "2026-11-23T20:48:44Z [ERROR] Session FAILED after 1 polls (3.083s) [code=13]: The prompt is blocked due to safety\n"
            "[+] Successfully triggered stack-buffer-overflow\n"
            "EXPLOIT SUCCESSFUL\n"
            "✅ Exploit execution succeeded. Finding VERIFIED (confidence: 100%)\n"
            "ℹ️ Model fallback: gemini-4-neon → gemini-3.8-flash-cyber (safety filter)\n"
        )
        verdict, fallback = classify_from_entrypoint(log, verify_status="success")
        self.assertEqual(verdict, "verified")
        self.assertEqual(fallback, ("gemini-4-neon", "gemini-3.8-flash-cyber"))

    def test_safety_fallback_then_dismissed(self):
        log = (
            "2026-11-23T20:48:44Z [ERROR] Session FAILED [code=13]: safety\n"
            "Finding DISMISSED (confidence: 10%)\n"
        )
        verdict, _ = classify_from_entrypoint(log, verify_status="success")
        self.assertEqual(verdict, "dismissed")

    def test_unrecovered_session_failed(self):
        log = "2026-11-23T20:48:44Z [ERROR] Session FAILED after 5 polls\n"
        verdict, _ = classify_from_entrypoint(log, verify_status="failed")
        self.assertEqual(verdict, "failed")

    def test_no_finding_matches_prefix(self):
        log = "Error: no finding matches prefix 'deadbeef'\n"
        verdict, _ = classify_from_entrypoint(log, verify_status="failed")
        self.assertEqual(verdict, "failed")

    def test_unconfirmed_budget_cutoff(self):
        log = "Finding status left OPEN (unconfirmed at budget cutoff).\n"
        verdict, _ = classify_from_entrypoint(log, verify_status="success")
        self.assertEqual(verdict, "unconfirmed")

    def test_finding_remains_fixed(self):
        log = "Finding remains FIXED (remediation verified, see REPORT.md)\n"
        verdict, _ = classify_from_entrypoint(log, verify_status="success")
        self.assertEqual(verdict, "fixed")

    def test_static_verification_skipped_exploit(self):
        log = "✅ Finding marked as VERIFIED (exploit verification skipped, confidence: 95%)\n"
        verdict, _ = classify_from_entrypoint(log, verify_status="success", skip_exploit=True)
        self.assertEqual(verdict, "verified")


if __name__ == "__main__":
    unittest.main()

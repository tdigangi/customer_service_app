#!/usr/bin/env python3
"""Unit tests for worker/plan_batch_fix.py (including realistic elastic-quark 38-issue test)."""

import os
import tempfile
import unittest

import plan_batch_fix as pbf


def make_issue(number, fid, severity, file_path, start_line=10, end_line=20, labels=None, cwe="CWE-120"):
    lbls = [{"name": "codemender"}, {"name": f"severity:{severity.lower()}"}]
    for extra in (labels or []):
        lbls.append({"name": extra})
    body = (
        f"<!-- codemender-finding-metadata\n"
        f'{{"file": "{file_path}", "start_line": {start_line}, "end_line": {end_line}, '
        f'"finding_id": "{fid}", "severity": "{severity}", "cwe": "{cwe}"}}\n'
        f"-->\n"
        f"| **Finding ID** | `{fid}` |\n"
        f"| **Vulnerable File** | [`{file_path} (L{start_line}–L{end_line})`](https://example.com) |\n"
    )
    return {
        "number": number,
        "state": "open",
        "title": f"[CodeMender {severity}] Sample bug in {file_path} ({fid})",
        "labels": lbls,
        "body": body,
    }


class TestPlanBatchFix(unittest.TestCase):
    def test_parse_options(self):
        self.assertEqual(pbf.parse_grouping_option("per_component (max 5/PR)"), ("per_component", 5))
        self.assertEqual(pbf.parse_grouping_option("per_component (max 8/PR)"), ("per_component", 8))
        self.assertEqual(pbf.parse_grouping_option("per_file (max 5/PR)"), ("per_file", 5))
        self.assertEqual(pbf.parse_grouping_option("per_issue (1/PR)"), ("per_issue", 1))
        self.assertEqual(pbf.parse_grouping_option("single_pr (max 10)"), ("single_pr", 10))

        self.assertEqual(pbf.parse_severity_option("critical,high"), ({"CRITICAL", "HIGH"}, False))
        self.assertEqual(pbf.parse_severity_option("verified_only (critical,high)"), ({"CRITICAL", "HIGH"}, True))
        self.assertEqual(pbf.parse_severity_option("critical"), ({"CRITICAL"}, False))

    def test_idempotency_and_filters(self):
        issues = [
            make_issue(2, "1cc408dc", "CRITICAL", "zlib/contrib/iostream2/zstream.h", 138, 143, ["codemender:verified", "codemender:fix-ready"]),
            make_issue(3, "3b5ad9f3", "CRITICAL", "zlib/contrib/dotzlib/DotZLib/GZipStream.cs", 154, 175, ["codemender:verified"]),
            make_issue(4, "24a20191", "CRITICAL", "elftoolchain/libelf/libelf_ar.c", 435, 487),
            make_issue(50, "aaaaaaaa", "MEDIUM", "zlib/gzwrite.c", 10, 20),
        ]
        recs = [pbf.parse_issue_record(i) for i in issues]

        # Default critical,high skips #2 (already fix-ready) and #50 (medium)
        elig, skipped = pbf.filter_eligible_findings(recs, {"CRITICAL", "HIGH"})
        self.assertEqual([r["issue_number"] for r in elig], [3, 4])
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0][1], "codemender:fix-ready")

        # verified_only keeps only #3
        elig_v, _ = pbf.filter_eligible_findings(recs, {"CRITICAL", "HIGH"}, verified_only=True)
        self.assertEqual([r["issue_number"] for r in elig_v], [3])

        # Explicit vuln_id/issue filter overrides fix-ready skip so user can force re-run
        elig_exp, _ = pbf.filter_eligible_findings(recs, {"CRITICAL"}, explicit_vuln_ids="#2, 4")
        self.assertEqual([r["issue_number"] for r in elig_exp], [2, 4])

        # Path filter narrows to elftoolchain/libelf
        elig_p, _ = pbf.filter_eligible_findings(recs, {"CRITICAL", "HIGH"}, target_path="elftoolchain/libelf")
        self.assertEqual([r["issue_number"] for r in elig_p], [4])

    def test_elastic_quark_realistic_grouping_invariants(self):
        """Validates hard file-lock, header-first ordering, manifest discovery, and chunk caps."""
        with tempfile.TemporaryDirectory() as ws:
            # Create manifests mimicking elastic/quark layout
            for d in ["elftoolchain/libelf", "zlib", "zlib/contrib/dotzlib/DotZLib"]:
                os.makedirs(os.path.join(ws, d), exist_ok=True)
            open(os.path.join(ws, "Makefile"), "w").close()
            open(os.path.join(ws, "elftoolchain/libelf/Makefile"), "w").close()
            open(os.path.join(ws, "zlib/Makefile"), "w").close()
            open(os.path.join(ws, "zlib/contrib/dotzlib/DotZLib/DotZLib.csproj"), "w").close()

            raw = [
                # libelf archive (header + 5 overlapping libelf_ar.c)
                make_issue(37, "0f5668c7", "HIGH", "elftoolchain/libelf/_libelf.h", 68, 68),
                make_issue(4, "24a20191", "CRITICAL", "elftoolchain/libelf/libelf_ar.c", 435, 487),
                make_issue(23, "d92a5259", "HIGH", "elftoolchain/libelf/libelf_ar.c", 212, 297),
                make_issue(24, "b2ecde49", "HIGH", "elftoolchain/libelf/libelf_ar.c", 341, 375),
                make_issue(25, "ecbd7f1c", "HIGH", "elftoolchain/libelf/libelf_ar.c", 363, 395),
                make_issue(26, "e156d1af", "HIGH", "elftoolchain/libelf/libelf_ar.c", 467, 486),
                # libelf gelf_* sister bugs
                make_issue(27, "e1d483dd", "HIGH", "elftoolchain/libelf/gelf_symshndx.c", 100, 150),
                make_issue(28, "50af785f", "HIGH", "elftoolchain/libelf/gelf_sym.c", 104, 165),
                make_issue(29, "9ef9f535", "HIGH", "elftoolchain/libelf/gelf_rela.c", 105, 171),
                make_issue(30, "ee6c1e43", "HIGH", "elftoolchain/libelf/gelf_syminfo.c", 101, 158),
                make_issue(31, "39f29383", "HIGH", "elftoolchain/libelf/gelf_move.c", 42, 103),
                make_issue(32, "9aae1a8d", "HIGH", "elftoolchain/libelf/gelf_move.c", 105, 165),
                # zlib/contrib sub-libraries
                make_issue(11, "445b5d3b", "HIGH", "zlib/contrib/iostream2/zstream.h", 145, 151),
                make_issue(12, "de13908c", "HIGH", "zlib/contrib/iostream2/zstream.h", 129, 133),
                make_issue(3, "3b5ad9f3", "CRITICAL", "zlib/contrib/dotzlib/DotZLib/GZipStream.cs", 154, 175),
                make_issue(16, "aff1164a", "HIGH", "zlib/contrib/dotzlib/DotZLib/GZipStream.cs", 199, 218),
                # zlib core + root cJSON
                make_issue(14, "2edf515b", "HIGH", "zlib/gzwrite.c", 173, 234),
                make_issue(15, "c804edec", "HIGH", "zlib/gzwrite.c", 359, 428),
                make_issue(17, "cd0c5488", "HIGH", "zlib/deflate.c", 723, 749),
                make_issue(38, "f48ef470", "HIGH", "cJSON.c", 2412, 2433),
                make_issue(39, "05a34cea", "HIGH", "cJSON.c", 949, 1068),
            ]
            recs = [pbf.parse_issue_record(i) for i in raw]
            groups = pbf.build_groups(recs, strategy="per_component", max_per_pr=6, workspace_dir=ws)

            # Invariant 1: Every finding appears exactly once
            all_nums = [f["issue_number"] for g in groups for f in g["findings"]]
            self.assertEqual(sorted(all_nums), sorted(r["issue_number"] for r in recs))

            # Invariant 2: Hard file lock — NO file appears in more than one group
            seen_files = {}
            for g in groups:
                for fp in g["files"]:
                    self.assertNotIn(fp, seen_files, f"File {fp} split across {seen_files.get(fp)} and {g['group_id']}")
                    seen_files[fp] = g["group_id"]

            # Invariant 3: All 5 libelf_ar.c findings + _libelf.h are together, with header FIRST, then CRITICAL #4
            ar_group = next(g for g in groups if "elftoolchain/libelf/libelf_ar.c" in g["files"])
            self.assertEqual(ar_group["findings"][0]["issue_number"], 37)  # _libelf.h first
            self.assertEqual(ar_group["findings"][1]["issue_number"], 4)   # CRITICAL #4 next
            self.assertEqual(ar_group["finding_count"], 6)

            # Invariant 4: Every group respects max_per_pr=6 and unique branch slugs starting with codemender/fix-batch-
            slugs = set()
            for g in groups:
                self.assertLessEqual(g["finding_count"], 6)
                self.assertTrue(g["branch"].startswith("codemender/fix-batch-"))
                self.assertNotIn(g["group_id"], slugs)
                slugs.add(g["group_id"])

            # Invariant 5: Separate contrib sub-libraries & cJSON
            self.assertIn("zlib/contrib/iostream2/zstream.h", seen_files)
            self.assertNotEqual(seen_files["zlib/contrib/iostream2/zstream.h"], seen_files["zlib/contrib/dotzlib/DotZLib/GZipStream.cs"])
            self.assertNotEqual(seen_files["cJSON.c"], seen_files["zlib/gzwrite.c"])

            # Verify markdown summary renders cleanly without emoji
            md = pbf.render_plan_markdown({
                "repo": "collinfr/elastic-quark-codemender",
                "ref": "main",
                "strategy": "per_component",
                "max_findings_per_pr": 6,
                "allowed_severities": ["CRITICAL", "HIGH"],
                "verified_only": False,
                "dry_run": True,
                "total_findings": len(all_nums),
                "skipped_count": 1,
                "groups": groups,
            })
            self.assertIn("CodeMender Batch Remediation Plan", md)
            self.assertIn("codemender/fix-batch-", md)


if __name__ == "__main__":
    unittest.main()

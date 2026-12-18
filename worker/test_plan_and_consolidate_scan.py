#!/usr/bin/env python3
"""Unit tests for worker/plan_scan_shards.py and worker/consolidate_scan.py."""

import json
import os
import shutil
import tempfile
import unittest

import consolidate_scan
import plan_scan_shards


class TestPlanAndConsolidateScan(unittest.TestCase):
    def test_demo_repo_preserves_dvga_and_juice_shop_shards(self):
        entries = [
            ("dvga/app.py", "a" * 40),
            ("dvga/core/views.py", "b" * 40),
            ("juice-shop/server.ts", "c" * 40),
            ("juice-shop/routes/login.ts", "d" * 40),
        ]
        plan = plan_scan_shards.build_scan_plan("cloud-gtm/codemender-actions-demo", "main", entries)
        self.assertEqual(plan["effective_strategy"], "demo_apps")
        self.assertEqual([s["target_paths"] for s in plan["shards"]], [["dvga"], ["juice-shop"]])

    def test_demo_repo_auto_shards_polyglot_apps_directory(self):
        entries = [
            ("apps/README.md", "0" * 40),
            ("apps/cpp-httplib/httplib.h", "1" * 40),
            ("apps/go-fiber/app.go", "2" * 40),
            ("apps/java-vertx-web/src/main/java/App.java", "3" * 40),
            ("apps/python-starlette/starlette/applications.py", "4" * 40),
            ("apps/rust-tar/src/archive.rs", "5" * 40),
            ("apps/ts-hono/src/hono.ts", "6" * 40),
            ("apps/empty-docs/README.md", "7" * 40),
        ]
        for repo_name in ("cloud-gtm/codemender-actions-demo", "collinfr/codemender-demo-staging"):
            with self.subTest(repo=repo_name):
                plan = plan_scan_shards.build_scan_plan(repo_name, "main", entries, max_parallel=8)
                self.assertEqual(plan["scale_tier"], "demo_multi_app")
                self.assertEqual(plan["effective_strategy"], "demo_apps")
                self.assertEqual(
                    [s["target_paths"] for s in plan["shards"]],
                    [
                        ["apps/cpp-httplib"],
                        ["apps/go-fiber"],
                        ["apps/java-vertx-web"],
                        ["apps/python-starlette"],
                        ["apps/rust-tar"],
                        ["apps/ts-hono"],
                    ],
                )
                self.assertEqual(plan["shards"][0]["shard_id"], "shard-01-cpp-httplib")
                self.assertEqual(plan["selected_prod_files"], 6)
                self.assertLessEqual(len(plan["shards"]) * plan["deep_workers_per_shard"], 16)

    def test_small_repo_emits_single_root_shard(self):
        entries = [(f"src/mod_{i}.py", f"{i:040d}") for i in range(40)]
        plan = plan_scan_shards.build_scan_plan("acme/small-service", "main", entries)
        self.assertEqual(plan["scale_tier"], "small")
        self.assertEqual(len(plan["shards"]), 1)
        self.assertEqual(plan["shards"][0]["target_paths"], ["."])
        self.assertEqual(plan["deep_workers_per_shard"], 6)

    def test_large_repo_lpt_packs_into_single_wave_and_caps_global_workers(self):
        entries = []
        for pkg_idx in range(12):
            entries.append((f"packages/pkg_{pkg_idx}/package.json", "1" * 40))
            for f_idx in range(80):
                entries.append((f"packages/pkg_{pkg_idx}/src/file_{f_idx}.ts", "2" * 40))
        # 12 * 80 = 960 prod files -> Tier 2 (large)
        plan = plan_scan_shards.build_scan_plan("acme/large-monorepo", "main", entries, max_parallel=8)
        self.assertEqual(plan["scale_tier"], "large")
        self.assertEqual(plan["effective_strategy"], "sharded_full")
        self.assertGreaterEqual(len(plan["shards"]), 2)
        self.assertLessEqual(len(plan["shards"]), 8)
        self.assertEqual(plan["selected_prod_files"], 960)
        self.assertLessEqual(len(plan["shards"]) * plan["deep_workers_per_shard"], 16)

    def test_mega_monorepo_auto_ranks_attack_surface_into_8_parallel_shards_without_overlap(self):
        entries = []
        # Create 40 low-risk UI plugins (80 files each = 3,200 UI files)
        for i in range(40):
            entries.append((f"x-pack/plugins/ui_widget_{i}/kibana.jsonc", "1" * 40))
            for j in range(80):
                entries.append((f"x-pack/plugins/ui_widget_{i}/public/components/view_{j}.tsx", "2" * 40))
        # Create 8 high-risk server/auth/upload/connector plugins (45 files each = 360 server files)
        high_risk_names = [
            "fleet",
            "security_authn",
            "actions_webhooks",
            "ingest_archive_zip",
            "connectors_proxy",
            "saved_objects_api",
            "osquery_exec",
            "reporting_download",
        ]
        for name in high_risk_names:
            entries.append((f"x-pack/plugins/{name}/kibana.jsonc", "3" * 40))
            for j in range(45):
                entries.append((f"x-pack/plugins/{name}/server/routes/download_route_{j}.ts", "4" * 40))

        plan = plan_scan_shards.build_scan_plan(
            "elastic/kibana-codemender",
            "main",
            entries,
            strategy="auto",
            max_parallel=8,
            top_k_shards=8,
        )
        self.assertEqual(plan["scale_tier"], "mega")
        self.assertEqual(plan["effective_strategy"], "attack_surface_top_k")
        self.assertEqual(len(plan["shards"]), 8)
        self.assertEqual(plan["deep_workers_per_shard"], 2)  # 8 shards * 2 = 16 global sessions

        all_assigned = [p for s in plan["shards"] for p in s["target_paths"]]
        # Every high-risk plugin should be selected ahead of generic UI widget plugins
        for hr in high_risk_names:
            self.assertTrue(
                any(p.startswith(f"x-pack/plugins/{hr}") for p in all_assigned),
                f"Expected high-risk plugin {hr} in top shards, got {all_assigned}",
            )
        # Ensure zero ancestor/descendant path overlap across shards
        for i, p1 in enumerate(all_assigned):
            for j, p2 in enumerate(all_assigned):
                if i != j:
                    self.assertFalse(p1 == p2 or p1.startswith(p2.rstrip("/") + "/"))

    def test_consolidate_directory_deduplicates_findings_sarif_and_flags_incomplete_shards(self):
        tmp = tempfile.mkdtemp(prefix="cm-test-cons-")
        try:
            shards_dir = os.path.join(tmp, "shards")
            out_dir = os.path.join(tmp, "out")
            plan_path = os.path.join(tmp, "scan-plan.json")

            plan = {
                "effective_strategy": "attack_surface_top_k",
                "shards": [
                    {"shard_id": "shard-01", "target_paths": ["x-pack/plugins/fleet/server"]},
                    {"shard_id": "shard-02", "target_paths": ["src/core/server/http"]},
                ],
            }
            with open(plan_path, "w", encoding="utf-8") as f:
                json.dump(plan, f)

            s1 = os.path.join(shards_dir, "shard-01")
            s2 = os.path.join(shards_dir, "shard-02")
            os.makedirs(s1, exist_ok=True)
            os.makedirs(s2, exist_ok=True)

            with open(os.path.join(s1, "shard-meta.json"), "w", encoding="utf-8") as f:
                json.dump({"shard_id": "shard-01", "exit_code": 0, "incomplete": False, "duration_sec": 310, "finding_count": 2}, f)
            with open(os.path.join(s2, "shard-meta.json"), "w", encoding="utf-8") as f:
                json.dump({"shard_id": "shard-02", "exit_code": 50, "incomplete": True, "duration_sec": 2700, "finding_count": 1}, f)

            # Include duplicate SSRF finding at neighboring line + internal worker/ file that should be filtered
            with open(os.path.join(s1, "findings.json"), "w", encoding="utf-8") as f:
                json.dump(
                    [
                        {
                            "FindingID": "5d2dc36f-1111",
                            "Severity": "HIGH",
                            "CWE": "CWE-918",
                            "FilePath": "/workspace/repo/x-pack/plugins/fleet/server/download_plugin.ts",
                            "StartLine": 82,
                        },
                        {
                            "FindingID": "99999999-skip",
                            "Severity": "LOW",
                            "CWE": "CWE-78",
                            "FilePath": "worker/entrypoint.sh",
                            "StartLine": 10,
                        },
                    ],
                    f,
                )
            with open(os.path.join(s2, "findings.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "incomplete": True,
                        "limit_reason": "duration_exceeded",
                        "findings": [
                            {
                                "FindingID": "dup-other-id",
                                "Severity": "HIGH",
                                "CWE": "CWE-918",
                                "FilePath": "x-pack/plugins/fleet/server/download_plugin.ts",
                                "StartLine": 85,
                            },
                            {
                                "FindingID": "fb19918b-2222",
                                "Severity": "MEDIUM",
                                "CWE": "CWE-409",
                                "FilePath": "x-pack/plugins/fleet/server/open_zip_archive.ts",
                                "StartLine": 41,
                            },
                        ],
                    },
                    f,
                )

            sarif_sample = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "CodeMender", "rules": [{"id": "CWE-918"}]}},
                        "results": [
                            {
                                "ruleId": "CWE-918",
                                "message": {"text": "SSRF in download_plugin"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "/workspace/repo/x-pack/plugins/fleet/server/download_plugin.ts"},
                                            "region": {"startLine": 82},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
            with open(os.path.join(s1, "codemender.sarif"), "w", encoding="utf-8") as f:
                json.dump(sarif_sample, f)
            with open(os.path.join(s2, "codemender.sarif"), "w", encoding="utf-8") as f:
                json.dump(sarif_sample, f)

            stats = consolidate_scan.consolidate_directory(
                shards_root=shards_dir,
                plan_path=plan_path,
                artifacts_dir=out_dir,
                repo="elastic/kibana-codemender",
                ref="main",
            )
            self.assertEqual(stats["finding_count"], 2)  # deduplicated SSRF + Zip Bomb; worker/ filtered
            self.assertEqual(stats["sarif_result_count"], 1)  # deduplicated SARIF result

            with open(os.path.join(out_dir, "summary.md"), "r", encoding="utf-8") as sf:
                summary_md = sf.read()
            self.assertIn("Budget Cap", summary_md)
            self.assertIn("Partial / Budget-Capped", summary_md)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

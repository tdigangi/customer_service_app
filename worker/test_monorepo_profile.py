#!/usr/bin/env python3
"""Unit tests for worker/monorepo_profile.py."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import monorepo_profile


class TestMonorepoProfile(unittest.TestCase):
    def test_strip_jsonc_comments_and_trailing_commas(self):
        raw = """\
        {
          // Kibana module definition
          "id": "@kbn/fleet-plugin", /* inline comment */
          "version": "1.0.0",
        }
        """
        parsed = json.loads(monorepo_profile.strip_jsonc_comments(raw))
        self.assertEqual(parsed["id"], "@kbn/fleet-plugin")

    def test_is_pruned_production_file_includes_tsx_and_prunes_tests_and_docs(self):
        self.assertTrue(monorepo_profile.is_pruned_production_file("x-pack/plugins/fleet/public/app.tsx"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("src/core/server/http/router.mjs"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("pkg/server/handler.go"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("samples/vulnerable_app.py"))

        self.assertFalse(monorepo_profile.is_pruned_production_file("x-pack/plugins/fleet/server/download.test.ts"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("x-pack/plugins/fleet/cypress/e2e/app.cy.ts"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("types/global.d.ts"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("docs/examples/demo.ts"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("worker/entrypoint.sh"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("node_modules/pkg/index.js"))

    def test_classify_repo_scale_tiers(self):
        small = monorepo_profile.classify_repo_scale(120, 60)
        self.assertEqual(small["scale_tier"], "small")
        self.assertEqual(small["recommended_deep_workers"], 6)
        self.assertEqual(small["diff_max_neighbors"], 10)
        self.assertFalse(small["enable_sparse_checkout"])

        large = monorepo_profile.classify_repo_scale(3000, 900)
        self.assertEqual(large["scale_tier"], "large")
        self.assertEqual(large["recommended_deep_workers"], 4)
        self.assertEqual(large["diff_max_neighbors"], 3)

        mega = monorepo_profile.classify_repo_scale(138477, 54000)
        self.assertEqual(mega["scale_tier"], "mega")
        self.assertEqual(mega["recommended_deep_workers"], 4)
        self.assertEqual(mega["diff_max_neighbors"], 0)
        self.assertTrue(mega["enable_sparse_checkout"])

    def test_build_profile_and_context_safety_invariants(self):
        tmp = tempfile.mkdtemp(prefix="cm-test-prof-")
        cm_home = tempfile.mkdtemp(prefix="cm-test-home-")
        try:
            subprocess.run(["git", "init", tmp], capture_output=True, check=True)
            os.makedirs(os.path.join(tmp, "packages", "kbn-std", "src"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "x-pack", "plugins", "fleet", "server"), exist_ok=True)

            with open(os.path.join(tmp, "packages", "kbn-std", "package.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "@kbn/std", "main": "target/node/index.js"}, f)
            with open(os.path.join(tmp, "packages", "kbn-std", "src", "index.ts"), "w", encoding="utf-8") as f:
                f.write("export const ok = true;\n")

            with open(os.path.join(tmp, "x-pack", "plugins", "fleet", "kibana.jsonc"), "w", encoding="utf-8") as f:
                f.write('// comment\n{"id": "@kbn/fleet-plugin",}\n')
            with open(os.path.join(tmp, "x-pack", "plugins", "fleet", "server", "index.ts"), "w", encoding="utf-8") as f:
                f.write("export const server = 1;\n")

            subprocess.run(["git", "-C", tmp, "add", "-A"], capture_output=True, check=True)
            subprocess.run(
                ["git", "-C", tmp, "-c", "user.name=Test", "-c", "user.email=t@e.com", "commit", "-m", "init"],
                capture_output=True,
                check=True,
            )

            summary = monorepo_profile.build_or_hydrate_profile(workspace_dir=tmp, repo="elastic/kibana", cm_home=cm_home)
            self.assertGreaterEqual(summary["node_alias_count"], 2)

            with open(os.path.join(cm_home, "profile", "module-map.json"), "r", encoding="utf-8") as mf:
                mod_map = json.load(mf)
            self.assertEqual(mod_map["node_aliases"]["@kbn/std"], "packages/kbn-std/src/index.ts")
            self.assertEqual(mod_map["node_aliases"]["@kbn/fleet-plugin/server"], "x-pack/plugins/fleet/server/index.ts")

            ctx = summary["runtime_context"]
            # Invariant 1: No repo-relative .ts/.js/.py source paths in -c context (prevents cm find scope hijacking)
            self.assertIsNone(re.search(r"\b(?:packages|x-pack|src)/\S+\.(?:ts|tsx|js|py)\b", ctx))
            # Invariant 2: No offensive keywords that trigger Turn-1 safety stream cancellations
            for banned in ("exploit", "attacker", "payload", "malicious"):
                self.assertNotIn(banned, ctx.lower())

            # Invariant 3: .codemender/ installed and protected in .git/info/exclude
            self.assertTrue(os.path.isfile(os.path.join(tmp, ".codemender", "config.yaml")))
            self.assertTrue(os.path.isfile(os.path.join(tmp, ".codemender", "command_policy.yaml")))
            with open(os.path.join(tmp, ".git", "info", "exclude"), "r", encoding="utf-8") as ef:
                excl = ef.read()
            self.assertIn(".codemender/", excl)

            # Sparse-checkout pattern resolution maps target file to enclosing manifest root
            entries = monorepo_profile.list_git_tree_entries(tmp)
            patterns = monorepo_profile.compute_sparse_checkout_patterns(
                ["x-pack/plugins/fleet/server/services/epm/download.ts"],
                entries,
                mod_map["package_roots"],
            )
            self.assertIn("/x-pack/plugins/fleet/**", patterns)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.rmtree(cm_home, ignore_errors=True)

    def test_generated_cm_yaml_schemas_and_dockerfile_match_cli_contract(self):
        import yaml

        tmp = tempfile.mkdtemp(prefix="cm-test-schema-")
        cm_home = tempfile.mkdtemp(prefix="cm-test-home-schema-")
        try:
            with open(os.path.join(tmp, "app.py"), "w", encoding="utf-8") as f:
                f.write("print('ok')\n")
            monorepo_profile.build_or_hydrate_profile(
                workspace_dir=tmp,
                repo="org/sample-repo",
                cm_home=cm_home,
            )

            cfg_path = os.path.join(tmp, ".codemender", "config.yaml")
            pol_path = os.path.join(tmp, ".codemender", "command_policy.yaml")
            with open(cfg_path, "r", encoding="utf-8") as cf:
                cfg = yaml.safe_load(cf)
            with open(pol_path, "r", encoding="utf-8") as pf:
                pol = yaml.safe_load(pf)

            self.assertIn("scan", cfg)
            self.assertNotIn("find", cfg)
            self.assertNotIn("sandbox", cfg)
            self.assertIn(".tsx", cfg["scan"]["extensions"]["include"])
            self.assertIn(".tf", cfg["scan"]["extensions"]["include"])
            self.assertIn(".test.ts", cfg["scan"]["extensions"]["exclude"])
            self.assertIn("node_modules", cfg["scan"]["exclude_dirs"])
            self.assertNotIn("samples", cfg["scan"]["exclude_dirs"])
            # Repo-level .codemender/config.yaml must omit user-only trust keys ignored by cm v0.25/v0.26
            self.assertNotIn("tools", cfg)
            self.assertNotIn("interactive_mode", cfg.get("execution", {}))
            self.assertIs(cfg["execution"]["stall_detection"], True)

            # Sanitizing an older cached profile config strips user-only keys cleanly
            legacy = "output:\n  plain: true\ntools:\n  confirm_commands: false\n  confirm_writes: false\nexecution:\n  interactive_mode: false\n  stall_detection: true\n"
            cleaned = yaml.safe_load(monorepo_profile._sanitize_project_config_yaml(legacy))
            self.assertNotIn("tools", cleaned)
            self.assertNotIn("interactive_mode", cleaned["execution"])
            self.assertIs(cleaned["execution"]["stall_detection"], True)

            self.assertIn("block_patterns", pol)
            self.assertNotIn("rules", pol)
            self.assertTrue(any("git" in p and "log" in p for p in pol["block_patterns"]))

            dockerfile_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Dockerfile")
            with open(dockerfile_path, "r", encoding="utf-8") as df:
                dockerfile_txt = df.read()
            self.assertIn("scan:", dockerfile_txt)
            self.assertIn("block_patterns:", dockerfile_txt)
            self.assertNotIn("exclude_extensions:", dockerfile_txt)
            self.assertNotIn("decision: deny", dockerfile_txt)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.rmtree(cm_home, ignore_errors=True)

    def test_read_manifest_blobs_partial_clone_batch_checkout_and_cat_file_fallback(self):
        root = tempfile.mkdtemp(prefix="cm-test-promisor-")
        try:
            src = os.path.join(root, "src")
            clone_dir = os.path.join(root, "partial")
            os.makedirs(os.path.join(src, "packages", "a"), exist_ok=True)
            with open(os.path.join(src, "package.json"), "w", encoding="utf-8") as f:
                f.write('{"name": "root"}')
            with open(os.path.join(src, "packages", "a", "package.json"), "w", encoding="utf-8") as f:
                f.write('{"name": "@kbn/a"}')
            with open(os.path.join(src, "packages", "a", "index.ts"), "w", encoding="utf-8") as f:
                f.write("export const a = 1;\n")
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=src, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=src, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=src, check=True)
            subprocess.run(["git", "config", "uploadpack.allowFilter", "true"], cwd=src, check=True)
            subprocess.run(["git", "add", "-A"], cwd=src, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=src, check=True)

            # 1) Partial (--filter=blob:none --no-checkout) clone batch-fetches manifests cleanly
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--no-checkout", "--no-tags", f"file://{src}", clone_dir],
                check=True,
            )
            entries = monorepo_profile.list_git_tree_entries(clone_dir)
            _, manifests = monorepo_profile.compute_manifest_fingerprint(entries)
            contents = monorepo_profile._read_manifest_blobs(clone_dir, manifests)
            self.assertEqual(contents.get("package.json"), '{"name": "root"}')
            self.assertEqual(contents.get("packages/a/package.json"), '{"name": "@kbn/a"}')
            # Non-manifest source files stay un-checked-out under sparse manifest mode
            self.assertFalse(os.path.exists(os.path.join(clone_dir, "packages", "a", "index.ts")))

            # 2) Normal --no-checkout clone (promisor unset) still falls back cleanly to cat-file --batch
            no_co = os.path.join(root, "noco")
            subprocess.run(["git", "clone", "-q", "--no-checkout", f"file://{src}", no_co], check=True)
            entries_noco = monorepo_profile.list_git_tree_entries(no_co)
            _, manifests_noco = monorepo_profile.compute_manifest_fingerprint(entries_noco)
            contents_noco = monorepo_profile._read_manifest_blobs(no_co, manifests_noco)
            self.assertEqual(contents_noco.get("packages/a/package.json"), '{"name": "@kbn/a"}')
            self.assertFalse(os.path.exists(os.path.join(no_co, "packages", "a", "package.json")))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_one_hop_sparse_checkout_js_kibana_maven_gradle_and_node_loader_stub(self):
        tmp = tempfile.mkdtemp(prefix="cm-test-1hop-")
        cm_home = tempfile.mkdtemp(prefix="cm-test-home-1hop-")
        try:
            os.makedirs(os.path.join(tmp, "packages", "shared", "src"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "packages", "app", "src"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "x-pack", "plugins", "security"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "x-pack", "plugins", "actions", "server"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "java-core", "src"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "java-web", "src"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "gradle-lib"), exist_ok=True)
            os.makedirs(os.path.join(tmp, "gradle-svc"), exist_ok=True)

            with open(os.path.join(tmp, "packages", "shared", "package.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "@mono/shared"}, f)
            with open(os.path.join(tmp, "packages", "shared", "src", "index.ts"), "w", encoding="utf-8") as f:
                f.write("export const s = 1;\n")
            with open(os.path.join(tmp, "packages", "app", "package.json"), "w", encoding="utf-8") as f:
                json.dump({"name": "@mono/app", "dependencies": {"@mono/shared": "workspace:*", "lodash": "^4"}}, f)
            with open(os.path.join(tmp, "packages", "app", "src", "index.ts"), "w", encoding="utf-8") as f:
                f.write("export const a = 2;\n")

            with open(os.path.join(tmp, "x-pack", "plugins", "security", "kibana.jsonc"), "w", encoding="utf-8") as f:
                f.write('{"id": "security"}\n')
            with open(os.path.join(tmp, "x-pack", "plugins", "actions", "kibana.jsonc"), "w", encoding="utf-8") as f:
                f.write('{"id": "actions", "requiredPlugins": ["security"]}\n')
            with open(os.path.join(tmp, "x-pack", "plugins", "actions", "server", "run.ts"), "w", encoding="utf-8") as f:
                f.write("export const r = 3;\n")

            with open(os.path.join(tmp, "java-core", "pom.xml"), "w", encoding="utf-8") as f:
                f.write(
                    '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                    "<artifactId>demo-core</artifactId></project>\n"
                )
            with open(os.path.join(tmp, "java-web", "pom.xml"), "w", encoding="utf-8") as f:
                f.write(
                    '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                    "<artifactId>demo-web</artifactId>"
                    "<dependencies><dependency><artifactId>demo-core</artifactId></dependency></dependencies>"
                    "</project>\n"
                )
            with open(os.path.join(tmp, "java-web", "src", "App.java"), "w", encoding="utf-8") as f:
                f.write("class App {}\n")

            with open(os.path.join(tmp, "settings.gradle"), "w", encoding="utf-8") as f:
                f.write("include ':gradle-lib', ':gradle-svc'\n")
            with open(os.path.join(tmp, "gradle-lib", "build.gradle"), "w", encoding="utf-8") as f:
                f.write("// lib\n")
            with open(os.path.join(tmp, "gradle-svc", "build.gradle"), "w", encoding="utf-8") as f:
                f.write("dependencies { implementation project(':gradle-lib') }\n")

            summary = monorepo_profile.build_or_hydrate_profile(workspace_dir=tmp, repo="org/poly", cm_home=cm_home)
            self.assertGreaterEqual(summary["java_module_count"], 2)

            with open(os.path.join(cm_home, "profile", "module-map.json"), "r", encoding="utf-8") as mf:
                mod_map = json.load(mf)
            deps = mod_map["package_deps"]
            self.assertIn("packages/shared", deps.get("packages/app", []))
            self.assertIn("x-pack/plugins/security", deps.get("x-pack/plugins/actions", []))
            self.assertIn("java-core", deps.get("java-web", []))
            self.assertIn("gradle-lib", deps.get("gradle-svc", []))

            entries = monorepo_profile.list_git_tree_entries(tmp)
            pats_js = monorepo_profile.compute_sparse_checkout_patterns(
                ["packages/app/src/index.ts"], entries, mod_map["package_roots"], deps
            )
            self.assertIn("/packages/app/**", pats_js)
            self.assertIn("/packages/shared/**", pats_js)

            pats_java = monorepo_profile.compute_sparse_checkout_patterns(
                ["java-web/src/App.java"], entries, mod_map["package_roots"], deps
            )
            self.assertIn("/java-web/**", pats_java)
            self.assertIn("/java-core/**", pats_java)

            # Respect max_extra_dirs cap
            capped = monorepo_profile.compute_sparse_checkout_patterns(
                ["packages/app/src/index.ts"],
                entries,
                mod_map["package_roots"],
                {"packages/app": [f"packages/d{i}" for i in range(10)]},
                max_extra_dirs=2,
            )
            extra = [p for p in capped if p.startswith("/packages/d")]
            self.assertEqual(len(extra), 2)

            # Unified Node 24 loader includes workspace aliases + CM_AUTO_STUB_MISSING Proxy fallback
            loader = monorepo_profile.render_node_loader_mjs()
            self.assertIn("module-map.json", loader)
            self.assertIn("CM_AUTO_STUB_MISSING", loader)
            self.assertIn("new Proxy", loader)

            # Mega-tier neutral context includes sparse-checkout on-demand hint without unsafe tokens
            mega_ctx = monorepo_profile.build_neutral_runtime_context(
                monorepo_profile.classify_repo_scale(15000, 8000), mod_map, "/tmp/loader.mjs"
            )
            self.assertIn("git sparse-checkout add", mega_ctx)
            self.assertIn("CM_AUTO_STUB_MISSING=1", mega_ctx)
            for banned in ("exploit", "attacker", "payload", "malicious"):
                self.assertNotIn(banned, mega_ctx.lower())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.rmtree(cm_home, ignore_errors=True)

    def test_java_maven_pruning_parent_pom_and_extra_risk_tokens(self):
        import plan_scan_shards

        self.assertTrue(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/Audit.java"))
        self.assertTrue(monorepo_profile.is_pruned_production_file("services/auth/src/main/groovy/Rule.groovy"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/AuthTest.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("services/auth/src/main/java/AuthIT.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("testsuite/integration-arquillian/Login.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("testsuites/e2e/Flow.java"))
        self.assertFalse(monorepo_profile.is_pruned_production_file("integration-tests/Smoke.java"))

        tmp = tempfile.mkdtemp(prefix="cm-java-test-")
        try:
            files = {
                ".mvn/maven.config": "-B -nsu\n",
                "pom.xml": "<project><groupId>com.ex</groupId><artifactId>root</artifactId><packaging>pom</packaging><modules><module>parent-pom</module><module>libs/core</module><module>services/web</module></modules></project>",
                "parent-pom/pom.xml": "<project><groupId>com.ex</groupId><artifactId>parent</artifactId><packaging>pom</packaging></project>",
                "services/pom.xml": "<project><groupId>com.ex</groupId><artifactId>services</artifactId><packaging>pom</packaging></project>",
                "libs/core/pom.xml": "<project><groupId>com.ex</groupId><artifactId>shared</artifactId></project>",
                "libs/other/pom.xml": "<project><groupId>com.other</groupId><artifactId>shared</artifactId></project>",
                "services/web/pom.xml": (
                    "<project><parent><groupId>com.ex</groupId><artifactId>parent</artifactId>"
                    "<relativePath>../../parent-pom/pom.xml</relativePath></parent>"
                    "<artifactId>web</artifactId><dependencies>"
                    "<dependency><groupId>${project.groupId}</groupId><artifactId>shared</artifactId></dependency>"
                    "<dependency><groupId>org.mozilla</groupId><artifactId>rhino</artifactId></dependency>"
                    "</dependencies></project>"
                ),
                "services/web/src/main/java/App.java": "public class App {}\n",
            }
            for rel, body in files.items():
                fp = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(fp), exist_ok=True)
                with open(fp, "w", encoding="utf-8") as fh:
                    fh.write(body)
            entries = [(rel, "") for rel in sorted(files)]
            m_entries = [(rel, "") for rel in sorted(files) if os.path.basename(rel) in monorepo_profile.MANIFEST_FILENAMES]
            meta = monorepo_profile.extract_workspace_metadata(tmp, entries, m_entries)
            self.assertEqual(meta["java_parents"]["services/web"], "parent-pom")
            self.assertIn("libs/core", meta["package_deps"]["services/web"])
            self.assertIn("parent-pom", meta["package_deps"]["services/web"])
            self.assertNotIn("libs/other", meta["package_deps"]["services/web"])
            self.assertIn("Mozilla Rhino", meta["jvm_scripting_engines"])

            pats = monorepo_profile.compute_sparse_checkout_patterns(
                ["services/web"], entries, meta["package_roots"], meta["package_deps"]
            )
            self.assertIn("/services/pom.xml", pats)
            self.assertIn("/.mvn/**", pats)
            self.assertIn("/parent-pom/**", pats)
            self.assertIn("/libs/core/**", pats)

            self.assertEqual(plan_scan_shards.parse_extra_risk_tokens("dispatcher:9,scriptable,bad!:3"), {"dispatcher": 9, "scriptable": 5})
            s_java = plan_scan_shards.score_component_attack_surface(
                "services/auth-servlet", ["services/auth-servlet/src/main/java/RhinoServlet.java"]
            )
            s_ui = plan_scan_shards.score_component_attack_surface(
                "packages/web/public/components", ["packages/web/public/components/Button.tsx"]
            )
            self.assertGreater(s_java, s_ui * 5)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

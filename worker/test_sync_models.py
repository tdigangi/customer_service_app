#!/usr/bin/env python3
"""Unit tests for worker/sync_models.py."""

import unittest
import sync_models


LIVE_OUTPUT_SAMPLE = """\
gemini-3.8-flash (default)
gemini-4-carbon
gemini-4-argon
gemini-3.7-flash
gemini-3.5-flash
gemini-3.1-pro-preview
gemini-4-carbon-cyber-permissive (allowlist only)
gemini-4-argon-cyber-permissive (allowlist only)
gemini-3.8-flash-cyber (allowlist only)
"""

FUTURE_OUTPUT_SAMPLE = """\
gemini-3.8-flash (default)
gemini-4-neon
gemini-4-hydrogen
gemini-3.8-flash-cyber (allowlist only)
gemini-4-neon-cyber-permissive
claude-opus-5-5 (find and fix only)
claude-secret-cyber (allowlist only, find and fix only)

Default model by command:
  cm find    gemini-4-hydrogen
  cm fix     gemini-4-hydrogen
  cm verify  gemini-3.8-flash
"""

MANUAL_WORKFLOW_SNIPPET = """\
on:
  workflow_dispatch:
    inputs:
      command:
        type: choice
        options:
          - 'find'
      model:
        description: 'LLM Model'
        required: false
        type: choice
        options:
          # BEGIN CODEMENDER_MODELS
          - 'default (auto)'
          - 'gemini-4-argon'
          # END CODEMENDER_MODELS
        default: 'gemini-4-argon'
"""


class TestSyncModels(unittest.TestCase):
    def test_parse_live_output_excludes_cyber_allowlist(self):
        parsed = sync_models.parse_cm_models_output(LIVE_OUTPUT_SAMPLE)
        ids = [m["id"] for m in parsed["models"]]
        self.assertEqual(
            ids,
            [
                "gemini-3.8-flash",
                "gemini-4-carbon",
                "gemini-4-argon",
                "gemini-3.7-flash",
                "gemini-3.5-flash",
                "gemini-3.1-pro-preview",
            ],
        )
        self.assertEqual(parsed["default_model"], "gemini-3.8-flash")
        self.assertEqual(
            parsed["excluded_models"],
            [
                "gemini-4-carbon-cyber-permissive",
                "gemini-4-argon-cyber-permissive",
                "gemini-3.8-flash-cyber",
            ],
        )

    def test_parse_future_output_with_find_fix_only_and_command_defaults(self):
        parsed = sync_models.parse_cm_models_output(FUTURE_OUTPUT_SAMPLE)
        ids = [m["id"] for m in parsed["models"]]
        self.assertEqual(
            ids,
            ["gemini-3.8-flash", "gemini-4-neon", "gemini-4-hydrogen", "claude-opus-5-5"],
        )
        claude = [m for m in parsed["models"] if m["id"] == "claude-opus-5-5"][0]
        self.assertTrue(claude["find_fix_only"])
        self.assertEqual(
            parsed["excluded_models"],
            ["gemini-3.8-flash-cyber", "gemini-4-neon-cyber-permissive", "claude-secret-cyber"],
        )
        self.assertEqual(
            parsed["command_defaults"],
            {"find": "gemini-4-hydrogen", "fix": "gemini-4-hydrogen", "verify": "gemini-3.8-flash"},
        )

    def test_render_yaml_preserves_valid_default_and_is_idempotent(self):
        model_ids = ["gemini-3.8-flash", "gemini-4-carbon", "gemini-4-argon"]
        updated, changed = sync_models.render_manual_workflow_yaml(MANUAL_WORKFLOW_SNIPPET, model_ids)
        self.assertTrue(changed)
        self.assertIn("          - 'default (auto)'", updated)
        self.assertIn("          - 'gemini-4-carbon'", updated)
        self.assertIn("        default: 'gemini-4-argon'", updated)

        updated2, changed2 = sync_models.render_manual_workflow_yaml(updated, model_ids)
        self.assertFalse(changed2)
        self.assertEqual(updated, updated2)

    def test_render_yaml_falls_back_default_if_retired(self):
        model_ids = ["gemini-3.8-flash", "gemini-4-carbon"]
        updated, changed = sync_models.render_manual_workflow_yaml(MANUAL_WORKFLOW_SNIPPET, model_ids)
        self.assertTrue(changed)
        self.assertIn("        default: 'default (auto)'", updated)
        self.assertNotIn("default: 'gemini-4-argon'", updated)

    def test_render_yaml_upgrades_retired_default_to_preferred_hydrogen_when_present(self):
        model_ids = ["gemini-4-hydrogen", "gemini-4-neon", "gemini-3.8-flash"]
        updated, changed = sync_models.render_manual_workflow_yaml(MANUAL_WORKFLOW_SNIPPET, model_ids)
        self.assertTrue(changed)
        self.assertIn("        default: 'gemini-4-hydrogen'", updated)

    def test_merge_pinned_models_preserves_hydrogen_and_neon_without_duplicates(self):
        parsed_without_pinned = sync_models.parse_cm_models_output(LIVE_OUTPUT_SAMPLE)
        merged = sync_models.merge_pinned_models(parsed_without_pinned)
        merged_ids = [m["id"] for m in merged["models"]]
        self.assertEqual(merged_ids[:2], ["gemini-4-hydrogen", "gemini-4-neon"])
        self.assertEqual(merged_ids.count("gemini-4-hydrogen"), 1)
        self.assertEqual(merged_ids.count("gemini-4-neon"), 1)

        parsed_with_both = sync_models.parse_cm_models_output(FUTURE_OUTPUT_SAMPLE)
        merged2 = sync_models.merge_pinned_models(parsed_with_both)
        merged2_ids = [m["id"] for m in merged2["models"]]
        self.assertEqual(merged2_ids.count("gemini-4-hydrogen"), 1)
        self.assertEqual(merged2_ids.count("gemini-4-neon"), 1)

    def test_render_yaml_rejects_empty_models(self):
        with self.assertRaises(ValueError):
            sync_models.render_manual_workflow_yaml(MANUAL_WORKFLOW_SNIPPET, [])

    def test_parse_sync_targets(self):
        targets = sync_models.parse_sync_targets(sync_models.DEFAULT_SYNC_TARGETS)
        self.assertEqual(
            targets,
            [
                ("cloud-gtm/cm-gh-auto", "templates/.github/workflows/codemender-manual.yml"),
                ("cloud-gtm/codemender-actions-demo", ".github/workflows/codemender-manual.yml"),
            ],
        )


if __name__ == "__main__":
    unittest.main()

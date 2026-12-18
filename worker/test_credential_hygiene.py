#!/usr/bin/env python3
"""Unit tests for credential isolation, transient git auth, and artifact sanitization."""

import base64
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

WORKER_DIR = os.path.dirname(os.path.abspath(__file__))
if WORKER_DIR not in sys.path:
    sys.path.insert(0, WORKER_DIR)

import attach_artifacts
import sync_models
import verify_fix


# Dynamically built synthetic tokens so static secret scanners do not trip on test fixtures.
FAKE_GHP = "ghp_" + ("A" * 36)
FAKE_FINE_PAT = "github_pat_" + ("B" * 32)
FAKE_GCP_KEY = "AIza" + ("C" * 35)
FAKE_GCP_OAUTH = "ya29." + ("D" * 30)
FAKE_AWS_KEY = "AKIA" + ("E" * 16)
FAKE_RUNTIME_SECRET = "cm_runtime_secret_" + ("9" * 20)


class CredentialHygieneTests(unittest.TestCase):
    def test_sensitive_artifact_paths_blocked(self):
        blocked = [
            "exploit/home/.gitconfig",
            "exploit/home/.bashrc",
            "exploit/home/.config/gh/hosts.yml",
            "exploit/root/.netrc",
            "exploit/.git-credentials",
            "exploit/.ssh/id_rsa",
            "exploit/.aws/credentials",
            "exploit/.m2/settings.xml",
            "exploit/.env",
            "exploit/.env.production",
            "exploit/certs/server.pem",
            "exploit/certs/private.key",
            "exploit/application_default_credentials.json",
            "exploit/credentials.json",
        ]
        for path in blocked:
            with self.subTest(blocked=path):
                self.assertTrue(
                    attach_artifacts.is_sensitive_artifact_path(path),
                    f"Expected {path} to be blocked",
                )

    def test_legitimate_artifact_paths_allowed(self):
        allowed = [
            "exploit/exploit.sh",
            "exploit/REPORT.md",
            "exploit/PLAN.md",
            "exploit/info.yaml",
            "exploit/SignCollisionPoc.java",
            "exploit/home/poc_output.txt",
            "exploit/.env.example",
            "cm-fix.log",
            "findings.json",
            "codemender.sarif",
            "report.html",
        ]
        for path in allowed:
            with self.subTest(allowed=path):
                self.assertFalse(
                    attach_artifacts.is_sensitive_artifact_path(path),
                    f"Expected {path} to be allowed",
                )

    def test_collect_and_zip_skip_home_gitconfig_and_redact_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "repo")
            art = os.path.join(tmp, "artifacts")
            os.makedirs(os.path.join(ws, ".exploit", "home"), exist_ok=True)
            os.makedirs(art, exist_ok=True)

            # Leaked .gitconfig inside sandbox home/
            with open(os.path.join(ws, ".exploit", "home", ".gitconfig"), "w", encoding="utf-8") as f:
                f.write(
                    f'[url "https://x-access-token:{FAKE_GHP}@github.com/"]\n'
                    "\tinsteadOf = https://github.com/\n"
                )

            # Legitimate PoC script containing localhost Basic Auth (admin:admin) AND JWT
            localhost_basic = base64.b64encode(b"admin:admin").decode("ascii")
            poc_text = (
                "#!/usr/bin/env bash\n"
                f'curl -s -H "Authorization: Basic {localhost_basic}" '
                '-H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" '
                "http://127.0.0.1:3000/api/test\n"
            )
            with open(os.path.join(ws, ".exploit", "exploit.sh"), "w", encoding="utf-8") as f:
                f.write(poc_text)

            # Log file with accidentally echoed tokens & git extraheader
            git_basic = base64.b64encode(f"x-access-token:{FAKE_GHP}".encode("utf-8")).decode("ascii")
            log_text = (
                f"fatal: https://x-access-token:{FAKE_GHP}@github.com/org/repo.git\n"
                f"fine={FAKE_FINE_PAT}\n"
                f"AUTHORIZATION: basic {git_basic}\n"
                f"gcp={FAKE_GCP_KEY} oauth={FAKE_GCP_OAUTH} aws={FAKE_AWS_KEY}\n"
                f"runtime={FAKE_RUNTIME_SECRET}\n"
            )
            with open(os.path.join(art, "cm-fix.log"), "w", encoding="utf-8") as f:
                f.write(log_text)

            # Binary artifact containing an unredacted token (must be fail-closed quarantined)
            bin_path = os.path.join(art, "exploit", "dump.bin")
            os.makedirs(os.path.dirname(bin_path), exist_ok=True)
            with open(bin_path, "wb") as f:
                f.write(b"\x00\x01\x02BINARY" + FAKE_GHP.encode("ascii") + b"\x00END")

            old_env = os.environ.get("CM_API_KEY")
            os.environ["CM_API_KEY"] = FAKE_RUNTIME_SECRET
            try:
                attach_artifacts.collect_all_artifacts(workspace_dir=ws, artifacts_dir=art)
                zip_name = attach_artifacts.create_artifacts_zip(artifacts_dir=art, subdir="fix/test123")
            finally:
                if old_env is None:
                    os.environ.pop("CM_API_KEY", None)
                else:
                    os.environ["CM_API_KEY"] = old_env

            # 1. .gitconfig never copied; binary dump with secret quarantined
            self.assertFalse(os.path.exists(os.path.join(art, "exploit", "home", ".gitconfig")))
            self.assertFalse(os.path.exists(bin_path))

            # 2. Localhost PoC script preserved intact (Basic admin:admin & Bearer JWT NOT mangled)
            with open(os.path.join(art, "exploit", "exploit.sh"), "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), poc_text)

            # 3. Every real secret redacted in cm-fix.log
            with open(os.path.join(art, "cm-fix.log"), "r", encoding="utf-8") as f:
                redacted_log = f.read()
            for secret in (
                FAKE_GHP,
                FAKE_FINE_PAT,
                git_basic,
                FAKE_GCP_KEY,
                FAKE_GCP_OAUTH,
                FAKE_AWS_KEY,
                FAKE_RUNTIME_SECRET,
            ):
                self.assertNotIn(secret, redacted_log)
            self.assertIn("[REDACTED", redacted_log)

            # 4. Zip bundle exists, includes exploit.sh + redacted cm-fix.log, excludes .gitconfig & dump.bin
            self.assertTrue(zip_name.endswith(".zip"))
            with zipfile.ZipFile(os.path.join(art, zip_name), "r") as zf:
                names = set(zf.namelist())
                self.assertIn("exploit/exploit.sh", names)
                self.assertIn("cm-fix.log", names)
                self.assertNotIn("exploit/home/.gitconfig", names)
                self.assertNotIn("exploit/dump.bin", names)
                for name in names:
                    self.assertNotIn(FAKE_GHP.encode("ascii"), zf.read(name))

    def test_sanitize_artifacts_dir_zip_case_insensitive_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            art = os.path.join(tmp, "artifacts")
            os.makedirs(os.path.join(art, "exploit"), exist_ok=True)

            # 1. Uppercase .ZIP with deflate-compressed secret -> must be quarantined
            upper_secret_zip = os.path.join(art, "exploit", "bundle.ZIP")
            with zipfile.ZipFile(upper_secret_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("notes.txt", f"token={FAKE_GHP}\n")

            # 2. Mixed-case .Zip with sensitive path -> must be quarantined
            mixed_path_zip = os.path.join(art, "exploit", "keys.Zip")
            with zipfile.ZipFile(mixed_path_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(".ssh/id_rsa", "not-empty")

            # 3. Non-.zip extension that is actually a zip containing a secret -> must be quarantined
            disguised_zip = os.path.join(art, "exploit", "payload.dat")
            with zipfile.ZipFile(disguised_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("leak.txt", f"aws={FAKE_AWS_KEY}\n")

            # 4. Corrupt .zip -> fail-closed quarantined
            corrupt_zip = os.path.join(art, "exploit", "corrupt.zip")
            with open(corrupt_zip, "wb") as f:
                f.write(b"PK\x03\x04not_a_valid_zip")

            # 5. Legitimate .ZIP with benign content -> must be preserved
            clean_upper_zip = os.path.join(art, "exploit", "clean.ZIP")
            with zipfile.ZipFile(clean_upper_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("report.txt", "All checks passed.\n")

            summary = attach_artifacts.sanitize_artifacts_dir(art)
            self.assertFalse(os.path.exists(upper_secret_zip))
            self.assertFalse(os.path.exists(mixed_path_zip))
            self.assertFalse(os.path.exists(disguised_zip))
            self.assertFalse(os.path.exists(corrupt_zip))
            self.assertTrue(os.path.exists(clean_upper_zip))
            self.assertEqual(summary["quarantined_files"], 4)

            # 6. Encrypted / unreadable zip entry (raises RuntimeError) -> fail-closed quarantined
            enc_zip = os.path.join(art, "exploit", "encrypted.zip")
            with zipfile.ZipFile(enc_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("secret.txt", "encrypted-placeholder")
            orig_read = zipfile.ZipFile.read

            def fake_read(zf_self, name, pwd=None):
                if name == "secret.txt":
                    raise RuntimeError("File 'secret.txt' is encrypted, password required for extraction")
                return orig_read(zf_self, name, pwd=pwd)

            with mock.patch.object(zipfile.ZipFile, "read", side_effect=fake_read, autospec=True):
                enc_summary = attach_artifacts.sanitize_artifacts_dir(art)
            self.assertFalse(os.path.exists(enc_zip))
            self.assertTrue(os.path.exists(clean_upper_zip))
            self.assertEqual(enc_summary["quarantined_files"], 1)

            # 7. Oversized entry (> MAX_FILE_BYTES) inside zip -> fail-closed quarantined
            big_zip = os.path.join(art, "exploit", "oversized.zip")
            with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("huge.txt", "placeholder")
            orig_getinfo = zipfile.ZipFile.getinfo

            def fake_getinfo(zf_self, name):
                info = orig_getinfo(zf_self, name)
                if name == "huge.txt":
                    info.file_size = attach_artifacts.MAX_FILE_BYTES + 1
                return info

            with mock.patch.object(zipfile.ZipFile, "getinfo", side_effect=fake_getinfo, autospec=True):
                big_summary = attach_artifacts.sanitize_artifacts_dir(art)
            self.assertFalse(os.path.exists(big_zip))
            self.assertTrue(os.path.exists(clean_upper_zip))
            self.assertEqual(big_summary["quarantined_files"], 1)

            # 8. create_artifacts_zip excludes uppercase .ZIP from being nested inside the bundle
            with open(os.path.join(art, "exploit", "notes.txt"), "w", encoding="utf-8") as f:
                f.write("benign artifact\n")
            bundle_name = attach_artifacts.create_artifacts_zip(artifacts_dir=art, subdir="fix/zipcheck")
            self.assertTrue(bundle_name.endswith(".zip"))
            with zipfile.ZipFile(os.path.join(art, bundle_name), "r") as zf:
                self.assertIn("exploit/notes.txt", zf.namelist())
                self.assertNotIn("exploit/clean.ZIP", zf.namelist())

    def test_build_git_auth_env_transient_and_preserves_existing_keys(self):
        base = {
            "PATH": "/usr/bin",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "safe.directory",
            "GIT_CONFIG_VALUE_0": "*",
        }
        env = attach_artifacts.build_git_auth_env(FAKE_GHP, base_env=base)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_CONFIG_COUNT"], "2")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "safe.directory")
        self.assertEqual(env["GIT_CONFIG_KEY_1"], "http.https://github.com/.extraheader")
        expected_b64 = base64.b64encode(f"x-access-token:{FAKE_GHP}".encode("utf-8")).decode("ascii")
        self.assertEqual(env["GIT_CONFIG_VALUE_1"], f"AUTHORIZATION: basic {expected_b64}")

        # Calling again with a new token replaces the existing extraheader entry cleanly
        env2 = attach_artifacts.build_git_auth_env(FAKE_FINE_PAT, base_env=env)
        self.assertEqual(env2["GIT_CONFIG_COUNT"], "2")
        expected_b64_2 = base64.b64encode(f"x-access-token:{FAKE_FINE_PAT}".encode("utf-8")).decode("ascii")
        self.assertEqual(env2["GIT_CONFIG_VALUE_1"], f"AUTHORIZATION: basic {expected_b64_2}")

    def test_scrubbed_subprocess_env_strips_tokens_and_git_config(self):
        dirty = {
            "PATH": "/usr/bin",
            "GOOGLE_CLOUD_PROJECT": "example-proj",
            "GITHUB_TOKEN": FAKE_GHP,
            "GH_TOKEN": FAKE_GHP,
            "OWNER_PAT": FAKE_FINE_PAT,
            "CM_API_KEY": FAKE_RUNTIME_SECRET,
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic secret",
            "GIT_ASKPASS": "/tmp/askpass",
        }
        cm_env = verify_fix.scrubbed_subprocess_env(dirty, strip_cm_secrets=False)
        for k in ("GITHUB_TOKEN", "GH_TOKEN", "OWNER_PAT", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_ASKPASS"):
            self.assertNotIn(k, cm_env)
        self.assertEqual(cm_env["GOOGLE_CLOUD_PROJECT"], "example-proj")
        self.assertEqual(cm_env["CM_API_KEY"], FAKE_RUNTIME_SECRET)

        exploit_env = verify_fix.scrubbed_subprocess_env(dirty, strip_cm_secrets=True)
        self.assertNotIn("CM_API_KEY", exploit_env)
        self.assertNotIn("GITHUB_TOKEN", exploit_env)

    def test_sync_models_configure_git_auth_uses_env_not_instead_of(self):
        with open(os.path.join(WORKER_DIR, "sync_models.py"), "r", encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("insteadOf", src)
        with mock.patch.object(sync_models.subprocess, "run") as mock_run:
            env = sync_models.configure_git_auth(FAKE_GHP)
        for call in mock_run.call_args_list:
            joined = " ".join(str(a) for a in call.args[0])
            self.assertNotIn("insteadOf", joined)
            self.assertNotIn(FAKE_GHP, joined)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        count = int(env.get("GIT_CONFIG_COUNT", "0"))
        keys = [env.get(f"GIT_CONFIG_KEY_{i}", "") for i in range(count)]
        self.assertIn("http.https://github.com/.extraheader", keys)

    def test_no_worker_scripts_embed_pat_in_remote_urls_or_gitconfig(self):
        targets = [
            "entrypoint.sh",
            "attach_artifacts.py",
            "verify_fix.py",
            "sync_models.py",
            "batch_fix.py",
        ]
        bad_url_re = re.compile(r"https://x-access-token:[^\s\"']*@github\.com")
        for fname in targets:
            path = os.path.join(WORKER_DIR, fname)
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIsNone(
                bad_url_re.search(content),
                f"{fname} must not embed x-access-token credentials in GitHub URLs",
            )
            self.assertNotIn(
                'url."https://x-access-token:',
                content,
                f"{fname} must not persist PAT into ~/.gitconfig",
            )

    def test_entrypoint_shell_syntax_valid(self):
        res = subprocess.run(
            ["bash", "-n", os.path.join(WORKER_DIR, "entrypoint.sh")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"bash -n failed: {res.stderr}")


if __name__ == "__main__":
    unittest.main()

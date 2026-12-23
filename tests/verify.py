"""Integration tests against the installed CLI or source checkout."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SAFE = (ROOT / "fixtures/safe.json").read_bytes()
UNSAFE = (ROOT / "fixtures/unsafe.json").read_bytes()
APP = [str(Path(sys.executable).parent / "tl-defverify")] if os.environ.get("DFV_INSTALLED") else [sys.executable, "-m", "tl_defverify.cli"]
PROOF = {"allowed_exit": 0, "denied_exit": 2, "denied_emitted_bytes": 0}


class Verify(unittest.TestCase):
    def cli(self, data=SAFE, *, code=0, env=None, args=("check",)):
        run = subprocess.run([*APP, *args], input=data, capture_output=True,
                             env=env, timeout=30, check=False)
        self.assertEqual(run.returncode, code, run.stderr + run.stdout)
        return run

    def report(self, data=SAFE, *, code=0, env=None):
        run = self.cli(data, code=code, env=env)
        self.assertEqual(run.stderr, b"")
        self.assertEqual(run.stdout.count(b"\n"), 1)
        return json.loads(run.stdout)

    def test_01_safe(self):
        r = self.report()
        self.assertEqual((r["schema"], r["runtime"], r["verdict"]), ("DFV-REPORT-1", "0.9.25", "PASS"))
        self.assertEqual(len(r["controls"]), 6)
        self.assertTrue(all(x["status"] == "PASS" and x["remediation"] is None for x in r["controls"]))

    def test_02_unsafe(self):
        r = self.report(UNSAFE, code=1)
        self.assertEqual(r["verdict"], "FAIL")
        self.assertEqual(r["enforcement"], PROOF)
        self.assertTrue(all(x["status"] == "FAIL" and x["remediation"] for x in r["controls"]))

    def test_03_isolated_findings(self):
        config = json.loads(SAFE)
        for idx, (group, field, val) in enumerate([
            ("authorization", "default_action", "allow"),
            ("authorization", "wildcard_grants", True),
            ("authorization", "separate_write_grant", False),
            ("audit", "fail_closed", False),
            ("diagnostics", "include_sensitive_fields", True),
            ("limits", "max_input_bytes", 16385),
        ], 1):
            with self.subTest(control=idx):
                copy_ = copy.deepcopy(config)
                copy_[group][field] = val
                report = self.report(json.dumps(copy_).encode(), code=1)
                self.assertEqual([x["id"] for x in report["controls"] if x["status"] == "FAIL"], [f"DFV-{idx:03d}"])

    def test_04_parse_limits(self):
        for raw in (b"", b"{", b"\xff", b" " * 16385, b"[" * 2000, b'{"test":NaN}',
                    SAFE.replace(b'"schema":', b'"schema":"duplicate","schema":')):
            with self.subTest(length=len(raw)):
                self.assertEqual(self.report(raw, code=2)["reason"], "invalid_fixture")

    def test_05_schema_limits(self):
        for raw in (SAFE.replace(b"16384", b"true"), SAFE.replace(b"16384", b"0"),
                    SAFE.replace(b'"deny"', b'"inherit"'), SAFE.replace(b"DFV-CONFIG-1", b"DFV-CONFIG-2"),
                    SAFE.replace(b'"wildcard_grants"', b'"unrecognized"')):
            self.assertEqual(self.report(raw, code=2)["reason"], "invalid_fixture")

    def test_06_no_echo(self):
        raw = b'{"private_fixture_note":"this-must-not-appear"}'
        r = self.cli(raw, code=2)
        self.assertNotIn(b"this-must-not-appear", r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["verdict"], "ERROR")

    def test_07_deterministic_receipt(self):
        first = self.cli().stdout
        self.assertEqual(first, self.cli().stdout)
        data = json.loads(first)
        self.assertEqual(data["fixture_sha256"], hashlib.sha256(SAFE).hexdigest())
        import tl_defverify.cli as implementation
        for name, digest in data["policy_sha256"].items():
            self.assertEqual(digest, hashlib.sha256((implementation.ROOT / name).read_bytes()).hexdigest())
        self.assertEqual(data["rules_sha256"], hashlib.sha256((implementation.ROOT / "rules.thirsty").read_bytes()).hexdigest())

    def test_08_real_denial_and_wrong_policy(self):
        from tl_defverify import cli
        from unittest.mock import patch
        runtime = cli.verified_runtime()
        self.assertEqual(cli.probe(runtime), PROOF)
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp)
            for name in ("probe.thirsty", "probe-allow.tarl", "probe-deny.tarl"):
                shutil.copyfile(cli.ROOT / name, dest / name)
            shutil.copyfile(dest / "probe-allow.tarl", dest / "probe-deny.tarl")
            with patch.object(cli, "ROOT", dest):
                with self.assertRaisesRegex(cli.VerificationError, "runtime_denial_unverified"):
                    cli.probe(runtime)

    def test_09_missing_or_wrong_runtime(self):
        from tl_defverify import cli
        with tempfile.TemporaryDirectory() as temp:
            env = {**os.environ, "PATH": temp}
            self.assertEqual(self.report(code=2, env=env)["reason"], "runtime_unavailable")
            executable = Path(temp, "thirsty")
            executable.write_text("#!/bin/sh\nprintf 'Thirsty-Lang 0.9.24\\n'\n")
            executable.chmod(0o700)
            self.assertEqual(self.report(code=2, env=env)["reason"], "runtime_version_mismatch")

    def test_10_no_target_interface(self):
        for args in (("check", "--target", "fixture"), ("check", "fixture.json")):
            r = self.cli(args=args, code=2)
            self.assertEqual(r.stdout, b"")
            self.assertIn(b"unrecognized arguments", r.stderr)
        self.assertEqual(self.cli(args=("--help",)).stderr, b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Regression checks for the public 'test' command, not test discovery alone."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CliTestResult(unittest.TestCase):
    def test_empty_package_does_not_report_a_passing_suite(self):
        with tempfile.TemporaryDirectory() as work:
            suite = Path(work) / "fixture"
            suite.mkdir()
            (suite / "__init__.py").touch()
            command = [sys.executable, "-m", "chock.cli.main", "test", "--tests-dir", str(suite)]
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            def run():
                return subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
            missing = run()
            self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)
            self.assertIn("No tests discovered", missing.stderr)
            (suite / "test_example.py").write_text(
                "import unittest\nclass Normal(unittest.TestCase):\n    def test_fixture(self):\n        pass\n",
                encoding="utf-8",
            )
            present = run()
            self.assertEqual(present.returncode, 0, present.stdout + present.stderr)
            self.assertIn("Ran 1 test", present.stderr)

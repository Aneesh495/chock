"""Regression checks for the public 'test' command, not test discovery alone."""
import os
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class CliTestResult(unittest.TestCase):

    def test_benchmark_rejects_an_unmeasurably_short_interval(self):
        from chock.cli.main import cmd_bench
        from types import SimpleNamespace

        stderr = io.StringIO()
        with patch("chock.cli.main.time.perf_counter", side_effect=[1.0, 1.0]), (
            contextlib.redirect_stderr(stderr)
        ):
            with self.assertRaises(SystemExit) as error:
                cmd_bench(SimpleNamespace(count=1))
        self.assertEqual(error.exception.code, 1)
        self.assertIn("increase --count", stderr.getvalue())

        stdout = io.StringIO()
        with patch("chock.cli.main.time.perf_counter", side_effect=[1.0, 1.5]), (
            contextlib.redirect_stdout(stdout)
        ):
            cmd_bench(SimpleNamespace(count=1))
        self.assertIn("2 packets/sec", stdout.getvalue())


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

    def test_simulation_rejects_negative_ingress_ports(self):
        command = [sys.executable, "-m", "chock.cli.main", "sim"]
        for port in ("0", "4"):
            with self.subTest(port=port):
                result = subprocess.run(command + ["--port", port], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"Ingress Port {port}", result.stdout)
        result = subprocess.run(command + ["--port", "-1"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("ingress port must be a non-negative integer", result.stderr)
        self.assertNotIn("Simulation Result", result.stdout)

    def test_check_rejects_truncated_declarations(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work, "sources")
            folder.mkdir()
            source = folder / "record.p4"
            command = [sys.executable, "-m", "chock.cli.main", "check", "--sources", str(folder)]
            env = {**os.environ, "PYTHONPATH": str(ROOT)}
            for kind in ("header", "struct"):
                with self.subTest(kind=kind):
                    source.write_text(f"{kind} example_t {{ bit<8> field; }}\n", encoding="utf-8")
                    result = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    source.write_text(f"{kind} example_t {{ bit<8> field;\n", encoding="utf-8")
                    failure = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
                    self.assertEqual(failure.returncode, 1, failure.stdout)
                    self.assertIn("record.p4:2:", failure.stderr)
                    self.assertIn("missing closing brace", failure.stderr)
                    self.assertNotIn("Traceback", failure.stderr)
                    self.assertNotIn("Verification Summary", failure.stdout)

    @unittest.skipUnless(os.name == "posix", "requires POSIX directory permissions")
    def test_check_rejects_a_partially_unreadable_source_tree(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work, "sources")
            hidden = folder / "unreadable"
            hidden.mkdir(parents=True)
            declaration = "header example_t { bit<8> field; }\n"
            (folder / "record.p4").write_text(declaration, encoding="utf-8")
            (hidden / "second.p4").write_text(declaration, encoding="utf-8")
            command = [sys.executable, "-m", "chock.cli.main", "check", "--sources", str(folder)]
            env = {**os.environ, "PYTHONPATH": str(ROOT)}

            def scan():
                return subprocess.run(command, cwd=work, env=env, capture_output=True,
                                      text=True, timeout=10)

            self.assertEqual(scan().returncode, 0)
            hidden.chmod(0)
            try:
                if os.access(hidden, os.R_OK):
                    self.skipTest("runtime can read directories regardless of mode")
                result = scan()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("Unable to scan P4 sources", result.stderr)
                self.assertIn("unreadable", result.stderr)
                self.assertNotIn("Verification Summary", result.stdout)
            finally:
                hidden.chmod(0o700)

    def test_check_reports_the_line_count_from_the_parsed_snapshot(self):
        from chock.cli.main import cmd_check
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "record.p4"
            source.write_text("header example_t { bit<8> field; }", encoding="utf-8")
            real_open = open
            attempts = []

            def observe_open(path, *args, **kwargs):
                if path == str(source):
                    attempts.append(path)
                    if len(attempts) > 1:
                        raise FileNotFoundError(path)
                return real_open(path, *args, **kwargs)

            stdout = io.StringIO()
            with patch("builtins.open", side_effect=observe_open), contextlib.redirect_stdout(stdout):
                try:
                    cmd_check(SimpleNamespace(sources=work))
                except FileNotFoundError:
                    self.fail("check reopened the source after parsing it")
            self.assertEqual(attempts, [str(source)])
            self.assertIn("Total Lines:       1", stdout.getvalue())

"""Unit tests for the privacylens.cli command-line interface."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HIGH_HTML = '<script src="https://www.google-analytics.com/ga.js"></script>'
LOW_HTML = "<script>var agent = navigator.userAgent;</script>"


def run_cli(*args, input_text=None):
    """Run the CLI as a subprocess from the project root."""
    return subprocess.run(
        [sys.executable, "-m", "privacylens.cli", *args],
        cwd=ROOT,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )


class CliTests(unittest.TestCase):
    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("privacy-lens 0.1.0", proc.stdout)

    def test_help(self):
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Scan a saved HTML page", proc.stdout)
        self.assertIn("--fail-on", " ".join(proc.stdout.split()))

    def test_stdin_path_and_default_fail_on_high(self):
        proc = run_cli("scan", "-", "--format", "json", input_text=HIGH_HTML)
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["source"], "<stdin>")
        self.assertEqual(payload["counts"], {"high": 1, "medium": 0, "low": 0})
        self.assertEqual(payload["findings"][0]["category"], "known_tracker")

    def test_json_output_from_file(self):
        sample = ROOT / "examples" / "sample.html"
        proc = run_cli(
            "scan",
            str(sample),
            "--base-url",
            "https://news.example.test/post",
            "--format",
            "json",
            "--fail-on",
            "none",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["source"], str(sample))
        self.assertEqual(payload["base_url"], "https://news.example.test/post")
        self.assertEqual(payload["first_party_host"], "news.example.test")
        self.assertGreater(payload["counts"]["high"], 0)
        self.assertGreater(payload["counts"]["medium"], 0)
        self.assertGreater(payload["counts"]["low"], 0)
        self.assertLess(payload["score"], 100)

    def test_markdown_output(self):
        proc = run_cli("scan", "-", "--fail-on", "none", input_text=LOW_HTML)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("# Privacy Lens report", proc.stdout)
        self.assertIn("Score:", proc.stdout)
        self.assertIn("fingerprinting_signal", proc.stdout)

    def test_threshold_exit_codes(self):
        cases = (
            (HIGH_HTML, "none", 0),
            (HIGH_HTML, "low", 1),
            (HIGH_HTML, "medium", 1),
            (HIGH_HTML, "high", 1),
            (LOW_HTML, "high", 0),
            (LOW_HTML, "medium", 0),
            (LOW_HTML, "low", 1),
            (LOW_HTML, "none", 0),
        )
        for html, fail_on, expected in cases:
            with self.subTest(html=html[:20], fail_on=fail_on):
                proc = run_cli("scan", "-", "--fail-on", fail_on, input_text=html)
                self.assertEqual(proc.returncode, expected, proc.stderr)

    def test_missing_file_is_exit_two(self):
        proc = run_cli("scan", "definitely-missing-page.html")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot read", proc.stderr)

    def test_bad_usage_is_exit_two(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

        proc = run_cli("scan", "-", "--format", "yaml", input_text="")
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()

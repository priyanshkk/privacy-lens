"""Command-line interface for Privacy Lens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import _SEVERITY_RANK, scan_html

_DEFAULT_BASE_URL = "https://example.test/"
_FAIL_ON_LEVELS = ("none", "low", "medium", "high")


def _md_cell(value: object) -> str:
    """Make a value safe for a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def render_markdown(result: dict) -> str:
    """Render a scan result as a Markdown report."""
    counts = result["counts"]
    lines = [
        "# Privacy Lens report",
        "",
        "- Source: `{}`".format(_md_cell(result.get("source", "(unknown)"))),
        "- Base URL: `{}`".format(_md_cell(result["base_url"])),
        "- First-party host: `{}`".format(_md_cell(result["first_party_host"] or "(none)")),
        "- Score: **{}/100**".format(result["score"]),
        "- Findings: {} (high: {}, medium: {}, low: {})".format(
            len(result["findings"]), counts["high"], counts["medium"], counts["low"]
        ),
        "",
    ]
    if not result["findings"]:
        lines.append("No privacy findings detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Category | Value | Detail | Snippet |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in result["findings"]:
        lines.append(
            "| {} | {} | {} | {} | {} |".format(
                _md_cell(finding["severity"]),
                _md_cell(finding["category"]),
                _md_cell(finding["value"]),
                _md_cell(finding["detail"]),
                _md_cell(finding.get("snippet", "")),
            )
        )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser used by ``main``."""
    parser = argparse.ArgumentParser(
        prog="privacy-lens",
        description=(
            "Scan a saved HTML page for third-party trackers, external "
            "scripts, iframes, forms and browser-fingerprinting signals."
        ),
        epilog=(
            "examples:\n"
            "  privacy-lens scan page.html\n"
            "  privacy-lens scan page.html --base-url https://news.example.com/post\n"
            "  privacy-lens scan page.html --format json --fail-on medium\n"
            "  cat page.html | privacy-lens scan - --format json\n\n"
            "exit codes: 0 = clean at threshold, 1 = findings at/above threshold, "
            "2 = bad file or usage"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s {}".format(__version__),
        help="show the program version and exit",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    scan = subparsers.add_parser(
        "scan",
        help="scan a saved HTML file (use - for stdin)",
        description="Scan HTML for privacy-relevant references and signals.",
        epilog="Example: privacy-lens scan page.html --format json --fail-on high",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument(
        "html_file",
        metavar="HTML_FILE",
        help="path to a saved HTML file, or - to read standard input",
    )
    scan.add_argument(
        "--base-url",
        default=_DEFAULT_BASE_URL,
        metavar="URL",
        help="page URL used to identify the first-party host (default: %(default)s)",
    )
    scan.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="output format (default: %(default)s)",
    )
    scan.add_argument(
        "--fail-on",
        choices=_FAIL_ON_LEVELS,
        default="high",
        help="minimum severity that causes exit code 1 (default: %(default)s)",
    )
    return parser


def _run_scan(args: argparse.Namespace) -> int:
    """Read input, scan it, print the report and return the exit code."""
    if args.html_file == "-":
        html = sys.stdin.read()
        source = "<stdin>"
    else:
        try:
            html = Path(args.html_file).read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            print("privacy-lens: cannot read {!r}: {}".format(args.html_file, exc), file=sys.stderr)
            return 2
        source = args.html_file

    result = scan_html(html, args.base_url)
    result["source"] = source

    if args.format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render_markdown(result), end="")

    if args.fail_on == "none":
        return 0
    threshold = _SEVERITY_RANK[args.fail_on]
    if any(_SEVERITY_RANK[item["severity"]] >= threshold for item in result["findings"]):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``privacy-lens`` console script."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return _run_scan(args)


if __name__ == "__main__":  # pragma: no cover - exercised via the console script
    raise SystemExit(main())

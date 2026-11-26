"""Static privacy scanner for saved HTML pages.

This module deliberately uses only the Python standard library. It parses HTML
with :mod:`html.parser` and reports external references, known tracker hosts
and browser-fingerprinting tokens found in inline scripts. No network requests
are made and no JavaScript is executed.
"""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urlparse

__all__ = [
    "FINGERPRINT_SIGNALS",
    "KNOWN_TRACKER_PATTERNS",
    "scan_html",
]

# Substring matches against lower-cased hostnames.
KNOWN_TRACKER_PATTERNS = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "connect.facebook.net",
    "hotjar.com",
    "segment.io",
    "cdn.segment.com",
    "mixpanel.com",
    "amplitude.com",
    "clarity.ms",
    "tiktok.com",
    "analytics.tiktok.com",
    "linkedin.com",
    "twitter.com",
    "static.ads-twitter.com",
)

# Substring matches against lower-cased inline script text.
FINGERPRINT_SIGNALS = (
    "navigator.userAgent",
    "document.cookie",
    "localStorage",
    "canvas.getContext",
    "fingerprint",
)

_SKIP_SCHEMES = frozenset({"data", "javascript", "about"})
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
_SNIPPET_LIMIT = 120


def _hostname(url: str) -> str:
    """Return a normalised hostname, or an empty string when there is none."""
    try:
        host = urlparse(url).hostname
    except ValueError:
        return ""
    if not host:
        return ""
    return host.lower().rstrip(".")


def _snippet(text: str) -> str:
    """Collapse whitespace and cap the snippet at 120 characters."""
    normalized = " ".join(text.split())
    if len(normalized) <= _SNIPPET_LIMIT:
        return normalized
    return normalized[: _SNIPPET_LIMIT - 3] + "..."


def _add_finding(
    findings: dict[tuple[str, str], dict],
    category: str,
    severity: str,
    value: str,
    detail: str,
    snippet: str | None = None,
) -> None:
    """Add a finding, keeping the highest severity for (category, value)."""
    key = (category, value)
    existing = findings.get(key)
    if existing is not None and _SEVERITY_RANK[existing["severity"]] >= _SEVERITY_RANK[severity]:
        return
    finding = {
        "category": category,
        "severity": severity,
        "value": value,
        "detail": detail,
    }
    if snippet is not None:
        finding["snippet"] = snippet
    findings[key] = finding


class _Collector(HTMLParser):
    """HTML parser that collects privacy-relevant references and signals."""

    def __init__(self, first_party_host: str, findings: dict[tuple[str, str], dict]) -> None:
        super().__init__(convert_charrefs=True)
        self.first_party_host = first_party_host
        self.findings = findings
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self._in_script = True
        self._inspect_tag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if not self._in_script or not data.strip():
            return
        lowered = data.lower()
        for signal in FINGERPRINT_SIGNALS:
            if signal.lower() in lowered:
                _add_finding(
                    self.findings,
                    "fingerprinting_signal",
                    "low",
                    signal,
                    "Fingerprinting-related token {!r} in inline script".format(signal),
                    snippet=_snippet(data),
                )

    def _inspect_tag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in {"script", "iframe", "form"}:
            return
        attributes = {
            name.lower(): value
            for name, value in attrs
            if value is not None
        }
        if tag == "form":
            attribute, category = "action", "external_form"
            label = "form action"
        else:
            attribute = "src"
            category = "third_party_script" if tag == "script" else "third_party_iframe"
            label = "script src" if tag == "script" else "iframe src"
        value = attributes.get(attribute, "").strip()
        if value:
            self._record_url(value, category, label)

    def _record_url(self, url: str, category: str, label: str) -> None:
        try:
            parsed = urlparse(url)
        except ValueError:
            return
        if parsed.scheme.lower() in _SKIP_SCHEMES:
            return
        host = _hostname(url)
        if not host or host == self.first_party_host:
            return

        if any(pattern in host for pattern in KNOWN_TRACKER_PATTERNS):
            _add_finding(
                self.findings,
                "known_tracker",
                "high",
                host,
                "Known tracker host {} referenced by {}".format(host, label),
            )
            return

        _add_finding(
            self.findings,
            category,
            "medium",
            host,
            "External {} points to {}".format(label, host),
        )


def scan_html(html: str, base_url: str = "https://example.test/") -> dict:
    """Scan an HTML document and return a structured privacy report.

    Args:
        html: The HTML source text.
        base_url: URL of the page, used to decide which host is first-party.

    Returns:
        A dictionary with ``base_url``, ``first_party_host``, ``score``,
        ``counts`` (high/medium/low) and ``findings``. Findings are sorted by
        severity, then category and value, for deterministic output.
    """
    if not isinstance(html, str):
        raise TypeError("html must be a str")
    if not isinstance(base_url, str):
        raise TypeError("base_url must be a str")

    first_party_host = _hostname(base_url)
    findings: dict[tuple[str, str], dict] = {}
    parser = _Collector(first_party_host, findings)
    parser.feed(html)
    parser.close()

    ordered = sorted(
        findings.values(),
        key=lambda item: (
            -_SEVERITY_RANK[item["severity"]],
            item["category"],
            item["value"],
        ),
    )
    counts = {"high": 0, "medium": 0, "low": 0}
    for item in ordered:
        counts[item["severity"]] += 1
    score = max(0, 100 - counts["high"] * 20 - counts["medium"] * 8 - counts["low"] * 2)

    return {
        "base_url": base_url,
        "first_party_host": first_party_host,
        "score": score,
        "counts": counts,
        "findings": ordered,
    }

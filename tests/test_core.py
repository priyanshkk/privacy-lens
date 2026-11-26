"""Unit tests for privacylens.core."""

import unittest

from privacylens.core import scan_html


class ScanHtmlTests(unittest.TestCase):
    def test_known_tracker_is_high(self):
        result = scan_html(
            '<script src="https://www.google-analytics.com/analytics.js"></script>',
            "https://first.test/article",
        )
        findings = result["findings"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "known_tracker")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["value"], "www.google-analytics.com")
        self.assertEqual(result["counts"], {"high": 1, "medium": 0, "low": 0})

    def test_known_tracker_patterns_are_case_insensitive(self):
        result = scan_html(
            '<script src="https://CONNECT.FACEBOOK.NET/en_US/fbevents.js"></script>',
            "https://first.test/",
        )
        self.assertEqual(result["findings"][0]["category"], "known_tracker")
        self.assertEqual(result["findings"][0]["value"], "connect.facebook.net")

    def test_third_party_script_is_medium(self):
        result = scan_html(
            '<script src="https://cdn.other.test/widget.js"></script>',
            "https://first.test/",
        )
        finding = result["findings"][0]
        self.assertEqual(finding["category"], "third_party_script")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["value"], "cdn.other.test")

    def test_first_party_script_is_not_reported(self):
        result = scan_html(
            '<script src="/assets/app.js"></script>'
            '<script src="https://first.test/assets/local.js"></script>',
            "https://first.test/post",
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["score"], 100)

    def test_third_party_iframe_and_external_form(self):
        result = scan_html(
            '<iframe src="https://player.video.test/embed/1"></iframe>'
            '<form action="https://mail.provider.test/subscribe"></form>',
            "https://first.test/",
        )
        categories = [(item["category"], item["severity"]) for item in result["findings"]]
        self.assertEqual(
            categories,
            [("external_form", "medium"), ("third_party_iframe", "medium")],
        )
        self.assertEqual(result["counts"], {"high": 0, "medium": 2, "low": 0})

    def test_inline_script_fingerprinting_signals(self):
        html = """<script>
            var agent = navigator.userAgent;
            var token = document.cookie;
            var saved = localStorage.getItem('theme');
            var ctx = canvas.getContext('2d');
            var id = buildFingerprint();
        </script>"""
        result = scan_html(html, "https://first.test/")
        signals = [
            item["value"]
            for item in result["findings"]
            if item["category"] == "fingerprinting_signal"
        ]
        self.assertEqual(
            signals,
            [
                "canvas.getContext",
                "document.cookie",
                "fingerprint",
                "localStorage",
                "navigator.userAgent",
            ],
        )
        self.assertEqual(result["counts"], {"high": 0, "medium": 0, "low": 5})
        for item in result["findings"]:
            self.assertEqual(item["severity"], "low")
            self.assertLessEqual(len(item["snippet"]), 120)

    def test_long_inline_snippet_is_capped(self):
        html = "<script>" + "x " * 300 + "navigator.userAgent</script>"
        finding = scan_html(html)["findings"][0]
        self.assertEqual(len(finding["snippet"]), 120)
        self.assertTrue(finding["snippet"].endswith("..."))

    def test_non_script_text_is_not_a_fingerprinting_signal(self):
        result = scan_html("<p>navigator.userAgent and localStorage in prose</p>")
        self.assertEqual(result["findings"], [])

    def test_skipped_url_schemes_and_relative_urls(self):
        html = (
            '<script src="data:text/javascript,alert(1)"></script>'
            '<script src="javascript:alert(1)"></script>'
            '<iframe src="about:blank"></iframe>'
            '<script src="/local/app.js"></script>'
        )
        self.assertEqual(scan_html(html)["findings"], [])

    def test_score_and_counts(self):
        html = (
            '<script src="https://www.google-analytics.com/ga.js"></script>'
            '<script src="https://cdn.other.test/lib.js"></script>'
            "<script>var agent = navigator.userAgent;</script>"
        )
        result = scan_html(html, "https://first.test/")
        self.assertEqual(result["counts"], {"high": 1, "medium": 1, "low": 1})
        self.assertEqual(result["score"], 70)

    def test_score_is_floored_at_zero(self):
        html = "".join(
            '<script src="https://tracker{}.test/x.js"></script>'.format(index)
            for index in range(20)
        )
        result = scan_html(html)
        self.assertEqual(result["counts"]["medium"], 20)
        self.assertEqual(result["score"], 0)

    def test_deduplication_by_category_and_value(self):
        html = (
            '<script src="https://cdn.other.test/a.js"></script>'
            '<script src="//cdn.other.test/b.js"></script>'
            '<script src="https://WWW.Google-Analytics.COM/a.js"></script>'
            '<script src="https://www.google-analytics.com/b.js"></script>'
            "<script>var a = localStorage.length;</script>"
            "<script>var b = localStorage.getItem('x');</script>"
        )
        result = scan_html(html, "https://first.test/")
        self.assertEqual(len(result["findings"]), 3)
        self.assertEqual(result["counts"], {"high": 1, "medium": 1, "low": 1})

    def test_same_value_in_different_categories_is_kept(self):
        html = (
            '<script src="https://shared.test/a.js"></script>'
            '<iframe src="https://shared.test/frame"></iframe>'
        )
        result = scan_html(html)
        self.assertEqual(len(result["findings"]), 2)
        self.assertEqual(
            [item["category"] for item in result["findings"]],
            ["third_party_iframe", "third_party_script"],
        )

    def test_result_shape_and_host_derivation(self):
        result = scan_html("<p>clean</p>", "https://news.example.com/post?a=1")
        self.assertEqual(result["first_party_host"], "news.example.com")
        self.assertEqual(result["base_url"], "https://news.example.com/post?a=1")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["score"], 100)

    def test_invalid_arguments(self):
        with self.assertRaises(TypeError):
            scan_html(None)
        with self.assertRaises(TypeError):
            scan_html("<p>x</p>", None)


if __name__ == "__main__":
    unittest.main()

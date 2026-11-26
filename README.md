# Privacy Lens

A standard-library-only Python CLI that scans saved HTML pages for third-party
trackers, external scripts, iframes, forms and browser-fingerprinting signals.

## The problem

A newsletter export, a news article saved as `page.html`, or a marketing landing
page can silently contact many vendors when reopened. Analytics hosts, pixels,
embedded players and signup forms leave the first-party origin, and inline
scripts may read `navigator.userAgent`, cookies, local storage or canvas APIs to
build a browser fingerprint. Reviewing dozens of archived pages by hand is slow
and error-prone, and a browser-based check executes the very code you are trying
to audit.

Privacy Lens inspects the HTML **statically**: it makes no network requests and
runs no JavaScript. It gives you a repeatable, machine-readable signal you can
use in a privacy review or a CI gate.

## Features

- Detects known tracker hosts by case-insensitive substring match.
- Flags scripts, iframes and forms whose host differs from the page's first-party host.
- Skips `data:`, `javascript:` and `about:` URLs and relative same-host references.
- Reports one LOW finding per fingerprinting signal found in inline scripts, with a 120-character snippet.
- Deduplicates findings by `(category, value)`, keeping the highest severity.
- Produces a Markdown report or structured JSON.
- Reads a file or standard input (`-`).
- Uses exit codes suitable for CI thresholds.
- Python 3.10+, **no third-party dependencies**.

## Install

```sh
python -m pip install .
privacy-lens --version
```

For development from a checkout:

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Usage

```text
privacy-lens scan <html-file> [--base-url URL] [--format markdown|json] [--fail-on none|low|medium|high]
```

```sh
# Markdown report, default base URL https://example.test/, fail on HIGH
privacy-lens scan examples/sample.html

# Attribute the page to its real first-party host and emit JSON
privacy-lens scan saved.html --base-url https://news.example.com/article --format json

# Fail the build on any MEDIUM or HIGH finding
privacy-lens scan saved.html --fail-on medium

# Pipe a saved page from another tool
curl -s https://example.com/page.html | privacy-lens scan - --format json

privacy-lens --help
privacy-lens --version
```

`--base-url` matters: a script on `cdn.news.example.com` is first-party for
`https://news.example.com/` but external for `https://example.test/`.

## Severity model

| Severity | Category | Rule | Score impact |
| --- | --- | --- | --- |
| HIGH | `known_tracker` | Host matches a known tracker pattern. | -20 |
| MEDIUM | `third_party_script`, `third_party_iframe`, `external_form` | External host in a `script src`, `iframe src` or `form action`. | -8 |
| LOW | `fingerprinting_signal` | Inline script contains a fingerprinting-related token. | -2 |

Host matching is case-insensitive and uses hostnames, not full URLs. Known
tracker patterns include `google-analytics.com`, `googletagmanager.com`,
`doubleclick.net`, `connect.facebook.net`, `hotjar.com`, `segment.io`,
`cdn.segment.com`, `mixpanel.com`, `amplitude.com`, `clarity.ms`, `tiktok.com`,
`analytics.tiktok.com`, `linkedin.com`, `twitter.com` and `static.ads-twitter.com`.

Fingerprinting signals are `navigator.userAgent`, `document.cookie`,
`localStorage`, `canvas.getContext` and `fingerprint`. A token appearing in two
inline scripts is reported once.

The score is `max(0, 100 - high*20 - medium*8 - low*2)`, where `high`, `medium`
and `low` are deduplicated finding counts. It is a triage aid, not a compliance
verdict: a MEDIUM finding can be a deliberate, documented integration, and a
first-party script can still be privacy-invasive.

Known limitations: this is a static source scan. It does not follow redirects,
resolve dynamically built `src` values, execute scripts, inspect cookies set over
the network, or judge consent banners.

## Sample HTML

`examples/sample.html` contains a first-party script, Google Analytics via
Google Tag Manager, a Facebook pixel, an inline script reading
`navigator.userAgent`, an external video iframe and an external signup form:

```html
<script src="/assets/app.js" defer></script>
<script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123"></script>
<script async src="https://connect.facebook.net/en_US/fbevents.js"></script>
<script>
  var ua = navigator.userAgent;
  var savedTheme = localStorage.getItem('theme');
  var ctx = canvas.getContext('2d');
</script>
<iframe src="https://player.vimeo.com/video/123456789"></iframe>
<form action="https://forms.newsletter-vendor.net/subscribe" method="post">
  <input type="email" name="email">
</form>
```

## Sample output

Command:

```sh
privacy-lens scan examples/sample.html --base-url https://news.example.test/post
# exit code 1 (HIGH findings present)
```

Output:

```markdown
# Privacy Lens report

- Source: `examples/sample.html`
- Base URL: `https://news.example.test/post`
- First-party host: `news.example.test`
- Score: **38/100**
- Findings: 7 (high: 2, medium: 2, low: 3)

| Severity | Category | Value | Detail | Snippet |
| --- | --- | --- | --- | --- |
| high | known_tracker | connect.facebook.net | Known tracker host connect.facebook.net referenced by script src |  |
| high | known_tracker | www.googletagmanager.com | Known tracker host www.googletagmanager.com referenced by script src |  |
| medium | external_form | forms.newsletter-vendor.net | External form action points to forms.newsletter-vendor.net |  |
| medium | third_party_iframe | player.vimeo.com | External iframe src points to player.vimeo.com |  |
| low | fingerprinting_signal | canvas.getContext | Fingerprinting-related token 'canvas.getContext' in inline script | var ua = navigator.userAgent; var savedTheme = localStorage.getItem('theme'); var canvas = document.createElement('ca... |
| low | fingerprinting_signal | localStorage | Fingerprinting-related token 'localStorage' in inline script | var ua = navigator.userAgent; var savedTheme = localStorage.getItem('theme'); var canvas = document.createElement('ca... |
| low | fingerprinting_signal | navigator.userAgent | Fingerprinting-related token 'navigator.userAgent' in inline script | var ua = navigator.userAgent; var savedTheme = localStorage.getItem('theme'); var canvas = document.createElement('ca... |
```

With `--format json`, the same scan returns an object with `base_url`,
`first_party_host`, `score`, `counts`, `findings` and `source`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above the `--fail-on` level (or `--fail-on none`). |
| `1` | At least one finding at or above the `--fail-on` level. Default level is `high`. |
| `2` | Bad usage, invalid argument, or the HTML file could not be read. |

Severity ordering is `low < medium < high`; `none` never fails.

## Continuous integration

The GitHub Actions workflow in `.github/workflows/ci.yml` runs
`python -m unittest discover -s tests -v` on Python 3.10, 3.11 and 3.12 for
pushes and pull requests. To gate a site's exported pages in your own pipeline:

```sh
python -m pip install .
find snapshots -name '*.html' -print0 | xargs -0 -n1 privacy-lens scan --fail-on medium
```

## Suggested GitHub topics

`privacy`, `compliance`, `static-analysis`, `html`, `gdpr`, `tracking`,
`fingerprinting`, `security-tools`, `cli`, `python`

## License

MIT License. Copyright (c) 2026 priyanshkk. See [LICENSE](LICENSE).

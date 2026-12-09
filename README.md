![Rust Browser Audit](assets/banner.svg)

![Rust: 1.88+](https://img.shields.io/badge/Rust-1.88%2B-ce7756?style=flat-square&logo=rust&logoColor=white) ![Browser: Chrome / Edge / Chromium](https://img.shields.io/badge/Browser-Chrome%20%2F%20Edge%20%2F%20Chromium-4479bd?style=flat-square&logo=googlechrome&logoColor=white) ![Protocol: CDP](https://img.shields.io/badge/Protocol-CDP-7c6cc4?style=flat-square)

**[Quick start](#quick-start)** · **[Configuration](#configuration)** · **[Development](#development)** · **[Validation](docs/VALIDATION.md)**

---

A Rust command-line tool for finding first-visit website failures: challenged
JavaScript and images, incorrect response types, console exceptions, and charts
that never initialize. Each page opens in a new disposable Chrome or Edge
profile, making it possible to catch problems hidden by returning visitors'
cached assets or verification cookies.

The auditor speaks **Chrome DevTools Protocol directly**. It does not require
Selenium, WebDriver, Node.js, or an external analysis service.

## What it checks

- Failed requests, HTTP errors, and browser-verification responses.
- HTML returned where JavaScript or CSS was expected.
- Console errors, JavaScript exceptions, and broken images.
- Explicitly configured HTTP 401/429 outcomes, without treating those expected
  protections as ordinary page failures.
- Required resources and populated Chart.js instances.
- Bounded HTML-link discovery with a record of exclusions and unvisited URLs.

Each run produces an HTML report, machine-readable JSON, and per-page viewport
screenshots. Findings and incomplete coverage remain separate from warnings.

## Quick start

Requirements: **Rust 1.88 or newer** and an installed **Chrome, Edge, or Chromium**.
Python 3 is used only for the development fixture tests.

```bash
git clone https://github.com/Theoneandonly-nika/Rust-Audit.git
cd Rust-Audit
cargo build --release --locked
```

Copy an example configuration and replace its reserved `example.test` URLs with
sites you own or have permission to test. The examples deliberately do not point
at production services.

**PowerShell:**

```powershell
Copy-Item config/smoke.example.json config/smoke.json
# Edit config/smoke.json before running.
cargo run --release --locked -- --config config/smoke.json
```

**Linux/macOS:**

```bash
cp config/smoke.example.json config/smoke.json
# Edit config/smoke.json before running.
cargo run --release --locked -- --config config/smoke.json
```

Open `reports/run-*/report.html` for the results. Local configurations, reports,
and browser diagnostics are ignored by Git.

If browser detection fails, supply its executable path:

```powershell
cargo run --release --locked -- --config config/smoke.json --browser "C:\Program Files\Google\Chrome\Application\chrome.exe"
```

Use `--headed` to display the disposable browser. `--mobile` emulates a mobile
viewport and touch input; it does not reproduce a real Android device, Brave
Shields, or mobile networking.

## Configuration

| Example | Purpose |
| --- | --- |
| `config/smoke.example.json` | A small, explicit set of first-visit checks |
| `config/crawl.example.json` | Bounded discovery: up to 300 pages and five link levels |
| `config/review.example.json` | Illustrative challenge, authentication, and chart assertions |

The examples are templates, not assertions about an existing website. Customize
expected statuses and required resources to match your application's intended
behavior. A missing expectation means general checks only.

`allowed_origins` controls page navigation and crawl scope. `resource_origins`
separately permits dependency requests such as scripts, styles, images, fonts,
and Fetch/XHR. Permitting a CDN does not permit crawling that CDN. Origins are
matched exactly, and approved embedded frame paths have a separate allowlist.

Only GET and HEAD requests are permitted through the auditor's request
interception. Query-bearing discovered links, forms, downloads, excluded routes,
and off-origin page navigation are skipped. Requests blocked by these controls
make coverage incomplete rather than producing a clean pass.

See [configuration and limitations](docs/CONFIGURATION.md) for outcome handling,
bounds, and report interpretation.

## Development

```bash
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked
python3 tests/fixture_test.py
```

The fixture suite launches a real browser against temporary **loopback-only**
HTTP servers. It exercises challenged assets, wrong MIME types, console failures,
expected authentication/challenge outcomes, clean sessions, scope restrictions,
embedded frames, JSON parsing, and crawl/request limits.

Set `ISIP_AUDIT_BROWSER` when the fixture browser is installed at a nonstandard
path. `ISIP_AUDIT_NO_SANDBOX=1` exists for disposable Linux root test containers;
leave it unset in normal operation.

GitHub Actions is configured to build and test Rust on Linux and Windows, and to
run browser fixtures on Linux. A configured workflow is not a claim that CI has
already passed. See [validation notes](docs/VALIDATION.md).

## Optional Windows scheduling

After a successful manual smoke run, `windows/register-task.ps1` can register an
hourly task for the current Windows user. It requires a release executable and
an edited `config/smoke.json`. The laptop must be awake and the user logged on.
The task does not send reports or email anyone. See
[Windows scheduling](docs/WINDOWS.md) before enabling it.

## Project context

Developed while investigating rendering regressions on research websites behind
an Nginx/Anubis/Apache frontend. A page could load while shared scripts, styles,
or images received verification HTML instead of their expected content. Fresh
browser sessions and explicit asset assertions make that pattern reproducible.

This repository contains the reusable auditor and synthetic fixtures. It omits
production reports, live-site policy configurations, server-specific inspection
and repair helpers, and internal operational notes.

## Evidence and privacy

Reports may contain URLs, console messages, screenshots, and browser paths. Keep
those outputs private unless you have reviewed them for sharing. The tool does
not automatically upload results, authenticate to websites, or edit WAF policy.
Its browser-side limits are not a network firewall, and its results do not prove
complete coverage of every route, embedded target, or application workflow.

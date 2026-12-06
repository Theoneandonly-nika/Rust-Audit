# Configuration and limitations

## Observation model

Every inspected page gets a new browser process and temporary profile with cache
disabled. No personal profile or previous clearance cookie is reused. The browser
observes page load plus a configured settle interval, subject to a page deadline.
The default examples use eight seconds of settling and a 45-second page bound.

Only the top-level CDP page target is separately instrumented. Worker, popup,
service-worker and cross-process iframe target coverage is incomplete. The tool
does not scroll through lazy loading, click menus, submit forms, authenticate,
resume downloads, or reproduce classroom load. A populated Chart.js assertion
checks labels and data points, not data accuracy or visual aesthetics.

## Intended protection outcomes

An expected main-document status can permit an intentional 401 or 429. An
explicit challenge expectation disables page JavaScript before navigation so it
observes the initial challenge without running proof of work. Other pages run
JavaScript normally; automation may itself receive a challenge.

`allow_initial_document_429` only downgrades a configured initial document-429
finding when the final expected non-challenge outcome is reached. It does not
forgive challenged assets, unconfigured flows, or unresolved challenge pages.
An unexpected HTTP 200 on a route configured to require HTTP 401 still fails.

Chromium's exact `net::ERR_INVALID_AUTH_CREDENTIALS` error is reconciled only
with an explicitly expected and observed main-document 401. Other transport
errors remain findings.

Missing automatic favicons and image elements without a source are warnings.
Required resources, broken assets and unpopulated required charts still fail.
A successful Fetch/XHR `.json` response with octet-stream MIME is parsed as JSON
before a MIME-only finding can become a warning. Unavailable, invalid, empty,
or over-4-MiB bodies do not receive that exemption.

## Scope and bounds

Examples limit each page to 250 requests and 50 MiB of observed decoded data.
These are soft browser-side controls, not strict bandwidth or firewall limits.
Some browser-internal background networking may remain outside interception.

No robots.txt or sitemap parser is implemented. Use explicit authorization and
review crawl configuration before running on any site. A four-hour, 300-page
crawl is bounded coverage, not an exhaustive audit.

## Reports and exit codes

A completed run has `summary.running=false`. An interrupted report may still
have `running=true`; retain that distinction when presenting results.

| Exit code | Meaning |
| --- | --- |
| 0 | No findings or incomplete pages in the requested traversal |
| 1 | One or more failures, possibly with incomplete coverage |
| 2 | Incomplete observation/traversal caused by bounds or blocked dependencies |
| 3 | Runner, configuration, or setup failure |

HTML report text is escaped, but JSON and console output can contain untrusted
website messages. Review artifacts before sharing; do not commit real reports.

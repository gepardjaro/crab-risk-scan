# WebUI

The WebUI is a single-page application for the CRAB server. It lives in `web/` (Vite, React, React Router and TypeScript, with no CSS framework) and calls only the server API v1 under `/api/v1`. `crab-risk-scan serve` serves the built files at `/`. Any path outside `/api` falls back to `index.html`.

## Pages

| Path | Page | Contents |
|---|---|---|
| `/login` | Login | Username and password. On success the session token goes to `sessionStorage` and the browser returns to the page it came from. |
| `/` | Organization dashboard | Severity cards, category bars, policy pass, fail and incomplete counts, a daily trend (7 to 365 days), top rules, top packages and the posture scan for each project, marked "coverage incomplete" when it skipped or partially evaluated an input. All figures come from each visible project's posture scan: its newest scan that evaluated at least what the previous posture scan did (see the [API reference](api.md#dashboards)). A project whose newest scan did not replace it shows "Newer scan #N not counted". |
| `/projects` | Projects | List with role, and the policy status (marked "coverage incomplete" when the scan skipped or partially evaluated an input) and open findings of each project's posture scan. A project whose newest scan did not replace it shows "Newer scan #N not counted". Administrators also see a create form. |
| `/projects/:key` | Project overview | Severity cards, category bars, policy status, trend, top rules and packages, and recent scans, all from the posture scan. Scans are marked "coverage incomplete" in the same way. When the latest scan did not replace the posture scan, a notice names both scans and why, for example the producers the latest scan did not evaluate. Maintainers can use the latest scan for figures from that notice. |
| `/projects/:key/scans` | Scan history | Scans from newest to oldest, with the same coverage marker. Select two scans, on one page or on different pages, to compare the newer one (head) with the older one (base). The selection count lists the selected scans, and "Clear selection" empties it. |
| `/scans/:id` | Scan detail | Metadata, policy result and violations, a coverage marker and notice when coverage is incomplete without errors, expired and stale exceptions, coverage table from `imports` plus built-in scopes from `container_coverage` and `parser_coverage` that had something to evaluate, errors, embedded comparison, and report downloads. Administrators can delete the scan. |
| `/scans/:id/findings` | Findings | Filters for severity, category, status, producer, kind, new and free text. When the scan has ownership data, filters for service, owner (with "Unowned" for findings without owners) and ownership state (one service, shared, no service, no path) and a Service column are added. Filters are kept in the URL. Opening a finding shows a detail drawer with the finding's service and owners, its dependency paths and Python reachability evidence when the scan recorded them, its history, and, for maintainers, a triage form. |
| `/scans/:id/compare?base=:id` | Compare | Lists new, fixed and unverified findings and counts unchanged ones. Marks a base or head scan with incomplete coverage. |
| `/projects/:key/exceptions` | Exceptions | Lists exceptions and downloads the exceptions v2 export for CI. Maintainers also edit and delete them. |
| `/projects/:key/jobs` | Jobs | Maintainers only. A run form for a server path or git source, with engines, SBOM and fail-on options, and the project's job list. The list refreshes every 3 seconds while a job is queued or running. |
| `/projects/:key/schedules` | Schedules | Maintainers only. Creates, edits, enables, disables and deletes cron schedules, with the next and last run in UTC and the runs skipped because the job queue was full. |
| `/projects/:key/settings` | Project settings | Project details and remediation windows, read-only for viewers. Maintainers also edit them and manage members, roles and project tokens. The scan path is editable by administrators and shown read-only to everyone else. Administrators add members from the full user list. Maintainers find them by the start of the username, from `GET /projects/{key}/candidates`, which returns at most 20 active users per search and can include administrators. A new token's secret is shown once. |
| `/admin/users` | Users | Creates, edits, deactivates and deletes users. |
| `/admin/tokens` | Service tokens | Worker, upload and read tokens, either global or bound to a project. A new token's secret is shown once. |
| `/admin/workers` | Workers and job queue | Worker state and capabilities, plus the job queue for every project with status and project filters. The page refreshes every 5 seconds. |

The Jobs and Workers pages pause automatic updates while the tab is hidden. Each list keeps its previous rows during a refresh and waits for the response before starting its next interval. A slow worker list does not delay the job queue.

The scan detail page downloads JSON, SARIF, Markdown, HTML, CSV, GitLab Code Quality, CycloneDX VEX, DOCX technical, DOCX executive and, when available, the stored SBOM. The server renders reports on request using current exceptions; the stored gate result is from scan time. The SBOM endpoint returns the stored CycloneDX or SPDX document, even though the button says “CycloneDX”.

### Finding history

The finding drawer has a History section loaded from `GET /api/v1/projects/{key}/findings/{fingerprint}`. It shows one block for each history stream that has seen the fingerprint. A stream is one branch, target, repository and scan root; legacy uploads without a scan root form their own stream. The stream of the scan you opened comes first and is marked "this scan". Each block shows:

- the status: `open`, `unverified` (absent from a scan that could not prove the finding is gone) or `resolved`;
- first seen, last seen, absent since and resolution, each linked to its scan;
- how often the finding was reopened;
- the events (`detected`, `present`, `missing`, `resolved`, `reopened`), each linked to its scan. The server keeps the latest 200 events; older ones are noted as not kept.

A finding with a tracking identity is never resolved automatically, and the block says so. When the server has no history for the fingerprint, the section shows "No history yet". The review decision stays in the Current exception section.

When the API returns `exception_eligible: false` for a credential finding without a credential identity, the drawer shows an "Exceptions do not apply" notice instead of the triage form. The notice explains that exceptions cannot suppress the finding and comparisons cannot match it, and links to the project's Exceptions page, where stored exceptions are listed.

A dependency advisory from a scan run with `--dependency-graph` or `--derive-dependency-paths` has a "Dependency paths" section: a sentence for the path status and each recorded path from the manifest's root component to the package as `name@version` steps; hovering a step shows its CycloneDX reference, or for a path derived from a lockfile, the install location such as `node_modules/b/node_modules/widget`. The lockfile statuses read "CRAB derives no dependency graph from this kind of manifest" (`unsupported_manifest`) and "The manifest's lockfile could not be read from the checkout" (`unreadable_manifest`). An unknown status is shown as received. Paths describe installed components only, not call paths or a verified parent upgrade ([dependency paths in scan reports](reporting.md#dependency-paths-in-scan-reports)). Findings from older reports have no such section.

A Python dependency advisory from a scan run with `--advisory-symbols` has a "Reachability" section: "Observed call", "No observed direct call from application code in the analyzed scope" (with the note that calls made by other dependencies are not analyzed) or "Unknown"; the analyzed scope and number of Python files; the metadata source, date and advisories; the affected symbols; observed call locations as `path:line:column`; and the reasons as sentences (an unknown reason is shown as received). When the finding's dependency paths show the package only behind another component, a note says the package is transitive. The section is evidence for ordering work, not proof of unreachability ([dependency reachability](reporting.md#dependency-reachability-python)).

The earlier credential stays unverified when the same producer still reports credentials and key continuity is uncertain. Check the [triage limitations](server.md#triage-and-reports) before closing it.

## Roles

| Role | What the WebUI shows |
|---|---|
| Global `admin` | Every page and every control, including project create and delete, scan delete, users, service tokens, workers and the global job queue. |
| Project `maintainer` | The Jobs and Schedules tabs, the triage form, exception edit and delete, the run form, job cancel, schedule controls, project detail and remediation window edits, member management and project tokens. |
| Project `viewer` | The Overview, Scans and Exceptions tabs, and the Settings tab with the project details and remediation windows read-only. No Jobs or Schedules tab, members or project tokens, because the API lists them only to maintainers; a Jobs or Schedules URL shows a notice instead. |
| Global `member` without membership | An empty project list. |

Project pages and the findings page take the role from the project as the server reports it (`role` in `GET /projects/{key}`), read again each time one of these pages opens, so a changed role applies from the next page without signing in again. A page that is already open keeps its controls until then. When the server refuses the Jobs page's job list (polling stops), or maintainers make themselves viewers or remove themselves in Settings, the WebUI reads the role again at once and replaces the page with what the new role shows. The administrator pages follow the global role read at sign-in or when the WebUI loads.

Hidden controls only make the interface simpler. The server enforces every permission. When it returns 403, the page shows the server's `detail` message, and a 401 clears the session and opens the login page. If the initial `/auth/me` check fails for another reason, such as a network interruption or a 503 response, the browser keeps the token and shows **Retry**. The requested page stays hidden until the server confirms the session.

## Security properties

| Property | Implementation |
|---|---|
| Token storage | The session token is kept in `sessionStorage` (key `crab.session`), so it is cleared when the tab closes. Sign out calls `POST /auth/logout`. |
| Untrusted text | Every API string is rendered as a React text node. The source contains no `dangerouslySetInnerHTML`. |
| Links | Links built from data, such as repository URLs and `help_uri`, are rendered only for `http:` and `https:` URLs. Other values are shown as plain text. External links use `rel="noopener noreferrer nofollow"`. |
| Download names | File names from `Content-Disposition` are reduced to `[A-Za-z0-9._-]` without path components. |
| Post-login redirect | Only same-origin application paths are accepted as `next`. |

## Development

Start the API server, then run the Vite dev server. The dev server proxies `/api` to `http://127.0.0.1:8080`.

```sh
crab-risk-scan serve --host 127.0.0.1 --port 8080 --data-dir .crab-dev
cd web
npm ci
npm run dev        # http://localhost:5173
```

On first start, set `CRAB_ADMIN_USERNAME` and `CRAB_ADMIN_PASSWORD` to create the first administrator. See [server.md](server.md).

| Script | Effect |
|---|---|
| `npm run dev` | Vite dev server with hot reload and the `/api` proxy. |
| `npm run typecheck` | `tsc --noEmit` in strict mode. |
| `npm test` | Vitest with jsdom and Testing Library. Covers API client auth and errors, findings filter state including the ownership filters, the finding detail ownership rows, dependency paths, reachability evidence, history and exception eligibility notice, the triage payload, the severity summary, link and text safety, and role-gated controls. |
| `npm run build` | Type check, then a production build into `crab_risk_scan/server/static/`. |

## Build output and packaging

`vite build` writes `index.html` and hashed files under `assets/` to `crab_risk_scan/server/static/`, and empties that folder first. The folder is git-ignored. `pyproject.toml` includes `server/static/**/*` as package data, so run `npm ci && npm run build` in `web/` before you build a wheel. When the folder has no `index.html`, `crab-risk-scan serve` serves a short page that explains how to build the WebUI.

The server image builds the WebUI in a Node stage (`npm ci && npm run build` in `web/`). It then copies `crab_risk_scan/server/static/` into the Python stage before installing the package. The image therefore needs no Node runtime. `npm ci` uses `package-lock.json` for dependencies; the lock alone does not pin the Node runtime or guarantee byte-identical builds.

[Server](server.md) · [API](api.md) · [Reporting](reporting.md) · [Architecture](architecture.md)

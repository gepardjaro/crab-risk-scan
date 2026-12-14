# API reference

The base path is `/api/v1`. Requests and responses use JSON. Authenticate with `Authorization: Bearer <token>`, using a session token from `POST /auth/login` or an API token. Timestamps are ISO 8601 UTC strings ending in `Z`. Errors use `{"detail": "..."}`. Request-validation failures return `detail` as a list of `{type, loc, msg}`; the submitted value (`input`) and `ctx` are never included, and `loc` can name an unknown field the client sent. Strings and object keys in JSON request bodies must be valid Unicode: for most endpoints a lone surrogate escape such as `\ud800` answers 422 `request body contains a lone surrogate escape, which is not valid Unicode`, a fixed message that does not quote the value. Scan uploads answer 422 with their own fixed messages, and the remediation policy answers 422 with its validation message. Job completion differs, as described under [Jobs and workers](#jobs-and-workers): a lone surrogate in `log` is stored as `?`, and one in `worker` matches no lease and answers 409. With `CRAB_API_DOCS=1` the server also publishes OpenAPI at `/api/openapi.json` and interactive docs at `/api/docs`; both are disabled by default.

List endpoints return `{"items": [...], "total": n}` and accept `page` (default 1, maximum 100000) and `page_size` (default 50, maximum 500).

| Status | Meaning |
|---|---|
| 400 | Body is not JSON, or contains `NaN` or `Infinity` |
| 401 | Missing, invalid or expired credentials |
| 403 | Authenticated, but the role or token scope is insufficient |
| 404 | Not found, or not visible to the caller |
| 409 | Conflict: duplicate name, last admin, job not held by this worker, job already finished, job cancelled, upload ID reused for a different report |
| 413 | Request body, report or SBOM larger than 32 MiB |
| 422 | Validation failure |
| 429 | Sign-in temporarily locked for the account, for the account from this client address, or for the client address; see `Retry-After` |
| 503 | Password hashing is saturated (sign-in, user creation, password change); see `Retry-After` |
| 501 | Report format needs an optional dependency that is not installed |

## Authentication and users

| Method and path | Body | Response | Permission |
|---|---|---|---|
| GET /health | | `{status: "ok", version}` | none |
| POST /auth/login | `{username, password}` | `{token, expires_at, user: Me}` | none |
| POST /auth/logout | | 204 | session |
| GET /auth/me | | Me | session |
| GET /users | | User items | admin |
| POST /users | `{username, password, role?: "admin"\|"member", active?: bool}` | 201 User | admin |
| PATCH /users/{id} | any of `{username, password, role, active}` | User | admin |
| DELETE /users/{id} | | 204 | admin |

User: `{id, username, role, active, created_at}`. Me adds `memberships: [{project, role}]`. Usernames are lowercased. The last active admin cannot be demoted, deactivated or deleted, and admins cannot delete themselves.

## API tokens

| Method and path | Body | Response | Permission |
|---|---|---|---|
| GET /tokens?project=KEY | | Token items | admin: all; maintainers: tokens of projects they maintain |
| POST /tokens | `{name, scopes: ["scan:upload"\|"worker"\|"read"], project?: KEY}` | 201 Token plus `token` | admin; maintainers for project-bound `scan:upload` and `read` tokens |
| DELETE /tokens/{id} | | 204 | admin; maintainer of the token's project |

Token: `{id, name, scopes, project: KEY|null, prefix, created_by, created_at, last_used_at}`. The secret appears only in the POST response.

## Projects and members

| Method and path | Body | Response | Permission |
|---|---|---|---|
| GET /projects | | Project items with `latest_scan` and `posture_scan` | visible projects |
| POST /projects | `{key, name, repository_url?, default_branch?, scan_path?}` | 201 Project | admin |
| GET /projects/{key} | | Project | viewer |
| PATCH /projects/{key} | any of `{name, repository_url, default_branch, scan_path}` | Project | maintainer; `scan_path` admin only (403 otherwise) |
| DELETE /projects/{key} | | 204 | admin |
| PUT /projects/{key}/posture | `{scan_id}` | Project | maintainer, signed-in user only |
| GET /projects/{key}/members | | `{user_id, username, role}` items | maintainer |
| GET /projects/{key}/candidates?q=TEXT | | `{items: [{id, username}]}`, active users by case-insensitive prefix, at most 20 | maintainer |
| PUT /projects/{key}/members/{user_id} | `{role: "maintainer"\|"viewer"}` | Member | maintainer |
| DELETE /projects/{key}/members/{user_id} | | 204 | maintainer |

Project: `{id, key, name, repository_url, default_branch, scan_path, created_at, role, latest_scan, posture_scan}`. `latest_scan` is the newest stored scan and `posture_scan` the scan dashboards show (see [Dashboards](#dashboards)); both are ScanSummary or null. `PUT /projects/{key}/posture` makes a scan of the project the posture scan and decides every later scan against it again before it answers; it answers 404 for a scan of another project, and 409 while older scans wait for their posture decision or later scans stored before schema 3 wait for history processing. `role` is the caller's effective role: `admin`, `maintainer`, `viewer` or null. Keys are 1 to 64 characters of lowercase letters, digits, `.`, `_` and `-`. `scan_path` is an absolute directory inside `CRAB_SCAN_ROOTS`, or null; an empty value clears it.

## Scans

| Method and path | Body or query | Response | Permission |
|---|---|---|---|
| POST /projects/{key}/scans | `{report, sbom?, source?: "runner"\|"upload", ci?: {platform, run_url}}`; optional `X-Crab-Scanned-At`, `X-Crab-Upload-Id` and `X-Crab-Scan-Root` headers | 201 ScanSummary plus `url`; 200 for a retried upload ID | maintainer or `scan:upload` token |
| GET /projects/{key}/scans | `branch?` | ScanSummary items, newest first | viewer |
| GET /scans/{id} | | ScanDetail | viewer |
| DELETE /scans/{id} | | 204 | admin |
| GET /scans/{id}/findings | `severity`, `category`, `status=open\|suppressed`, `producer`, `kind=vulnerability\|review`, `new=true\|false`, `q`, `service`, `owner`, `ownership=matched\|shared\|unmatched\|no_path` | Finding items in report order | viewer |
| GET /scans/{id}/compare?base={id} | | `{base, head, new: [Finding], fixed: [Finding], unverified: [Finding], unchanged: n}` | viewer |
| GET /scans/{id}/report | `format=json\|sarif\|markdown\|html\|csv\|docx\|codequality\|vex`, `template=technical\|executive` | File download | viewer |
| GET /scans/{id}/sbom | | Stored SBOM download, or 404 | viewer |

The report must validate against schema 3. Reports and SBOMs are limited to 32 MiB each. The SBOM must be CycloneDX or SPDX JSON. Strings and keys in the report, the SBOM, `ci` and the body must be valid Unicode: a lone surrogate escape such as `\ud800` answers 422 with a fixed message that does not quote the value. `url` points to the scan page of the WebUI.

The CI runner sends three optional upload headers. Servers before schema 3 ignore them, and the JSON body does not change.

| Header | Value | Effect |
|---|---|---|
| `X-Crab-Scanned-At` | `YYYY-MM-DDTHH:MM:SSZ` | When the scan ran. History orders scans by this time; a time in the future counts as the time of receipt. Without it, the time of receipt. |
| `X-Crab-Upload-Id` | 1 to 64 letters, digits, `.`, `_` or `-` | Unique per project. A retry with the same report returns the stored scan with status 200; a different report answers 409. |
| `X-Crab-Scan-Root` | Percent-encoded UTF-8 (as by `urllib.parse.quote(root, safe="/")`); decoded, a relative POSIX path, `""` or ending in `/`, at most 1024 characters, without `..`, `\`, `:` or control characters. An invalid escape or non-UTF-8 bytes return 422 | The scanned directory within the checkout. Scans with different roots keep separate history. |

ScanSummary: `{id, project, revision, branch, source, status: "passed"|"failed"|"incomplete", coverage_complete, created_at, counts: {critical, high, medium, low, info, unknown}, categories: {sast, secrets, iac, sca, container}, total, suppressed, new, policy: {passed, violations}}`. `counts`, `categories` and `total` cover unsuppressed findings under the current exceptions. `suppressed` counts the rest. `new` is the comparison's new count, or null without a comparison. `source` is `upload`, `runner` or `job`. `status` is `incomplete` when the report has errors. `coverage_complete` is `true` when the report has no errors, no import coverage gap (a skipped, failed or partial engine or framework, or a Checkov summary without frameworks) and no built-in scope that skipped or partially evaluated applicable files (`parser_coverage`, or `container_coverage.compose` skipped without its parser). A `container_coverage.dockerfile` that is partial only with `dockerfile_user_inherited` does not count. It uses the same rule as the Markdown, HTML and DOCX reports, so a scan can be `passed` or `failed` and still have `coverage_complete: false`. It is `null` while a scan waits for history processing (scans stored before the upgrade, or by an older server during a rolling upgrade, including a retried upload that returns such a scan). ScanDetail always returns a boolean, read from the stored report. `coverage_complete` does not change `status`, the policy counts or resolved and unverified history, which consider errors only.

ScanDetail adds `imports`, `errors`, `comparison`, `target`, `repository`, `tool`, `ci`, `job_id`, `has_sbom`, `producers` (the distinct producers of the scan's findings, for filters), `container_coverage` and `parser_coverage` (the report's built-in scopes, `{}` when absent), the full `policy` result, `stream_id` (the scan's history stream, null until history processed the scan), `scanned_at` and `ownership`. `ownership` is null when no finding of the scan has ownership data. Otherwise it is `{root_prefix, service_map, codeowners, services, owners}`: the report's ownership sources and the distinct lowercased service names and owners over the whole scan, for filters.

`DELETE /scans/{id}` removes the scan with its findings, report and SBOM, recalculates the finding history of its stream from the remaining scans and, when it was the project's posture scan, decides the later scans again ([retention and deletion](server.md#retention-and-deletion)). The `scan_id` of its job becomes null, a duplicate completion of that job answers 409, and its upload ID can be used again.

`severity`, `category`, `producer` and `ownership` filters accept comma-separated lists. `service` and `owner` match one whole entry of the finding's ownership, case-insensitively; `owner=none` selects findings with ownership data and no owner. `q` matches rule, path, package name and purl, case-insensitively. Finding items are schema-3 findings with the current `suppressed` flag, `status` (`open` or `suppressed`) and `exception` (or null), plus `exception_eligible`. `exception_eligible` is `false` for a credential finding (category `secrets`, a Bandit hard-coded password rule, or `crab/CRAB-BUILD-002`) without a `credential_identity`: the scan had no valid `CRAB_CREDENTIAL_KEY`, the finding has no line range, or its source could not be read. No exception suppresses such a finding, so it stays `open` with `exception: null`, and compare never matches it across scans: it is listed as `new` in the head and as `unverified`, never `fixed`, when missing. Other findings return `true`. Older servers omit the field. Evidence that the report attached to a finding is returned as stored, including `dependency_paths` (from `--dependency-graph` or `--derive-dependency-paths`, with every status, such as `unsupported_manifest` or `unreadable_manifest`; see [dependency paths in scan reports](reporting.md#dependency-paths-in-scan-reports)) and `reachability`. Findings from reports without such evidence have no such field, so clients must treat both as optional. The WebUI finding detail reads them from these items. Report downloads apply the current project exceptions to every finding. The stored policy result is unchanged.

## Finding history

| Method and path | Query | Response | Permission |
|---|---|---|---|
| GET /projects/{key}/findings | `status=open\|unverified\|resolved` (comma-separated, default `open`), `branch?`, `severity?` | `{items: [HistoryEntry], total, pending}`, most recently seen first | viewer |
| GET /projects/{key}/findings/{fingerprint} | | `{fingerprint, review, streams: [HistoryEntry]}`, or 404 | viewer |

History follows each fingerprint through a stream: the scans of one project with the same target, repository, branch and scan root. Runner uploads use the `X-Crab-Scan-Root` header, git jobs use `""`, path jobs use `path:` plus the source path, and uploads without the header share a stream with a null root. Scans replay in order of `scanned_at`; a re-run of a revision already in the stream sorts at that revision's first scan, so it never reopens or resolves findings.

| Status | Meaning |
|---|---|
| `open` | Present in the latest scan of the stream |
| `unverified` | Absent, but the scan cannot show it was fixed: the scan has errors, the producer's coverage changed, or the finding has a tracking identity, is a container, image or license finding |
| `resolved` | Absent from a scan without errors whose coverage matches the baseline: the latest scan without errors that had the finding |

HistoryEntry: `{fingerprint, stream: {id, target, repository, branch, scan_root, truncated}, status, identity: "stable"|"tracking", first_seen: {scan_id, at, available}, last_seen, absent_since, resolved, reopened, events: [{event, scan_id, at, available}], events_truncated, rule, producer, severity, category, path, review}`. Events are `detected`, `missing`, `present`, `resolved` and `reopened`; the last 200 are kept. `available` is false when the scan was deleted. `truncated` is true once retention deleted scans of the stream: a scan that ran before the newest scan the stream applied, or that sorts before its current state, no longer changes its history ([retention and deletion](server.md#retention-and-deletion)). A HistoryEntry carries no per-scan evidence such as `dependency_paths`; read it from the finding items of a scan. `review` is the current project exception, or null, and is the same on every entry of the fingerprint. A `tracking` entry is a credential finding without a credential identity: no exception suppresses it, so its finding items stay `open` with `exception: null` even when `review` is set, and it gets no remediation deadline. `pending` is true while scans stored before the upgrade, or by an older server during a rolling upgrade, still wait for processing. Each history request processes a bounded batch for its project, and the schedule loop processes the rest.

For credentials, a missing or changed project key in a later scan can break comparison even with identical source. The earlier credential stays unverified when the same producer still reports credentials and key continuity is uncertain. See [credential identity](integrations.md#credential-identity) and [#195](https://github.com/jarhu/crab-risk-scan/issues/195) before treating a status change as remediation.

## Exceptions

| Method and path | Body | Response | Permission |
|---|---|---|---|
| GET /projects/{key}/exceptions | | Exception items | viewer |
| PUT /projects/{key}/exceptions/{fingerprint} | `{status, reason, justification?, expires?, ticket?}` | Exception | maintainer session |
| DELETE /projects/{key}/exceptions/{fingerprint} | | 204 | maintainer session |
| GET /projects/{key}/exceptions/export | | Exceptions v2 file download | viewer |

Exception: `{fingerprint, status, justification, reason, reviewer, expires, ticket, created_at, updated_at}`. `status` is `accepted`, `false_positive` or `not_affected`. `not_affected` requires a CycloneDX VEX justification. `expires` is `YYYY-MM-DD`. The reviewer is the signed-in user.

PUT answers 422 `exceptions do not apply to credential findings without a credential identity` when stored findings of the project carry the fingerprint and none of them has a credential identity (each such finding item has `exception_eligible: false`). One keyed occurrence in any scan of the project is enough, and a fingerprint that no stored finding carries is accepted. An exception stored earlier for such a fingerprint stays listed, exported and deletable. It suppresses only keyed occurrences: summary counts, dashboards and the findings list count the others as open.

## Jobs and workers

| Method and path | Body or query | Response | Permission |
|---|---|---|---|
| POST /projects/{key}/jobs | `{source: {type: "path", path} \| {type: "git", url, ref?}, options?: {engines?, sbom?, fail_on?, revision?, branch?}}` | 201 Job | maintainer session |
| GET /projects/{key}/jobs | `status?` | Job items, newest first | maintainer |
| GET /jobs | `status?`, `project?` | Job items | admin |
| GET /jobs/{id} | | Job plus `log` | viewer of the project |
| POST /jobs/{id}/cancel | | Job | maintainer of the project |
| POST /workers/claim | `{worker, capabilities: {git: bool}}` | 200 `{job, lease_seconds, lease_protocol}` or 204 | `worker` token |
| POST /jobs/{id}/heartbeat | `{worker?, attempt?}` | `{lease_seconds, cancelled}` | `worker` token holding the lease |
| POST /jobs/{id}/complete | `{report, sbom?, log?, worker?, attempt?}` | `{scan_id}` | `worker` token holding the lease |
| POST /jobs/{id}/fail | `{error, log?, worker?, attempt?}` | `{id, status}` | `worker` token holding the lease |
| GET /workers | | `{name, last_seen_at, current_job, active, capabilities}` items | admin |

For path jobs only, `options.revision` and `options.branch` label the snapshot supplied by the caller. Neither label verifies checkout contents. Both accept up to 256 ASCII letters, digits, underscores, dots or hyphens, beginning with a letter, digit or underscore. Branches may also contain slashes after the first character.

Job: `{id, project, status: "queued"|"running"|"succeeded"|"failed"|"cancelled", source, options, worker, attempts, created_at, started_at, finished_at, scan_id, error, schedule_id}`. A claim with `lease_protocol: 2` supplies the generation in `job.attempts`. Send it as `attempt` on heartbeat, failure and completion requests. The heartbeat is also the worker's cancellation poll: for a cancelled job it answers `cancelled: true` to the holder of the cancelled attempt, and 409 `job lease is not held by this worker` to any other caller, such as a worker whose lease ran out before the job was reassigned. Complete and fail requests from the lease holder for a cancelled job answer 409 `job was cancelled`. A duplicate completion for the same generation returns the stored scan ID. Legacy clients can finish an initial lease. Reassigned jobs require a generation. Claimed jobs also carry the project's `repository_url`. `options.engines` is `auto`, `all`, `none` or a comma-separated list of engine names from the [engine registry](integrations.md); anything else answers 422. An unknown name lists the valid names in the 422 detail; `auto`, `all` or `none` combined with names is also rejected. `osv` is accepted for `osv-scanner`. Jobs reject `trivy-image` with 422, because they take no image reference. The stored and returned value is normalized: aliases resolved and duplicates removed, in input order (`trivy,osv,osv` becomes `trivy,osv-scanner`). Source URLs and paths must be valid Unicode. Path sources must be absolute, not UNC or device paths, and inside `CRAB_SCAN_ROOTS`. Non-admin callers must also stay inside the project's `scan_path`; without one, their path sources answer 422. Git URLs must be http or https without credentials, and their host must be listed in `CRAB_GIT_HOSTS` (otherwise 422). A project holds at most 100 queued jobs. The server authorizes an upload before reading its body. A complete call with an invalid report, including one that contains a lone surrogate escape, fails the job and answers 422. Logs keep the last 64 KiB; in a complete call, lone surrogates in `log` are stored as `?`. Any `worker` token can claim any project's job.

## Schedules

| Method and path | Body | Response | Permission |
|---|---|---|---|
| GET /projects/{key}/schedules | | Schedule items | maintainer |
| POST /projects/{key}/schedules | `{cron, source, options?, enabled?}` | 201 Schedule | maintainer session |
| PATCH /schedules/{id} | any of `{cron, source, options, enabled}` | Schedule | maintainer session |
| DELETE /schedules/{id} | | 204 | maintainer session |

Schedule: `{id, project, cron, source, options, enabled, next_run_at, last_run_at, last_job_id, skipped_runs, last_skipped_at, created_at}`. A due run that finds the project's 100 queued jobs creates no job: it increments `skipped_runs` and sets `last_skipped_at`. Cron expressions have five fields evaluated in UTC. Disabled schedules have a null `next_run_at`. Sources follow the job rules for the caller who set them, and are checked again at every run. A PATCH whose `source` equals the stored one (ignoring an empty git `ref`) leaves it unchanged: it is not re-validated and keeps its owner's scope. A changed source is validated under the caller's role, and the caller becomes its owner, so an administrator who wants the wider scope changes the source or re-creates the schedule. Options follow the job rules and are also checked again at every run; a stored schedule whose options no longer pass records a failed job with `schedule options rejected: ...`. A project holds at most 50 schedules.

## Dashboards

| Method and path | Query | Response | Permission |
|---|---|---|---|
| GET /dashboard | `days` (1-365, default 30) | Organization dashboard | visible projects |
| GET /projects/{key}/dashboard | `days` | Project dashboard | viewer |

Dashboards show each project's **posture scan** rather than its newest scan, so a job that ran fewer engines, or whose engines failed, does not replace the project's figures. A new scan replaces the posture scan when:

- it is on the project's `default_branch`, has no branch, or the project has no default branch; and
- it evaluated every producer the posture scan evaluated. A producer counts as evaluated when the scan's built-in rules ran without a `crab` error or a missing parser (`crab`), or when its `origin: "engine"` import is `complete` or `partial` (engines in the CRAB registry only; report and manifest imports and `trivy-image` never count). A producer the new scan skipped as `not_applicable` or `no_packages` still counts when the scan read at least one file of the same target, repository and scan root. A scan of zero files evaluates nothing.

A project's first scan always becomes its posture scan, and so does the first eligible scan after the posture scan left the default branch. Equal coverage is enough, so a full scan always replaces an earlier full scan. The decision is made once, when the scan is stored, and kept: changing `default_branch` affects later scans only. Maintainers can choose another posture scan with `PUT /projects/{key}/posture`, for example after an engine was removed from the runner image for good. Coverage is taken from the stored report as uploaded, so anyone who may upload to a project can set a broad posture baseline, for example a report that claims every engine completed; later scans that evaluate less then do not replace it until a maintainer chooses another posture scan.

Organization dashboard: `{projects, scans, counts, categories, policy: {passed, failed, incomplete}, projects_summary: [{key, name, latest_scan, posture_scan}], trend: [{date, counts}], top_rules: [{producer, rule, count}], top_packages: [{name, version, purl, count}]}`. Counts, categories, policy states and the top ten lists cover each visible project's posture scan with current exceptions. `trend` has one entry per day; each day sums the posture scan of every project up to that day.

Project dashboard: `{project, latest_scan, posture_scan, posture_gap, scans, counts, categories, policy, trend, top_rules, top_packages, recent_scans}` with up to ten recent ScanSummary items. `posture_gap` is null when the two scans are the same. Otherwise it is `{reasons, missing_producers}`: `reasons` holds `branch` when the latest scan is off the default branch and `missing_producers` when it did not evaluate the producers listed in `missing_producers`; it can be empty when the posture scan was chosen by a maintainer or the default branch changed since.

[Server deployment](server.md) · [WebUI](webui.md) · [CI runner](ci.md) · [Report schema](reporting.md)

### Remediation deadlines

`GET /projects/{key}/remediation-policy` returns the opt-in severity windows in days. A signed-in project maintainer can replace them with `PUT` and JSON `{"windows":{"critical":7,"high":30}}`. An empty map disables SLA calculation. Values must be integers from 1 to 3650.

`GET /projects/{key}/remediation` returns paginated open and unverified history entries with last-observed owners and remediation age, due time, state and overdue flag. Filter by `owner` (case-insensitive, or `none`) and `state`. Counts for insufficient history and unowned entries apply to the owner selection before state filtering. Pending history and unstable fingerprints do not receive a deadline. Current severity and configured window apply retrospectively; verified recurrence restarts the clock, while incomplete scans and risk acceptance do not. Active reviews suppress overdue classification until the start of the expiration date (00:00 UTC, exclusive). Owners are taken from the last observed scan. No data crosses project boundaries.

# CRAB architecture

CRAB processes one local repository snapshot per scan. The same core serves three interfaces: the `scan` command, the `ci` runner and the self-hosted server with its workers. The core uses only the Python standard library. It never depends on the WebUI, an external API or a database.

```mermaid
flowchart TD
  S["Repository snapshot"] --> P["Pinch built-in rules"]
  S --> E["Pinned engines in restricted subprocesses"]
  R["Saved reports and run manifests"] --> A
  E --> A["Native JSON and SARIF adapters"]
  S --> Y["Syft catalogers"]
  P --> O["Normalized observations"]
  A --> O
  O --> G["Correlation groups"]
  Y --> B["CycloneDX inventory"]
  B --> J["Package links and license policy"]
  O --> J
  O --> X["EPSS and KEV enrichment"]
  O --> C["Comparison with a base report"]
  O --> T["Policy: rules, exceptions, gates"]
  G --> RPT["Schema 3 report"]
  J --> RPT
  X --> RPT
  C --> RPT
  T --> RPT
  RPT --> OUT["JSON, SARIF, Markdown, HTML, CSV, DOCX, Code Quality, VEX"]
```

## Execution modes

| Mode | Entry point | Output |
|---|---|---|
| CLI | `crab-risk-scan scan DIRECTORY` | Report files or stdout, exit status from the policy |
| Runner | `crab-risk-scan ci DIRECTORY` | Artifact folder, CI summary and annotations, optional upload to a server |
| Server | `crab-risk-scan serve` and `crab-risk-scan worker` | REST API, WebUI, scan history, triage, jobs, schedules and dashboards |

Workers run the `scan` command in a subprocess, so every mode produces the same report for the same inputs.

## Discovery and execution

Built-in checks read regular UTF-8 files of up to 1 MiB and skip symlinks and common generated directories. Missing optional parsers and unparseable files count as coverage errors.

`--engines auto` runs each installed engine whose file types are present and records the others as skipped. `--engines all` treats a missing engine as a failure. Engines are found through `--engine-path`, then `CRAB_ENGINE_DIR`, then absolute `PATH` entries. An executable inside the scanned directory, or inside an OCI layout directory given to `--image-archive`, is always rejected. Each engine runs with a restricted environment, a private working directory and home, closed standard input, a timeout and, on POSIX, resource limits. Engines write their reports to a private directory outside the target. Offline flags are the default. `crab-risk-scan db update` is the only command that fetches vulnerability databases. Containers add network isolation.

`crab-risk-scan engines install` downloads the versions pinned in `crab_risk_scan/engines.lock.json` and verifies each SHA-256 digest before use. Saved reports enter through the same adapters as engine output. They are bounded at 16 MiB each, and inventories at 32 MiB.

## Image archives

[`image_archive.py`](../crab_risk_scan/image_archive.py) reads image exports without a daemon, registry or container runtime, using only the standard library:

| Input | Typical producer |
|---|---|
| OCI layout directory | `docker buildx build --output type=oci,tar=false`, `skopeo copy … oci:DIR` |
| OCI layout tar | `docker buildx build --output type=oci`, `skopeo copy … oci-archive:FILE` |
| `docker save` tar of Docker 25 and later | An OCI layout plus `manifest.json` |
| Legacy `docker save` or `podman save` tar | `manifest.json`, `<id>.json` configurations and `<id>/layer.tar` layers |

A root filesystem export (`docker export`) has no configuration or layers and is not an image archive. Compressed outer archives, registry URLs and foreign layers are unsupported.

`open_archive(path, platform=, ref=)` reads metadata only, in this order: the path itself (UNC and device paths are rejected before any file access; links and reparse points are not followed), every outer tar header (names, member types, PAX and GNU extensions, duplicates, the end marker and its zero padding), then `oci-layout`, the index and nested indexes, and finally the selected manifest and configuration, each checked against its descriptor's digest and size. In a directory only `oci-layout`, `index.json` and `blobs/sha256/<hex>` are opened, without following links. The OCI index is authoritative. A `manifest.json` written next to it may only repeat it: an entry that names other layers for the selected configuration makes the archive invalid. Siblings that a pulled multi-platform image lists without blobs are recorded as `missing`, attestation manifests as `attestation`; neither is an error unless selected.

Selection: one image is analyzed per run. `--image-platform OS/ARCH[/VARIANT]` and `--image-ref NAME|sha256:DIGEST` narrow the candidates (names come from `RepoTags` and index annotations, digests are manifest, index or legacy configuration digests). Several remaining candidates give `image_selection_ambiguous`, none `image_selection_unmatched`; the report lists up to 64 candidates with their digest, platform and disposition, never their names. The image digest is the manifest digest, or the configuration digest for legacy exports that have no manifest; the same image exported as an OCI directory, OCI tar or Docker 25 archive therefore keeps one identity and its exceptions.

Layers are read only by `ImageArchive.export(DIR)`, which writes a single-image OCI layout to a private directory: each layer is copied once while its stored digest is computed, then decompressed (gzip, multi-member allowed; zstd is unsupported and gives `image_layer_unsupported`) and parsed with the same validated tar reader, and its DiffID is compared with the configuration. Layer member names must be relative without `..`, unique and below directories; hard links must name an earlier file; symbolic links, devices and whiteouts are kept as inert data. A failed export removes the copy, so Trivy and Syft only ever read a verified image. Later layer consumers iterate `VerifiedImage.layer_entries(i)` over that copy and get bounded `read(limit)` access to each member.

| Limit (`Limits`) | Default | Reason when exceeded |
|---|---|---|
| Outer members, JSON document size, all JSON documents | 8192, 1 MiB, 64 MiB | `image_archive_limit` |
| Descriptors, index nesting, PAX or GNU extension size | 1024, 4, 64 KiB | `image_archive_limit` |
| Layers, stored layer bytes, uncompressed bytes per layer and in total, layer entries | 256, 64 GiB, 32 GiB, 64 GiB, 1,000,000 | `image_archive_limit` |
| Export time | `--engine-timeout` | `image_archive_limit` |
| Member name length | 4096 | `image_archive_invalid` |

Other reasons: `image_archive_unreadable`, `image_archive_invalid`, `image_archive_unsupported`, `image_digest_mismatch`, `image_selection_ambiguous`, `image_selection_unmatched`, `image_layer_unsupported`, `image_export_failed`.

## Observations, groups and inventory

| Entity | Identity and purpose |
|---|---|
| Import | Ordinal, producer, origin (engine, report or manifest), version, rule pack and status. Skipped and failed entries carry a reason. |
| Observation | Producer, rule or advisory, category, kind, normalized and original severity, location and a line-independent fingerprint. Optional evidence includes CWE, CVSS, fixed version, risk type, EPSS, KEV, package, image digest and help URI. |
| Group | Observation fingerprints, revision, mapping version and highest severity |
| Component | A CycloneDX component with licenses, direct-dependency status and linked observations |

Source fingerprints hash the producer, rule, path, the whitespace-normalized content of the flagged lines, an occurrence index and a stable identity. Inserting unrelated lines therefore keeps fingerprints and their exceptions. Credential exceptions require readable source and a project-specific key. CRAB uses HMAC-SHA256 over the exact flagged lines. A changed credential or rotated key requires a new review. Findings without this evidence remain open. Dependency fingerprints use the package, advisory, manifest and image scope. Report-supplied paths are checked lexically and never resolved, so a UNC path in an imported report cannot make the host contact another machine.

Exact duplicates within a producer share an observation. Rule equivalence maps connect findings from different producers only when they describe the same file and complete byte extent. Dependency grouping requires the same canonical package URL, installed version and artifact scope. Equal advisory IDs and OSV aliases connect transitively within that scope. Image findings carry a validated sha256 digest and never become checkout annotations.

## Policy and reporting

Policy evaluation runs in this order: rule profile (disabled rules, severity overrides), license findings from the inventory, exceptions, comparison with a base report, then gates. Gates cover the severity threshold, secrets, malicious packages, KEV, EPSS, licenses, per-severity counts and new findings only. Exceptions carry a status (accepted, false positive or not affected with a VEX justification), a reviewer, a reason, an optional ticket and an optional expiry. Expired exceptions stop suppressing. Unmatched exceptions are reported as stale.

Exit status 2 takes precedence when coverage is incomplete. Exit status 1 means the policy failed, and 0 means it passed within the measured coverage. Renderers turn one schema 3 report into every export format. See [reporting](reporting.md).

## Server

The server is an optional extra built on FastAPI and SQLAlchemy, with SQLite by default and PostgreSQL optional. It stores uploaded and worker-produced reports, findings, exceptions, jobs, schedules, users, memberships and API tokens. Administrators manage everything. Project maintainers triage, upload, run jobs and manage schedules, and viewers read. Workers lease jobs, send heartbeats and are requeued when a lease expires. A cron scheduler enqueues due scans with a compare-and-set, so several API instances never duplicate a run. See [server](server.md) and [API](api.md).

[Roadmap](roadmap.md) · [Integrations](integrations.md) · [Reporting](reporting.md) · [CI](ci.md) · [Server](server.md) · [WebUI](webui.md) · [Language coverage](coverage.md) · [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

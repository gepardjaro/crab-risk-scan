# Detection rules

## Docker and Compose

These are review findings, not proof of exploitation or of a deployed container's privileges. Look up both `producer` and `rule`: a source declaration, a Checkov observation and an immutable image configuration are different evidence.

| Producer / rule | Input | Severity | What triggers it |
|---|---|---|---|
| `crab/CRAB-CTR-001` | Dockerfile | medium | The final stage explicitly selects root (including UID 0, with or without a group). Root in an earlier build stage alone is not a finding. Without a resolvable final `USER`, CRAB does not infer a base image's user. |
| `crab/CRAB-COMPOSE-001` | Compose service | high | Explicit `privileged: true`. Remove privileged mode if it is not required. |
| `crab/CRAB-COMPOSE-002` | Compose service | high | A short or long mount exposes the Docker socket. Read-only mounting does not disable API calls through a socket. Remove direct access. |
| `crab/CRAB-COMPOSE-003` | Compose service | high | A namespace setting explicitly selects `host`. Use a private namespace unless host sharing is required. |
| `crab/CRAB-COMPOSE-004` | Compose service | high | `cap_add` explicitly includes `ALL` or a selected high-risk Linux capability. Remove the addition or narrow it to the capability actually required. This is not a review of the engine's default capability set. |
| `crab/CRAB-IMG-001` | Built image | medium | Verified Linux image configuration specifies root/UID 0 or leaves `User` empty (Linux default). A non-zero numeric UID is not root, even if its group is 0. No deployment-time `--user` override is assumed. |

For `CRAB-COMPOSE-003`, the scoped keys are `network_mode`, `pid`, `ipc`, `uts`, `cgroup` and
`userns_mode`. For `CRAB-COMPOSE-004`, the selected names are `ALL`, `BPF`, `CHECKPOINT_RESTORE`,
`DAC_OVERRIDE`, `DAC_READ_SEARCH`, `MKNOD`, `NET_ADMIN`, `NET_RAW`, `PERFMON`, `SYS_ADMIN`,
`SYS_BOOT`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `SYS_TIME` and `SYSLOG`, including their `CAP_`
spellings. Named volumes backed by driver options or external storage need separate inspection.

**Dockerfiles.** The [native check](../crab_risk_scan/rules.py) and [engine selection](../crab_risk_scan/engines.py) recognize `Dockerfile`, `Dockerfile.*` and `*.Dockerfile`. Checkov runs its [pinned 3.2.495 Dockerfile catalog](https://github.com/bridgecrewio/checkov/tree/3.2.495/checkov/dockerfile/checks), not a CRAB-authored equivalent of each native rule. `checkov/CKV_DOCKER_8` checks the last literal `USER root`; `checkov/CKV_DOCKER_3` checks for the presence of a `USER`. Neither establishes a built image's effective user. An overlapping native and Checkov result retains both producer/rule IDs and fingerprints; do not treat them as independent affected containers. Other upstream checks include `CKV_DOCKER_1` (SSH port), `CKV_DOCKER_2` (health check) and `CKV_DOCKER_7` (latest base tag). See the [live pinned-engine cases](../tests/test_live_infrastructure.py).

**Compose.** Install `crab-risk-scan[compose]` before going offline. The [service checks](../crab_risk_scan/compose.py) report the service in `resource` and the declaration in `path`/`line`. A socket path in a comment or a command is not a mount. Only declarations are inspected: CRAB does not load `.env`, execute Compose, or merge deployment files. Unresolved security fields, unsupported overrides and a missing parser make coverage partial. See the [matched fixtures](../tests/test_compose.py) for supported forms and capabilities. There is no upstream equivalence mapping for these rules.

**Image archives.** `--image-archive FILE` selects [configuration inspection](../crab_risk_scan/image_config.py), independent of Trivy's `--image REF` package scan. Supply an uncompressed, single-manifest OCI layout tar, not a legacy Docker save tar or multi-platform index. CRAB verifies the manifest and config descriptors and reports the manifest `image_digest`; it does not read layer contents to resolve account names, validate the filesystem, pull a base, or contact a daemon. Named accounts other than `root`, unsupported platforms and ambiguous or invalid archives are not clean results. See the [archive cases](../tests/test_image_config.py) and [offline scan/CI gate tests](../tests/test_container_scan.py).

When a container check changes, update its row, evidence boundary and linked fixture here and the scope in [coverage](coverage.md).

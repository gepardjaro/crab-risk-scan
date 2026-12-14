"""Read untrusted scanner JSON. Only explicitly selected fields leave an adapter."""
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .evidence import (CATEGORIES, LEVELS, array, cwe_id, cwe_list, fingerprint, flow_path, http_uri, mapping,
                       number, package_url, positive_integer, relative_path, token)

from .image_provenance import evidence as layer_evidence

SECRET_CWE = ["CWE-798"]
# Gitleaks rule IDs rated critical: private keys and cloud or provider credentials.
CRITICAL_SECRETS = {"private-key", "pkcs12-file", "npm-access-token", "pypi-upload-token",
                    "rubygems-api-token", "nuget-api-key", "dockerhub-pat", "jfrog-api-key",
                    "jfrog-identity-token", "openshift-user-token", "kubernetes-secret-yaml"}
CRITICAL_SECRET_PREFIXES = ("aws-", "azure-", "gcp-", "alibaba-", "digitalocean-", "linode-", "scalingo-",
                            "cloudflare-", "heroku-", "flyio-", "github-", "gitlab-", "bitbucket-",
                            "hashicorp-", "vault-", "doppler-")
MEDIUM_SECRETS = {"generic-api-key"}
MALICIOUS_MESSAGE = "Remove this package. It is listed as malicious."
BROWSER_REMEDIATION = {
    "crab-dom-html": "Render plain text with textContent, or sanitize the final HTML value.",
    "crab-react-html": "Use React text interpolation, or sanitize the final raw HTML value.",
    "crab-dom-srcdoc": "Avoid populating srcdoc from dynamic HTML or sanitize the complete document.",
    "crab-dom-event-attribute": "Register a fixed event listener and pass the dynamic value as data.",
    "crab-browser-html-flow": "Render the input as text or sanitize the final HTML before insertion.",
    "crab-browser-url-flow": "Allowlist schemes for whole URLs. Encode individual values in a fixed URL query.",
    "crab-angular-html-trust": "Remove the trust override and bind through Angular's HTML sanitizer.",
    "crab-lit-raw-html": "Use ordinary Lit text interpolation for dynamic values.",
}
SARIF_RESULT_LIMIT = 100_000


@dataclass
class ImportResult:
    findings: list = field(default_factory=list)
    version: str | None = None
    partial: bool = False
    targets: int | None = None
    frameworks: dict | None = None
    partial_reason: str | None = None
    unevaluated_manifests: list = field(default_factory=list)


def secret_severity(rule):
    if rule in CRITICAL_SECRETS or rule.startswith(CRITICAL_SECRET_PREFIXES):
        return "critical"
    return "medium" if rule in MEDIUM_SECRETS else "high"


def normalize_level(original):
    normalized = {"error": "high", "warning": "medium", "moderate": "medium", "note": "info",
                  "information": "info", "style": "info"}.get(original.lower(), original.lower())
    return normalized if normalized in LEVELS else "unknown"


def source(producer, module, rule, path, start, end, severity, *, columns=None, identity=None):
    """A source-location finding. Fingerprints are assigned per input batch by the collector."""
    rule, original = token(rule), token(severity)
    result = {"producer": producer, "module": module, "category": CATEGORIES[module], "kind": "vulnerability",
              "rule": rule, "path": path, "line": None, "original_severity": original,
              "severity": normalize_level(original),
              "message": f"Review {producer} rule {rule} at the reported location."}
    if start is not None:
        start, end = positive_integer(start), positive_integer(end)
        if end < start:
            raise ValueError("invalid span")
        result.update(line=start, end_line=end)
        if columns:
            left, right = map(positive_integer, columns)
            if start == end and right < left:
                raise ValueError("invalid columns")
            result.update(column=left, end_column=right)
    if identity is not None:
        result["_identity"] = identity
    return result


def bandit(doc, root):
    result = ImportResult(partial=bool(array(doc["errors"])))
    for row in array(doc["results"]):
        line = positive_integer(row["line_number"])
        span = array(row.get("line_range", []))
        end = max(map(positive_integer, span), default=line)
        hit = source("bandit", "Claws", row["test_id"], relative_path(row["filename"], root),
                     line, end, row["issue_severity"])
        hit["confidence"] = token(row["issue_confidence"])
        # Bandit AST offsets count bytes. Do not export them as SARIF character columns.
        if "col_offset" in row:
            col = row["col_offset"]
            if type(col) is not int or col < 0:
                raise ValueError("invalid offset")
            hit["byte_offset"] = col
            if type(row.get("end_col_offset")) is int and row["end_col_offset"] >= 0:
                hit["end_byte_offset"] = row["end_col_offset"]
        issue_cwe = row.get("issue_cwe")
        if isinstance(issue_cwe, dict) and cwe_id(issue_cwe.get("id")):
            hit["cwe"] = [cwe_id(issue_cwe["id"])]
        if http_uri(row.get("more_info")):
            hit["help_uri"] = row["more_info"]
        result.findings.append(hit)
    return result


def first_reference(metadata):
    for key in ("references", "source", "shortlink"):
        values = metadata.get(key)
        for value in values if isinstance(values, list) else [values]:
            if http_uri(value):
                return value
    return None


def _opengrep_steps(nodes):
    for node in array(nodes):
        kind = mapping(node)["kind"]
        children = array(node["children"])
        # A returned source flows out to the call site; arguments flow into the callee.
        if kind == "source_in_call":
            yield from _opengrep_steps(children)
        elif kind not in ("through_call", "sink_in_call"):
            if children or kind not in ("source", "sink", "through", "parameter", "return"):
                raise ValueError("unsupported trace step")
        yield kind, mapping(node["location"])
        if kind in ("sink_in_call", "through_call"):
            yield from _opengrep_steps(children)


def _opengrep_flow(trace, root):
    flow = []
    previous = None
    for kind, location in _opengrep_steps(trace):
        if (kind == "source") != (not flow) or previous == "sink":
            raise ValueError("invalid trace endpoints")
        flow.append({"path": flow_path(location["path"], root),
                     "line": positive_integer(mapping(location["start"])["line"])})
        previous = kind
    if previous != "sink":
        raise ValueError("missing trace sink")
    return flow


def opengrep(doc, root):
    errors = array(doc["errors"])
    result = ImportResult(version=token(doc["version"]), partial=bool(errors))
    skipped = array(mapping(doc.get("paths", {})).get("skipped", []))
    if skipped:
        from .engines import rule_pack_suffixes
        suffixes = rule_pack_suffixes()
        for row in skipped:
            path = Path(mapping(row)["path"])
            if path.suffix.lower() in suffixes or path.name in suffixes:
                result.partial = True
                result.partial_reason = "opengrep_skipped_target"
                break
    # Only export the known diagnostic from the bundled interfile rules. Producer
    # messages can contain arbitrary repository text, even in a saved report.
    for error in errors:
        if not isinstance(error, dict) or error.get("type") != "SemgrepWarning":
            continue
        message = error.get("message")
        match = isinstance(message, str) and re.match(
            r"^SemgrepWarning:\s+rule (crab-python-request-(?:sql|url|path)): "
            r"the interfile search stopped at depth [0-9]+ with calls beyond it,", message)
        if match:
            result.partial_reason = "interfile_depth_limit." + match[1]
            break
    for row in array(doc["results"]):
        start, end = row["start"], row["end"]
        hit = source("opengrep", "Claws", row["check_id"], relative_path(row["path"], root),
                     start["line"], end["line"], row["extra"]["severity"],
                     columns=(start["col"], end["col"]))
        if hit["rule"].rsplit(".", 1)[-1].startswith("crab-"):
            hit["kind"] = "review"
        metadata = row["extra"].get("metadata") or {}
        if isinstance(metadata, dict):
            values = metadata.get("cwe")
            cwes = cwe_list(values if isinstance(values, list) else [values])
            if cwes:
                hit["cwe"] = cwes
            reference = first_reference(metadata)
            if reference:
                hit["help_uri"] = reference
        if "dataflow_trace" in row["extra"]:
            try:
                hit["data_flow"] = _opengrep_flow(row["extra"]["dataflow_trace"], root)
            except (KeyError, ValueError, RecursionError):
                # Keep the independent primary finding; never publish a truncated path.
                result.partial = True
        if hit["rule"] in BROWSER_REMEDIATION:
            hit["message"] = BROWSER_REMEDIATION[hit["rule"]]
            if hit["rule"] == "crab-browser-html-flow" and hit.get("data_flow"):
                hit["kind"] = "vulnerability"
        result.findings.append(hit)

    def span(hit):
        return hit["path"], hit["line"], hit.get("column"), hit.get("end_line"), hit.get("end_column")

    traced = {span(hit) for hit in result.findings
              if hit["rule"] == "crab-browser-html-flow" and hit["kind"] == "vulnerability"}
    result.findings = [hit for hit in result.findings
                       if hit["rule"] not in ("crab-dom-html", "crab-react-html") or span(hit) not in traced]
    return result


def gitleaks(doc, root, *, version=None):
    result = ImportResult()
    for row in array(doc):
        # Do not ingest Match, Secret, Fingerprint, commit messages or author metadata.
        rule = token(row["RuleID"])
        cols = None
        if row.get("StartColumn"):
            left = positive_integer(row["StartColumn"])
            right = positive_integer(row["EndColumn"])
            # Gitleaks v8.28.0 detect/location.go counts from the previous LF,
            # including that byte. The first line has no preceding LF.
            if version == "8.28.0":
                shift_start = positive_integer(row["StartLine"]) > 1 and left > 1
                if shift_start:
                    left -= 1
                if right > 1 and (shift_start or row["EndLine"] != row["StartLine"]):
                    right -= 1
            cols = (left, right + 1)  # CRAB uses an exclusive end.
        hit = source("gitleaks", "Sniffer", rule, relative_path(row["File"], root),
                     row["StartLine"], row["EndLine"], "unknown", columns=cols)
        hit.update(severity=secret_severity(rule), cwe=list(SECRET_CWE),
                   message="Review the credential detector match and rotate any exposed credential.")
        result.findings.append(hit)
    return result


DOCKERFILE_INSTRUCTIONS = {"", "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK",
                           "LABEL", "MAINTAINER", "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR"}


@dataclass
class _FrameworkEvidence:
    evaluated: bool = False
    failed: int = 0
    skipped: bool = False
    empty: bool = False
    parsing_errors: bool = False

    def row(self, framework):
        row = {"framework": framework}
        if self.evaluated:
            row["findings"] = self.failed
        if self.parsing_errors:
            return dict(row, status="partial", reason="parsing_errors")
        if self.skipped or self.empty:
            return dict(row, status="partial" if self.evaluated else "skipped",
                        reason="checks_skipped" if self.skipped else "no_checks")
        return dict(row, status="complete")


def _checkov_count(summary, key, records=None):
    """Quiet reports omit pass/skip/error details but still include their summary counts."""
    size = len(records) if records is not None else 0
    count = summary.get(key, size)
    if type(count) is not int or count < 0 or (records is not None and count != size):
        raise ValueError("invalid Checkov summary")
    return count


def _checkov_details(checks, key):
    if key not in checks:
        return None
    rows = array(checks[key])
    for row in rows:
        token(mapping(row)["check_id"])
    return rows


def checkov(doc, root):
    result = ImportResult(frameworks={})
    if isinstance(doc, dict) and "results" not in doc and "check_type" not in doc:
        # With no framework results Checkov emits an unattributed summary instead of a block.
        if not {"passed", "failed", "skipped", "parsing_errors"} <= doc.keys():
            raise ValueError("invalid Checkov summary")
        for key in ("passed", "failed", "skipped"):
            if _checkov_count(doc, key):
                raise ValueError("unexpected unattributed checks")
        result.partial = _checkov_count(doc, "parsing_errors") > 0
        return result
    for block in doc if isinstance(doc, list) else [doc]:
        checks = mapping(block["results"])
        summary = mapping(block.get("summary", {}))
        framework = block["check_type"]
        if not isinstance(framework, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_]{0,63}", framework):
            raise ValueError("invalid Checkov framework")
        failed = array(checks["failed_checks"])
        _checkov_count(summary, "failed", failed)
        passed = _checkov_count(summary, "passed", _checkov_details(checks, "passed_checks"))
        skipped = _checkov_count(summary, "skipped", _checkov_details(checks, "skipped_checks"))
        errors = array(checks["parsing_errors"]) if "parsing_errors" in checks else None
        parsing_errors = _checkov_count(summary, "parsing_errors", errors)
        evidence = result.frameworks.setdefault(framework, _FrameworkEvidence())
        evidence.evaluated |= bool(failed or passed)
        evidence.failed += len(failed)
        evidence.skipped |= bool(skipped)
        evidence.empty |= not (failed or passed or skipped or parsing_errors)
        evidence.parsing_errors |= bool(parsing_errors)
        result.partial |= bool(parsing_errors)
        for row in failed:
            path = checkov_path(row, root)
            start, end = array(row["file_line_range"])
            if start == 0 and type(start) is int and type(end) is int and end >= 0:
                # File-level checks (e.g. a workflow without `permissions`) report [0, n]: no line.
                start = end = None
            if framework == "secrets":
                # Checkov names a secret finding by the SHA-1 of the secret value. That hash would let
                # report readers verify guesses, so the resource is dropped like Gitleaks secrets.
                hit = source("checkov", "Sniffer", row["check_id"], path, start, end,
                             row.get("severity") or "unknown")
                hit.update(framework=framework, cwe=list(SECRET_CWE),
                           message="Review the credential detector match and rotate any exposed credential.")
                if not row.get("severity"):
                    hit["severity"] = "high"
                result.findings.append(hit)
                continue
            resource = row["resource"]
            if framework == "dockerfile":
                # Checkov uses '<file_path>.<instruction>' (empty instruction for file-wide
                # checks). Only echo the validated checkout path, never a report-supplied prefix.
                prefix, dot, instruction = resource.rpartition(".") if isinstance(resource, str) else ("", "", "")
                if not dot or prefix != row.get("file_path") or instruction not in DOCKERFILE_INSTRUCTIONS:
                    raise ValueError("invalid Dockerfile resource")
                resource = f"/{path}.{instruction}"
                if len(resource) > 512:  # path is already preserved separately
                    resource = f"Dockerfile.{instruction}"
            else:
                resource = checkov_resource(resource)
            hit = source("checkov", "Burrow", row["check_id"], path,
                         start, end, row.get("severity") or "unknown", identity=resource)
            hit.update(resource=resource, framework=framework)
            if http_uri(row.get("guideline")):
                hit["help_uri"] = row["guideline"]
            result.findings.append(hit)
    return result


def checkov_resource(value):
    """Resource names can come from target text, e.g. GitHub Actions `on(<workflow name>)`.
    Keep a fixed character set and length rather than rejecting the whole report."""
    if not isinstance(value, str) or not value:
        raise ValueError("invalid resource address")
    return re.sub(r"""[^\w.:/@+\[\]"'=() -]""", "_", value)[:512]


def checkov_path(row, root):
    # Graph checks on Windows report file_path relative to the file's own folder, so an
    # absolute file_abs_path inside the target wins. Reports from another host fall back.
    absolute = row.get("file_abs_path")
    if isinstance(absolute, str) and root is not None and Path(absolute).is_absolute():
        try:
            return relative_path(absolute, root)
        except ValueError:
            pass
    # file_path is relative to the scan root behind a virtual leading separator ("/" on
    # POSIX, "\" on Windows); repo_file_path depends on the producer's working directory.
    path = row.get("file_path") or row["repo_file_path"]
    if isinstance(path, str) and path[:1] in ("/", "\\"):
        path = path[1:]
    return relative_path(path)


def shellcheck(doc, root):
    result = ImportResult()
    for row in array(doc):
        code = positive_integer(row["code"])
        if code in {1009, 1072, 1073, 1089}:
            result.partial = True
        if code not in {2086, 2046, 2068, 2294}:
            continue
        hit = source("shellcheck", "Claws", f"SC{code}", relative_path(row["file"], root), row["line"],
                     row["endLine"], row["level"], columns=(row["column"], row["endColumn"]))
        hit["help_uri"] = f"https://www.shellcheck.net/wiki/SC{code}"
        result.findings.append(hit)
    return result


def psscriptanalyzer(doc, root):
    result = ImportResult()
    for row in array(doc):
        if row["Severity"] == "ParseError":
            result.partial = True
            continue
        extent = row["Extent"]
        hit = source("psscriptanalyzer", "Claws", row["RuleName"], relative_path(row["ScriptPath"], root),
                     extent["StartLineNumber"], extent["EndLineNumber"], row["Severity"],
                     columns=(extent["StartColumnNumber"], extent["EndColumnNumber"]))
        # Built-in rules are documented under their name without the PS prefix.
        match = re.fullmatch(r"PS([A-Za-z]{1,128})", hit["rule"])
        if match:
            hit["help_uri"] = ("https://learn.microsoft.com/powershell/utility-modules/psscriptanalyzer/rules/"
                               + match[1].lower())
        result.findings.append(hit)
    return result


def dependency(producer, advisory, name, version, ecosystem, target, location, level, digest=None):
    advisory, name, version, ecosystem, level = map(token, (advisory, name, version, ecosystem, level))
    key = [producer, ecosystem, target, location, advisory, name, version]
    if digest:
        key.append(digest)
    module = "Exoskeleton" if digest else "Shell"
    result = {"producer": producer, "module": module, "category": CATEGORIES[module], "kind": "vulnerability",
              "rule": advisory, "path": location, "line": None, "fingerprint": fingerprint(key),
              "original_severity": level, "severity": normalize_level(level),
              "package": {"ecosystem": ecosystem, "name": name, "version": version},
              "manifest": target, "message": "Review the installed dependency against this advisory.",
              "risk_type": "vulnerability"}
    if digest:
        result["image_digest"] = digest
    return result


def fixed_version(value):
    if not isinstance(value, str):
        return None
    first = value.split(",", 1)[0].strip()
    return first if re.fullmatch(r"[\w@.+:/~^!-]{1,256}", first, re.ASCII) else None


def trivy_fixed_version(value, installed, *, os_package=False):
    """Choose the nearest proven upgrade from unordered Trivy release lines."""
    if not isinstance(value, str) or not value or len(value) > 16384:
        return None
    # A single distro-specific value is still useful evidence. Never order
    # distro revisions lexically or guess the applicable branch of a mixed list.
    single = fixed_version(value) if "," not in value else None
    if os_package:
        # Distro revisions such as Alpine r9 -> r10 can resemble SemVer
        # prereleases while following different ordering rules.
        return single
    candidates = [v.strip() for v in value.split(",")]
    versions = [installed, *candidates]
    if any(not v or len(v) > 256 for v in versions):
        return None
    keys = [semver_key(v) for v in versions]
    if any(key is None for key in keys):
        # RubyGems can report a fourth numeric segment for a security release.
        if not all(re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", v) for v in versions):
            return single
        keys = [tuple(map(int, v.split("."))) + (0,) * (3 - v.count(".")) for v in versions]
    current = keys[0]
    upgrades = [(key[:2] != current[:2], key, version)
                for key, version in zip(keys[1:], candidates) if key > current]
    return min(upgrades)[2] if upgrades else None


def cvss_from_trivy(data):
    if not isinstance(data, dict):
        return None
    vendors = sorted((v for v in data if isinstance(v, str)), key=lambda v: (v != "nvd", v))
    for vendor in vendors:
        scores = data[vendor]
        if not isinstance(scores, dict):
            continue
        for version in ("V3", "V40", "V2"):
            try:
                score = number(scores.get(version + "Score"), 0, 10)
            except ValueError:
                continue
            vector = scores.get(version + "Vector")
            if not isinstance(vector, str) or not re.fullmatch(r"[A-Za-z0-9.:/_+()-]{1,256}", vector):
                vector = None
            source_name = vendor if re.fullmatch(r"[\w@.+:/~^!-]{1,256}", vendor, re.ASCII) else None
            return {"score": score, "vector": vector, "source": source_name}
    return None


def trivy(doc, root, *, image=False, archive=None):
    # `trivy fs` labels a Git working tree "repository"; the report content is the same.
    expected = {"container_image"} if image else {"filesystem", "repository"}
    if doc["SchemaVersion"] != 2 or doc["ArtifactType"] not in expected:
        raise ValueError("unsupported Trivy document")
    digest = None
    if archive is not None:
        # Only live scans of our private single-image export may use this identity.
        if doc["Metadata"]["ImageID"] != archive.config_digest:
            raise ValueError("unexpected archive image ID")
        digest = archive.digest
    elif image:
        # RepoDigests identify image manifests, unlike the local image configuration ID.
        digests = {s.rsplit("@", 1)[-1] for s in array(doc["Metadata"]["RepoDigests"])}
        if len(digests) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", next(iter(digests))):
            raise ValueError("missing or ambiguous manifest digest")
        digest = digests.pop()
    version = doc.get("Trivy", {}).get("Version")
    results = array(doc.get("Results", []))
    result = ImportResult(version=token(version) if version else None, targets=len(results))
    for group in results:
        if group["Class"] not in ({"os-pkgs", "lang-pkgs"} if image else {"lang-pkgs"}):
            raise ValueError("expected vulnerability-only report")
        target = None
        if archive is None and (not image or group["Class"] == "lang-pkgs"):
            target = relative_path(group["Target"], root)
        vulnerabilities = group.get("Vulnerabilities")
        for row in array([] if vulnerabilities is None else vulnerabilities):
            location = relative_path(row["PkgPath"], root) if row.get("PkgPath") and archive is None else target
            hit = dependency("trivy", row["VulnerabilityID"], row["PkgName"], row["InstalledVersion"],
                             group["Type"], target, location, row["Severity"], digest)
            hit["package"]["purl"] = purl_for(row.get("PkgIdentifier", {}).get("PURL"), hit["package"])
            if image:
                hit["image_layer"] = layer_evidence(archive, row.get("Layer"), group["Class"])
            fixed = trivy_fixed_version(row.get("FixedVersion"), row["InstalledVersion"],
                                        os_package=group["Class"] == "os-pkgs")
            if fixed:
                hit["fixed_version"] = fixed
            cwes = cwe_list(array(row.get("CweIDs") or []))
            if cwes:
                hit["cwe"] = cwes
            cvss = cvss_from_trivy(row.get("CVSS"))
            if cvss:
                hit["cvss"] = cvss
            if http_uri(row.get("PrimaryURL")):
                hit["help_uri"] = row["PrimaryURL"]
            result.findings.append(hit)
    return result


def purl_for(value, package):
    if value is None:
        return package_url(package["ecosystem"], package["name"], package["version"])
    if not isinstance(value, str) or not re.fullmatch(r"pkg:[a-z0-9.+-]+/[^\s\x00-\x1f]{1,1024}", value):
        raise ValueError("invalid package URL")
    return value


def semver_key(value):
    """SemVer precedence, excluding build metadata. Invalid versions have no usable ordering."""
    if not isinstance(value, str) or len(value) > 256:
        return None
    number = r"(0|[1-9][0-9]*)"
    identifier = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
    match = re.fullmatch(rf"{number}\.{number}\.{number}(?:-({identifier}))?(?:\+{identifier})?", value)
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    parts = []
    for part in prerelease.split(".") if prerelease else ():
        if part.isdigit() and len(part) > 1 and part[0] == "0":
            return None
        parts.append((0, int(part)) if part.isdigit() else (1, part))
    return int(major), int(minor), int(patch), prerelease is None, tuple(parts)


def osv_intervals(span):
    events = []
    for event in span.get("events") or []:
        if not isinstance(event, dict) or len(event) != 1:
            return []
        kind, value = next(iter(event.items()))
        key = (-1,) if kind == "introduced" and value == "0" else semver_key(value)
        if key is None or kind not in {"introduced", "fixed", "last_affected", "limit"}:
            return []
        events.append((key, kind, value))
    intervals = []
    start = None
    for key, kind, value in sorted(events):
        if kind == "introduced" and start is None:
            start = key
        elif kind != "introduced" and start is not None:
            intervals.append((start, key, kind, value))
            start = None
        else:
            return []
    if start is not None:
        intervals.append((start, None, None, None))
    return intervals


def osv_fixed(advisory, pkg):
    installed = semver_key(pkg["version"])
    if installed is None:
        return None
    intervals, affected_versions = [], set()
    for affected in advisory.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        target = affected.get("package") or {}
        if (not isinstance(target, dict) or target.get("name") != pkg["name"]
                or str(target.get("ecosystem", "")).lower() != str(pkg["ecosystem"]).lower()):
            continue
        affected_versions.update(semver_key(v) for v in affected.get("versions") or [])
        for span in affected.get("ranges") or []:
            if not isinstance(span, dict) or span.get("type") != "SEMVER":
                continue
            ranges = osv_intervals(span)
            if not ranges:
                return None
            intervals.extend(ranges)

    def affected_at(version, interval):
        start, end, kind, _ = interval
        return start <= version and (end is None or version < end or (kind == "last_affected" and version == end))

    matches = [item for item in intervals if affected_at(installed, item)]
    if not matches or any(kind != "fixed" for _, _, kind, _ in matches):
        return None
    _, candidate, _, value = max(matches, key=lambda item: item[1])
    if candidate in affected_versions or any(affected_at(candidate, item) for item in intervals):
        return None
    return fixed_version(value)


def osv(doc, root):
    groups = array(doc["results"])
    if groups and not any(group["source"]["type"] == "lockfile" for group in groups):
        raise ValueError("expected OSV lockfile")
    result = ImportResult()
    paths = set()
    manifests = set()
    for group in groups:
        kind = group["source"]["type"]
        # --all-packages can also emit clean SBOMs and other sources alongside lockfiles.
        if kind not in ("lockfile", "sbom", "git", "artifact", "os"):
            raise ValueError("expected OSV lockfile")
        path = relative_path(group["source"]["path"], root)
        if kind == "lockfile":
            manifests.add(path)
        for row in array(group["packages"]):
            pkg = mapping(row["package"])
            # OSV reattaches unscannable rows (e.g. unpinned requirements) with --all-packages.
            if kind == "lockfile" and all(isinstance(pkg.get(key), str) and pkg[key].strip()
                                          for key in ("name", "version", "ecosystem")):
                paths.add(path)
            for advisory in array(row.get("vulnerabilities", [])):
                if kind != "lockfile":
                    raise ValueError("expected OSV lockfile")
                specific = advisory.get("database_specific") or {}
                level = specific.get("severity") or "unknown"
                hit = dependency("osv", advisory["id"], pkg["name"], pkg["version"], pkg["ecosystem"],
                                 path, path, level)
                hit["package"]["purl"] = purl_for(pkg.get("purl"), hit["package"])
                hit["aliases"] = sorted({token(a) for a in array(advisory.get("aliases") or [])})
                if hit["rule"].startswith("MAL-"):
                    hit.update(risk_type="malicious", severity="critical", message=MALICIOUS_MESSAGE)
                cwes = cwe_list(array(specific.get("cwe_ids") or []))
                if cwes:
                    hit["cwe"] = cwes
                fixed = osv_fixed(advisory, pkg)
                if fixed:
                    hit["fixed_version"] = fixed
                result.findings.append(hit)
    result.unevaluated_manifests = sorted(manifests - paths)
    result.targets = len(paths)
    return result


# Generic SARIF 2.1.0 import.

SARIF_LEVELS = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
SECRET_TAGS = {"secret", "secrets", "credential", "credentials"}
IAC_TAGS = {"iac", "infrastructure-as-code", "terraform", "kubernetes", "cloudformation", "dockerfile", "helm",
            "arm", "bicep", "ansible"}
CWE_TAG = re.compile(r"(?:external/cwe/)?cwe-0*([1-9][0-9]{0,5})", re.I)


def sarif_producer(driver):
    name = driver.get("name")
    if isinstance(name, str):
        name = re.sub(r"[^a-z0-9._-]+", "-", name.strip().lower()).strip("-.")[:64]
        if name and name != "crab":
            return name
    return "sarif"


def sarif_version(driver):
    for key in ("version", "semanticVersion"):
        value = driver.get(key)
        if isinstance(value, str) and re.fullmatch(r"[\w@.+:/~^!-]{1,256}", value, re.ASCII):
            return value
    return None


def severity_score(properties):
    if not isinstance(properties, dict) or "security-severity" not in properties:
        return None
    try:
        return number(properties["security-severity"], 0, 10)
    except ValueError:
        return None


def tags_of(*sources):
    tags = []
    for item in sources:
        properties = item.get("properties") if isinstance(item, dict) else None
        values = properties.get("tags") if isinstance(properties, dict) else None
        tags.extend(t for t in values or [] if isinstance(t, str) and len(t) <= 256)
    return tags


def cwe_from_relationships(entries):
    found = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        target = entry.get("target", entry)
        component = target.get("toolComponent") if isinstance(target, dict) else None
        if not isinstance(component, dict) or str(component.get("name", "")).upper() != "CWE":
            continue
        cwe = cwe_id(target.get("id"))
        if cwe:
            found.append(cwe)
    return found


class SarifRun:
    def __init__(self, run, root):
        self.run = mapping(run)
        self.target = root
        tool = mapping(self.run["tool"])
        self.driver = mapping(tool["driver"])
        self.extensions = [e for e in tool.get("extensions") or [] if isinstance(e, dict)]
        self.rules = [r for r in self.driver.get("rules") or [] if isinstance(r, dict)]
        self.by_id = {}
        for component in [self.driver, *self.extensions]:
            for rule in component.get("rules") or []:
                if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                    self.by_id.setdefault(rule["id"], rule)
        self.bases = self.run.get("originalUriBaseIds") or {}
        self.artifacts = self.run.get("artifacts") or []

    def rule_for(self, result):
        reference = result.get("rule") if isinstance(result.get("rule"), dict) else {}
        index = result.get("ruleIndex", reference.get("index"))
        component = reference.get("toolComponent")
        rules = self.rules
        if isinstance(component, dict) and type(component.get("index")) is int:
            if not 0 <= component["index"] < len(self.extensions):
                raise ValueError("invalid tool component")
            rules = [r for r in self.extensions[component["index"]].get("rules") or [] if isinstance(r, dict)]
        descriptor = None
        if type(index) is int and index >= 0:
            if index >= len(rules):
                raise ValueError("invalid rule index")
            descriptor = rules[index]
        rule_id = result.get("ruleId") or reference.get("id") or (descriptor or {}).get("id")
        if descriptor is None and isinstance(rule_id, str):
            descriptor = self.by_id.get(rule_id) or self.by_id.get(rule_id.split("/", 1)[0])
        return rule_id, descriptor or {}

    def base_path(self, name, depth=0):
        base = self.bases.get(name) if isinstance(self.bases, dict) else None
        if depth > 8 or not isinstance(base, dict):
            return None
        uri = base.get("uri")
        if not isinstance(uri, str):
            return None
        parent = self.base_path(base["uriBaseId"], depth + 1) if base.get("uriBaseId") else None
        return self.join(parent, uri)

    def join(self, parent, uri):
        """Return an absolute file path or a PurePosix relative string, or None for foreign schemes."""
        if re.match(r"[A-Za-z]:[\\/]", uri):
            return Path(uri)
        parts = urlsplit(uri)
        if parts.scheme == "file":
            if parts.netloc not in ("", "localhost"):
                return None
            return Path(unquote(parts.path).removeprefix("/") if re.match(r"/[A-Za-z]:", parts.path)
                        else unquote(parts.path))
        if parts.scheme or parts.netloc:
            return None
        relative = unquote(parts.path)
        if relative.startswith("/"):
            return Path(relative)
        if parent is None:
            return relative
        if isinstance(parent, Path):
            return parent / relative
        return parent.rstrip("/") + "/" + relative if parent else relative

    def location(self, result):
        for location in result.get("locations") or []:
            physical = location.get("physicalLocation") if isinstance(location, dict) else None
            if isinstance(physical, dict):
                break
        else:
            return None, None
        artifact = physical.get("artifactLocation")
        if not isinstance(artifact, dict):
            return None, None
        if "uri" not in artifact and type(artifact.get("index")) is int:
            if not 0 <= artifact["index"] < len(self.artifacts):
                raise ValueError("invalid artifact index")
            artifact = (self.artifacts[artifact["index"]] or {}).get("location") or {}
        uri = artifact.get("uri")
        if not isinstance(uri, str) or not uri or len(uri) > 4096:
            return None, None
        parent = None
        if artifact.get("uriBaseId"):
            parent = self.base_path(artifact["uriBaseId"])
        path = self.join(parent, uri)
        if path is None:
            return None, None
        if isinstance(path, Path):
            if not path.is_absolute() or self.target is None:
                return None, None
            try:
                path = relative_path(str(path), self.target)
            except ValueError:
                return None, None
        path = relative_path(path.removeprefix("./"))
        region = physical.get("region") if isinstance(physical.get("region"), dict) else {}
        return path, region


def sarif(doc, root):
    if doc["version"] != "2.1.0":
        raise ValueError("unsupported SARIF version")
    runs = array(doc["runs"])
    result = ImportResult()
    versions = set()
    total = 0
    for raw in runs:
        run = SarifRun(raw, root)
        producer, version = sarif_producer(run.driver), sarif_version(run.driver)
        versions.add(version)
        for invocation in run.run.get("invocations") or []:
            if isinstance(invocation, dict) and invocation.get("executionSuccessful") is False:
                result.partial = True
        for item in array(run.run.get("results") or []):
            total += 1
            if total > SARIF_RESULT_LIMIT:
                raise ValueError("SARIF result limit")
            item = mapping(item)
            if item.get("kind", "fail") in {"pass", "notApplicable"}:
                continue
            rule_id, rule = run.rule_for(item)
            if not isinstance(rule_id, str) or not re.fullmatch(r"[\w@.+:/~^!-]{1,256}", rule_id, re.ASCII):
                result.partial = True
                continue
            path, region = run.location(item)
            if path is None:
                continue
            tags = {t.lower() for t in tags_of(item, rule)}
            module = "Sniffer" if tags & SECRET_TAGS else "Burrow" if tags & IAC_TAGS else "Claws"
            score = severity_score(item.get("properties"))
            if score is None:
                score = severity_score(rule.get("properties"))
            configuration = rule.get("defaultConfiguration")
            level = item.get("level")
            if level not in SARIF_LEVELS:
                level = configuration.get("level") if isinstance(configuration, dict) else None
            if level not in SARIF_LEVELS:
                level = "none" if item.get("kind", "fail") != "fail" else "warning"
            if score is not None:
                severity = ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4
                            else "low" if score > 0 else "info")
                original = format(score, "g")
            else:
                severity, original = SARIF_LEVELS[level], level
            start = region.get("startLine")
            if start is not None:
                end = region.get("endLine", start)
                columns = None
                if "startColumn" in region:
                    columns = (region["startColumn"], region.get("endColumn", region["startColumn"]))
                hit = source(producer, module, rule_id, path, start, end, original, columns=columns)
            else:
                hit = source(producer, module, rule_id, path, None, None, original)
            hit["severity"] = severity
            cwes = []
            for tag in tags_of(item, rule):
                match = CWE_TAG.fullmatch(tag)
                if match and "CWE-" + match[1] not in cwes:
                    cwes.append("CWE-" + match[1])
            for cwe in cwe_from_relationships(rule.get("relationships")) + cwe_from_relationships(item.get("taxa")):
                if cwe not in cwes:
                    cwes.append(cwe)
            if cwes:
                hit["cwe"] = cwes
            if http_uri(rule.get("helpUri")):
                hit["help_uri"] = rule["helpUri"]
            hit["producer_version"] = version
            result.findings.append(hit)
    if len(versions) == 1:
        result.version = versions.pop()
    return result


ADAPTERS = {"bandit": bandit, "opengrep": opengrep, "gitleaks": gitleaks, "checkov": checkov,
            "shellcheck": shellcheck, "psscriptanalyzer": psscriptanalyzer, "trivy": trivy,
            "trivy-image": lambda doc, root: trivy(doc, root, image=True), "osv": osv, "sarif": sarif}

"""Server domain logic: scan ingestion, triage overlay, jobs, schedules and dashboards.

Functions raise ApiError for client mistakes; the application maps it to `{"detail": ...}`.
"""
import copy
import hashlib
import ipaddress
import json
import os
import re
import zlib
from datetime import date, datetime, time, timedelta
from pathlib import Path
from urllib.parse import unquote_to_bytes, urlsplit

from sqlalchemy import and_, case, delete, func, not_, or_, select, update

from .. import engines as engine_registry
from ..evidence import CREDENTIAL_RULES, exception_eligible
from ..ownership import summarize as summarize_ownership
from ..validation import report_validator
from .cron import CronExpression
from .db import Finding, Job, LoginFailure, Project, ProjectException, Scan, Schedule, Worker, new_id, utcnow
from .safety import blocked_address, contained, host_allowed, resolve_contained, unc_or_device, valid_snapshot_label, within
from .security import digest

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CATEGORIES = ("sast", "secrets", "iac", "sca", "container")
LEVELS = SEVERITIES + ("none",)
EXCEPTION_STATUSES = ("accepted", "false_positive", "not_affected")
JUSTIFICATIONS = ("code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
                  "requires_environment", "protected_by_compiler", "protected_at_runtime",
                  "protected_at_perimeter", "protected_by_mitigating_control")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
ENGINES = re.compile(r"auto|all|none|[a-z][a-z-]{0,31}(,[a-z][a-z-]{0,31}){0,15}")
GIT_REF = re.compile(r"[A-Za-z0-9._/][A-Za-z0-9._/-]{0,199}")
WORKER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
LOG_LIMIT = 64 * 1024
ERROR_LIMIT = 2000
CHUNK = 500
MAX_SCHEDULES = 50
MAX_QUEUED_JOBS = 100
SCAN_ROOT_LIMIT = 1024
SCANNED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
UPLOAD_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
OWNERSHIP_STATES = ("matched", "shared", "unmatched", "no_path")


class ApiError(Exception):
    def __init__(self, status, detail, headers=None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.headers = headers


def iso(moment):
    return None if moment is None else moment.isoformat(timespec="seconds") + "Z"


def today():
    return utcnow().date().isoformat()


def pack(document):
    return zlib.compress(json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8"), 6)


def unpack(blob):
    return None if blob is None else json.loads(zlib.decompress(blob))


def document_size(document):
    return len(json.dumps(document, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def chunks(values):
    values = list(values)
    for start in range(0, len(values), CHUNK):
        yield values[start:start + CHUNK]


# Upload validation ----------------------------------------------------------------------------

def unicode_text(value):
    """True when UTF-8 can encode `value`; JSON escapes such as \\ud800 decode to lone surrogates it cannot."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def unicode_data(value):
    """True when every string and object key in the decoded JSON `value` passes `unicode_text`, so a
    \\ud800 escape anywhere in a request body is caught. Iterative, so deep nesting cannot overflow."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if not unicode_text(item):
                return False
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str) and not unicode_text(key):
                    return False
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)
    return True


def check_document_size(name, document, limit):
    """Reject documents over `limit` bytes or holding lone surrogates. `name` is a server literal, so the
    message never echoes input; the document is encoded once for both checks."""
    try:
        size = document_size(document)
    except UnicodeEncodeError:
        raise ApiError(422, f"{name} contains a lone surrogate escape, which is not valid Unicode") from None
    if size > limit:
        raise ApiError(413, f"{name} exceeds the {limit // (1024 * 1024)} MiB limit")


def validate_report(report):
    """Validate against report-v3.schema.json. Messages carry only the JSON path and the failing
    keyword, never instance values, because reports may contain sensitive data."""
    if not isinstance(report, dict):
        raise ApiError(422, "report must be a JSON object")
    error = next(report_validator().iter_errors(report), None)
    if error is not None:
        location = "/" + "/".join(str(part) for part in error.absolute_path)
        raise ApiError(422, f"report does not match schema 3 at {location} ({error.validator})")
    return report


def validate_sbom(sbom):
    if sbom is None:
        return None
    if not isinstance(sbom, dict) or not (sbom.get("bomFormat") == "CycloneDX" or "spdxVersion" in sbom):
        raise ApiError(422, "sbom must be a CycloneDX or SPDX JSON object")
    return sbom


def validate_ci(ci):
    if ci is None:
        return None
    if not isinstance(ci, dict) or set(ci) - {"platform", "run_url"}:
        raise ApiError(422, "ci must be an object with platform and run_url")
    platform, run_url = ci.get("platform"), ci.get("run_url")
    if platform is not None and (not isinstance(platform, str) or len(platform) > 64):
        raise ApiError(422, "ci.platform must be a string of at most 64 characters")
    if isinstance(platform, str) and not unicode_text(platform):
        raise ApiError(422, "ci.platform must be valid Unicode")
    if isinstance(run_url, str) and not unicode_text(run_url):
        raise ApiError(422, "ci.run_url must be valid Unicode")
    if run_url is not None and not http_url(run_url):
        raise ApiError(422, "ci.run_url must be an http or https URL")
    return {"platform": platform, "run_url": run_url}


def http_url(value, schemes=("http", "https")):
    if not isinstance(value, str) or len(value) > 2048 or not unicode_text(value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme in schemes and bool(parts.hostname) and not any(ch.isspace() for ch in value)


# Scans ----------------------------------------------------------------------------------------

def scan_status(report):
    """Mirrors the CLI exit (errors only); ScanSummary `coverage_complete` is the broader coverage signal."""
    if report.get("errors"):
        return "incomplete"
    return "passed" if report["policy"]["passed"] else "failed"


def lock_project(db, project_id):
    """Row lock that serializes scan inserts and history writes of one project (lock order: job, project)."""
    return db.scalar(select(Project).where(Project.id == project_id).with_for_update()
                     .execution_options(populate_existing=True))


def report_digest(report):
    """SHA-256 of the canonical JSON form; identifies a retried upload of the same report."""
    text = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def valid_scan_root(value):
    """Relative POSIX prefix of the scanned directory: "" or segments ending in an optional "/"."""
    if (not isinstance(value, str) or len(value) > SCAN_ROOT_LIMIT or value.startswith("/")
            or any(ch in "\\:" or ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        return False
    if value == "":
        return True
    parts = (value[:-1] if value.endswith("/") else value).split("/")
    return all(part not in ("", ".", "..") for part in parts)


def decoded_scan_root(value):
    """Strict percent-decoding of X-Crab-Scan-Root: ASCII escapes of UTF-8 text, or None when malformed."""
    if not value.isascii() or BAD_ESCAPE.search(value):
        return None
    try:
        return unquote_to_bytes(value).decode("utf-8")
    except UnicodeDecodeError:
        return None


def upload_metadata(headers, now=None):
    """Validated X-Crab-Scanned-At, X-Crab-Upload-Id and X-Crab-Scan-Root upload headers."""
    result = {}
    scanned_at = headers.get("x-crab-scanned-at")
    if scanned_at is not None:
        try:
            if not SCANNED_AT.fullmatch(scanned_at):
                raise ValueError
            moment = datetime.strptime(scanned_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise ApiError(422, "X-Crab-Scanned-At must be a UTC time as YYYY-MM-DDTHH:MM:SSZ") from None
        result["scanned_at"] = min(moment, now or utcnow())
    upload_id = headers.get("x-crab-upload-id")
    if upload_id is not None:
        if not UPLOAD_ID.fullmatch(upload_id):
            raise ApiError(422, "X-Crab-Upload-Id must be 1 to 64 letters, digits, '.', '_' or '-'")
        result["upload_id"] = upload_id
    scan_root = headers.get("x-crab-scan-root")
    if scan_root is not None:
        scan_root = decoded_scan_root(scan_root)
        if scan_root is None or not valid_scan_root(scan_root):
            raise ApiError(422, "X-Crab-Scan-Root must be a percent-encoded relative POSIX path without '..'")
        result["scan_root"] = scan_root
    return result


def uploaded_scan(db, project, upload_id, digest):
    """The scan an earlier attempt of this upload stored, or None. A reused id with another report is a conflict."""
    lock_project(db, project.id)
    scan = db.scalar(select(Scan).where(Scan.project_id == project.id, Scan.upload_id == upload_id))
    if scan is not None and scan.report_sha256 != digest:
        raise ApiError(409, "X-Crab-Upload-Id was already used for a different report")
    return scan


def job_scan_root(source):
    """History scan root of a job: git checkouts are scanned whole, path jobs per source directory."""
    return "" if source["type"] == "git" else "path:" + source["path"]


def store_scan(db, project, report, *, sbom=None, source="upload", ci=None, job_id=None, scanned_at=None,
               upload_id=None, scan_root=None, report_sha256=None):
    from .history import coverage_subset, finding_columns, ingest
    from .posture import decide
    lock_project(db, project.id)
    comparison = report.get("comparison")
    now = utcnow()
    scan = Scan(id=new_id(db, Scan), project_id=project.id, revision=report.get("revision"),
                branch=report.get("branch"), source=source, status=scan_status(report), created_at=now,
                target=report["target"],
                tool_version=report["tool"]["version"], policy_passed=bool(report["policy"]["passed"]),
                violations=report["policy"]["violations"], finding_total=len(report["findings"]),
                new_count=comparison["new"] if comparison else None, report_gz=pack(report),
                sbom_gz=pack(sbom) if sbom is not None else None, ci=ci, job_id=job_id,
                scanned_at=min(scanned_at, now) if scanned_at else now, upload_id=upload_id,
                report_sha256=report_sha256 or report_digest(report), scan_root=scan_root,
                repository=report.get("repository"), coverage=coverage_subset(report))
    db.add(scan)
    db.flush()
    rows = []
    for position, finding in enumerate(report["findings"]):
        package = finding.get("package") or {}
        exception = finding.get("exception") or {}
        rows.append({
            "scan_id": scan.id, "project_id": project.id, "position": position,
            "fingerprint": finding["fingerprint"], "severity": finding["severity"],
            "category": finding["category"], "producer": finding["producer"], "kind": finding["kind"],
            "rule": finding["rule"], "path": finding.get("path"), "package_name": package.get("name"),
            "package_version": package.get("version"), "package_purl": package.get("purl"),
            "is_new": finding.get("new"), "embedded_suppressed": bool(finding.get("suppressed")),
            "embedded_expires": exception.get("expires"), "credential_match": finding.get("credential_identity") == "hmac-sha256-v1",
            "data": json.dumps(finding, separators=(",", ":"), ensure_ascii=False),
            **finding_columns(finding),
        })
    for batch in chunks(rows):
        db.execute(Finding.__table__.insert(), batch)
    ingest(db, scan)
    # Decides the new scan unless older undecided scans remain beyond this batch; those wait for the schedule loop.
    decide(db, project)
    return scan


def _exception_join(stmt):
    return stmt.outerjoin(ProjectException, and_(ProjectException.project_id == Finding.project_id,
                                                 ProjectException.fingerprint == Finding.fingerprint))


def eligible_clause():
    """SQL truth value of `exception_eligible` over the stored columns: a credential finding takes an
    exception only with a credential identity."""
    credential = or_(Finding.category == "secrets", *(and_(Finding.producer == producer, Finding.rule == rule)
                                                      for producer, rule in CREDENTIAL_RULES))
    return or_(not_(credential), Finding.credential_match.is_(True))


def suppressed_clause(day):
    """SQL truth value of "currently suppressed": a project exception wins over the report's own
    exception; expired exceptions (on or after `expires`) never suppress, and no exception suppresses
    a finding outside `eligible_clause`."""
    project_active = or_(ProjectException.expires.is_(None), ProjectException.expires > day)
    embedded_active = and_(Finding.embedded_suppressed.is_(True),
                           or_(Finding.embedded_expires.is_(None), Finding.embedded_expires > day))
    return and_(eligible_clause(),
                or_(and_(ProjectException.status.is_not(None), project_active),
                    and_(ProjectException.status.is_(None), embedded_active)))


def active(expires, day):
    return expires is None or expires > day


def zero_counts():
    return {level: 0 for level in SEVERITIES}, {category: 0 for category in CATEGORIES}


def aggregate(db, scan_ids, day=None):
    """Current unsuppressed severity and category counts per scan, plus suppressed totals. A finding counts
    as suppressed by `suppressed_clause`, the definition the findings list filters by."""
    day = day or today()
    result = {}
    for scan_id in scan_ids:
        counts, categories = zero_counts()
        result[scan_id] = {"counts": counts, "categories": categories, "suppressed": 0}
    hidden = func.count(case((suppressed_clause(day), 1)))
    for batch in chunks(scan_ids):
        stmt = _exception_join(select(Finding.scan_id, Finding.severity, Finding.category, func.count(), hidden)
                               .select_from(Finding)).where(Finding.scan_id.in_(batch)).group_by(
            Finding.scan_id, Finding.severity, Finding.category)
        for scan_id, severity, category, total, suppressed in db.execute(stmt):
            entry = result[scan_id]
            entry["suppressed"] += suppressed
            if severity in entry["counts"]:
                entry["counts"][severity] += total - suppressed
            if category in entry["categories"]:
                entry["categories"][category] += total - suppressed
    return result


def summaries(db, scans, keys, day=None):
    """ScanSummary objects for scans; keys maps project_id -> project key."""
    ids = [scan.id for scan in scans]
    totals = aggregate(db, ids, day)
    complete = coverage_flags(db, ids)
    return [summary(scan, keys[scan.project_id], totals[scan.id], complete.get(scan.id)) for scan in scans]


def coverage_flags(db, scan_ids):
    """scan_id -> `summary.coverage_complete` of the stored coverage subset; None while a scan is pending."""
    from ..reports.summary import coverage_complete  # Local: the reports package loads every renderer.
    flags = {}
    for batch in chunks(scan_ids):
        for scan_id, coverage in db.execute(select(Scan.id, Scan.coverage).where(Scan.id.in_(batch))):
            flags[scan_id] = coverage_complete(coverage) if coverage is not None else None
    return flags


def summary(scan, key, totals, complete=None):
    return {"id": scan.id, "project": key, "revision": scan.revision, "branch": scan.branch,
            "source": scan.source, "status": scan.status, "coverage_complete": complete,
            "created_at": iso(scan.created_at),
            "counts": totals["counts"], "categories": totals["categories"],
            "total": sum(totals["counts"].values()), "suppressed": totals["suppressed"],
            "new": scan.new_count, "policy": {"passed": scan.policy_passed, "violations": scan.violations}}


def scan_summary(db, scan, key):
    return summaries(db, [scan], {scan.project_id: key})[0]


def scan_detail(db, scan, key):
    report = unpack(scan.report_gz)
    detail = scan_summary(db, scan, key)
    detail["policy"] = report["policy"]
    from ..reports.summary import coverage_complete
    detail["coverage_complete"] = coverage_complete(report)  # Pending rows have no subset; the report always has it.
    producers = db.scalars(select(Finding.producer).where(Finding.scan_id == scan.id).distinct())
    detail.update({"imports": report["imports"], "errors": report["errors"],
                   "parser_coverage": report.get("parser_coverage") or {},
                   "container_coverage": report.get("container_coverage") or {},
                   "comparison": report.get("comparison"), "target": report["target"],
                   "repository": report.get("repository"), "tool": report["tool"], "ci": scan.ci,
                   "job_id": scan.job_id, "has_sbom": scan.sbom_gz is not None,
                   "producers": sorted(producers), "stream_id": scan.stream_id,
                   "scanned_at": iso(scan.scanned_at or scan.created_at),
                   "ownership": ownership_facets(db, scan, report)})
    return detail


def ownership_facets(db, scan, report):
    """Ownership sources and the distinct services and owners over the whole scan; None without ownership."""
    if db.scalar(select(Finding.id).where(Finding.scan_id == scan.id, Finding.ownership.is_not(None)).limit(1)) is None:
        return None
    facets = {}
    for name, column in (("services", Finding.services), ("owners", Finding.owners)):
        values = set()
        for wrapped in db.scalars(select(column).where(Finding.scan_id == scan.id, column.is_not(None)).distinct()):
            values.update(part for part in wrapped.split("\n") if part)
        facets[name] = sorted(values)
    block = report.get("ownership") or {}
    return {"root_prefix": block.get("root_prefix"), "service_map": block.get("service_map"),
            "codeowners": block.get("codeowners"), **facets}


def latest_scans(db, project_ids):
    if not project_ids:
        return {}
    latest = {}
    for batch in chunks(project_ids):
        ids = select(func.max(Scan.id)).where(Scan.project_id.in_(batch)).group_by(Scan.project_id)
        for scan in db.scalars(select(Scan).where(Scan.id.in_(ids))):
            latest[scan.project_id] = scan
    return latest


def not_rejected():
    """Posture candidates: scans that replaced the posture scan, or are still undecided. Undecided
    scans follow every decided one, so the newest candidate is the posture scan, or for a short
    while after an upgrade the newest scan."""
    return or_(Scan.posture.is_(True), Scan.posture.is_(None))


def posture_scans(db, project_ids):
    """Each project's posture scan: the newest scan that covered what the previous posture scan
    evaluated (see posture.py). Falls back to the latest scan."""
    if not project_ids:
        return {}
    result = {}
    for batch in chunks(project_ids):
        ids = select(func.max(Scan.id)).where(Scan.project_id.in_(batch), not_rejected()).group_by(Scan.project_id)
        for scan in db.scalars(select(Scan).where(Scan.id.in_(ids))):
            result[scan.project_id] = scan
    missing = [project_id for project_id in project_ids if project_id not in result]
    result.update(latest_scans(db, missing))
    return result


# Exceptions -----------------------------------------------------------------------------------

def report_exception(row):
    """Exception object as embedded in schema-3 findings (optional keys omitted when empty)."""
    entry = {"status": row.status, "reason": row.reason, "reviewer": row.reviewer}
    for name in ("expires", "ticket", "justification"):
        if getattr(row, name):
            entry[name] = getattr(row, name)
    return entry


def exception_item(row):
    return {"fingerprint": row.fingerprint, "status": row.status, "justification": row.justification,
            "reason": row.reason, "reviewer": row.reviewer, "expires": row.expires, "ticket": row.ticket,
            "created_at": iso(row.created_at), "updated_at": iso(row.updated_at)}


def validate_exception(fingerprint, body):
    if not FINGERPRINT.fullmatch(fingerprint):
        raise ApiError(422, "fingerprint must be 64 lowercase hexadecimal characters")
    status = body.get("status")
    if status not in EXCEPTION_STATUSES:
        raise ApiError(422, "status must be accepted, false_positive or not_affected")
    reason = body.get("reason")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
        raise ApiError(422, "reason must be 1 to 1000 characters")
    justification = body.get("justification") or None
    if status == "not_affected" and justification not in JUSTIFICATIONS:
        raise ApiError(422, "not_affected requires a CycloneDX VEX justification")
    if justification is not None and justification not in JUSTIFICATIONS:
        raise ApiError(422, "unknown justification")
    expires = body.get("expires") or None
    if expires is not None:
        if not isinstance(expires, str) or not DATE.fullmatch(expires):
            raise ApiError(422, "expires must be a YYYY-MM-DD date")
        try:
            date.fromisoformat(expires)
        except ValueError:
            raise ApiError(422, "expires must be a valid date") from None
    ticket = body.get("ticket") or None
    if ticket is not None and (not isinstance(ticket, str) or len(ticket) > 100):
        raise ApiError(422, "ticket must be at most 100 characters")
    return {"status": status, "reason": reason.strip(), "justification": justification,
            "expires": expires, "ticket": ticket}


def check_exception_applies(db, project_id, fingerprint):
    """Reject an exception no stored finding of the project can take: every finding carrying `fingerprint`
    is a credential finding without a credential identity. The check reads the scans stored when it runs,
    so a fingerprint that no stored finding carries yet is accepted.

    One finding settles the usual case. Only when it cannot take an exception are the eligible findings of the
    fingerprint counted: an EXISTS on them lets PostgreSQL expect an early match for a frequent fingerprint and
    read the whole table when there is none."""
    match = (Finding.project_id == project_id, Finding.fingerprint == fingerprint)
    first = db.execute(select(eligible_clause()).where(*match).limit(1)).first()
    if first is None or first[0]:
        return
    if not db.scalar(select(func.count()).where(*match, eligible_clause())):
        raise ApiError(422, "exceptions do not apply to credential findings without a credential identity")


def project_exceptions(db, project_id, fingerprints=None):
    stmt = select(ProjectException).where(ProjectException.project_id == project_id)
    if fingerprints is not None:
        found = {}
        for batch in chunks(set(fingerprints)):
            for row in db.scalars(stmt.where(ProjectException.fingerprint.in_(batch))):
                found[row.fingerprint] = row
        return found
    return {row.fingerprint: row for row in db.scalars(stmt)}


def overlay_finding(finding, row, day):
    """Apply the current project exception (row or None) to one report finding."""
    finding = dict(finding)
    if not exception_eligible(finding):
        finding.pop("exception", None)
        finding["suppressed"] = False
    elif row is not None:
        finding["exception"] = report_exception(row)
        finding["suppressed"] = active(row.expires, day)
    elif finding.get("suppressed") and not active((finding.get("exception") or {}).get("expires"), day):
        finding["suppressed"] = False
    return finding


def finding_item(finding, row, day):
    item = overlay_finding(finding, row, day)
    item["status"] = "suppressed" if item["suppressed"] else "open"
    item["exception"] = item.get("exception")
    item["exception_eligible"] = exception_eligible(finding)
    return item


def apply_exceptions(report, rows, day=None):
    """Report copy with current project exceptions applied to each finding."""
    day = day or today()
    report = copy.deepcopy(report)
    report["findings"] = [overlay_finding(finding, rows.get(finding["fingerprint"]), day)
                          for finding in report["findings"]]
    if "ownership" in report:
        summarize_ownership(report)
    return report


def export_exceptions(rows):
    entries = []
    for row in sorted(rows, key=lambda item: item.fingerprint):
        entry = {"fingerprint": row.fingerprint}
        entry.update(report_exception(row))
        entries.append(entry)
    return {"version": 2, "exceptions": entries}


# Jobs -----------------------------------------------------------------------------------------

def checked_path(path, label):
    if not isinstance(path, str) or not path or len(path) > 4096 or "\x00" in path:
        raise ApiError(422, f"{label} must be a non-empty string")
    if not unicode_text(path):
        raise ApiError(422, f"{label} must be valid Unicode")
    if unc_or_device(path):
        raise ApiError(422, f"{label} must not be a UNC or device path")
    if not os.path.isabs(path):
        raise ApiError(422, f"{label} must be absolute")
    return path


def inside(path, roots):
    """Containment in admin-configured roots, lexical before resolved (see safety.contained)."""
    return contained(path, roots)


def project_boundary(path, scan_roots):
    """Map a stored grant to its canonical scan root without following links below the root."""
    if path:
        for root in scan_roots:
            real_root = os.path.realpath(root)
            if within(path, real_root):
                return os.path.normpath(path)
            if within(path, root):
                return os.path.normpath(os.path.join(real_root, os.path.relpath(path, root)))
    return None


def validate_scan_path(value, scan_roots):
    """Admin-set project scan path: absolute, inside the server scan roots. Empty clears it."""
    if value is None or value == "":
        return None
    path = checked_path(value, "scan_path")
    if not scan_roots:
        raise ApiError(422, "scan_path needs CRAB_SCAN_ROOTS on the server")
    resolved = resolve_contained(path, scan_roots)
    if resolved is None:
        raise ApiError(422, "scan_path is outside the allowed scan roots")
    return resolved


def check_git_host(parts, git_hosts):
    """Default-deny: the URL host must match a CRAB_GIT_HOSTS entry exactly. An entry without a
    port matches only the scheme's default port. Literal blocked addresses never pass."""
    if not git_hosts:
        raise ApiError(422, "git sources are disabled; list allowed hosts in CRAB_GIT_HOSTS on the server")
    host = parts.hostname.rstrip(".")
    try:
        port = parts.port
    except ValueError:
        raise ApiError(422, "source.url has an invalid port") from None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and blocked_address(address):
        raise ApiError(422, "source.url must not point to a loopback, link-local, multicast or reserved address")
    if not host_allowed(host, port, 443 if parts.scheme == "https" else 80, git_hosts):
        raise ApiError(422, "source.url host is not listed in CRAB_GIT_HOSTS")


def validate_source(source, settings, *, scan_path=None, confined=False):
    """Validate a job or schedule source. `confined` (non-admin) path sources must resolve inside
    the project's `scan_path`; without one they are rejected."""
    if not isinstance(source, dict):
        raise ApiError(422, "source must be an object")
    kind = source.get("type")
    if kind == "path":
        if set(source) - {"type", "path"}:
            raise ApiError(422, "path sources accept only type and path")
        path = checked_path(source.get("path"), "source.path")
        if not settings.scan_roots:
            raise ApiError(422, "path sources are disabled; set CRAB_SCAN_ROOTS on the server")
        if confined and not scan_path:
            raise ApiError(422, "path sources need a project scan_path set by an admin")
        resolved = resolve_contained(path, settings.scan_roots)
        if resolved is None:
            raise ApiError(422, "source.path is outside the allowed scan roots")
        boundary = project_boundary(scan_path, settings.scan_roots) if confined else None
        if confined and (boundary is None or not within(resolved, boundary)):
            raise ApiError(422, "source.path is outside the project's scan_path")
        return {"type": "path", "path": path}
    if kind == "git":
        if set(source) - {"type", "url", "ref"}:
            raise ApiError(422, "git sources accept only type, url and ref")
        url = source.get("url")
        if isinstance(url, str) and not unicode_text(url):
            raise ApiError(422, "source.url must be valid Unicode")
        if not http_url(url):
            raise ApiError(422, "source.url must be an http or https URL")
        parts = urlsplit(url)
        if parts.username or parts.password:
            raise ApiError(422, "source.url must not contain credentials")
        check_git_host(parts, settings.git_hosts)
        ref = source.get("ref") or None
        if ref is not None and (not isinstance(ref, str) or not GIT_REF.fullmatch(ref) or ".." in ref):
            raise ApiError(422, "source.ref must be a branch, tag or commit name")
        result = {"type": "git", "url": url}
        if ref:
            result["ref"] = ref
        return result
    raise ApiError(422, "source.type must be path or git")


def same_source(new, stored):
    """Whether a submitted source equals the stored one, ignoring an empty git `ref` that
    `validate_source` would drop. A path source carrying any `ref` counts as changed, so it is
    validated and rejected as at creation. Pure: no filesystem access and never raises."""
    if not isinstance(new, dict) or not isinstance(stored, dict):
        return False

    def bare(source):
        git = source.get("type") == "git"
        return {key: value for key, value in source.items() if not (git and key == "ref" and not value)}

    return bare(new) == bare(stored)


def check_queue_capacity(db, project_id):
    queued = db.scalar(select(func.count()).select_from(Job).where(Job.project_id == project_id,
                                                                   Job.status == "queued"))
    if queued >= MAX_QUEUED_JOBS:
        raise ApiError(422, f"the project already has {MAX_QUEUED_JOBS} queued jobs")


def check_schedule_capacity(db, project_id):
    count = db.scalar(select(func.count()).select_from(Schedule).where(Schedule.project_id == project_id))
    if count >= MAX_SCHEDULES:
        raise ApiError(422, f"the project already has {MAX_SCHEDULES} schedules")


def validate_options(options):
    options = options or {}
    if not isinstance(options, dict) or set(options) - {"engines", "sbom", "fail_on", "branch", "revision"}:
        raise ApiError(422, "options accept engines, sbom, fail_on, branch and revision")
    result = {}
    for field in ("branch", "revision"):
        if field in options:
            value = options[field]
            if not valid_snapshot_label(field, value):
                raise ApiError(422, f"invalid options.{field}")
            result[field] = value
    if options.get("engines") is not None:
        engines = options["engines"]
        if not isinstance(engines, str) or not ENGINES.fullmatch(engines):
            raise ApiError(422, "options.engines must be auto, all, none or a comma-separated engine list")
        try:
            engines = engine_registry.normalize_names(engines)
        except ValueError as exc:
            raise ApiError(422, f"options.engines: {exc}") from None
        if "trivy-image" in engines.split(","):
            raise ApiError(422, "options.engines: trivy-image needs an image reference, which jobs do not accept")
        result["engines"] = engines
    if options.get("sbom") is not None:
        if not isinstance(options["sbom"], bool):
            raise ApiError(422, "options.sbom must be a boolean")
        result["sbom"] = options["sbom"]
    if options.get("fail_on") is not None:
        if options["fail_on"] not in LEVELS:
            raise ApiError(422, "options.fail_on must be a severity level or none")
        result["fail_on"] = options["fail_on"]
    return result


def queued_source(source, *, admin_source, scan_path):
    # Only validated, administrator-submitted path jobs get the wider scope. Existing
    # rows have no record of who submitted them and must use the project boundary.
    if source["type"] != "path":
        return source
    if admin_source:
        return {**source, "type": "admin_path"}
    return {**source, "root": scan_path}


def leased_source(source, scan_path, scan_roots):
    if source["type"] == "admin_path":
        return {"type": "path", "path": source["path"], "scope": "worker"}
    if source["type"] != "path":
        return source
    # Intersect the enqueue-time grant and the current one. A removed grant, disjoint
    # reassignment or changed symlink leaves the worker with no authorized directory.
    root = None
    original = project_boundary(source.get("root", scan_path), scan_roots)
    scan_path = project_boundary(scan_path, scan_roots)
    if scan_path and original and contained(scan_path, scan_roots):
        if within(scan_path, original):
            root = scan_path
        elif within(original, scan_path):
            root = original
    return {"type": "project_path", "path": source["path"], "root": root}


def new_job(project_id, source, options, settings, schedule_id=None):
    return Job(project_id=project_id, status="queued", source=source, options=options,
               requires_git=source["type"] == "git", attempts=0, max_attempts=settings.max_attempts,
               created_at=utcnow(), schedule_id=schedule_id)


def job_item(job, key, *, log=False):
    source = job.source
    if source["type"] in ("admin_path", "path"):
        source = {"type": "path", "path": source["path"]}
    item = {"id": job.id, "project": key, "status": job.status, "source": source, "options": job.options,
            "worker": job.worker, "attempts": job.attempts, "created_at": iso(job.created_at),
            "started_at": iso(job.started_at), "finished_at": iso(job.finished_at), "scan_id": job.scan_id,
            "error": job.error, "schedule_id": job.schedule_id}
    if log:
        item["log"] = job.log
    return item


def bounded_log(log):
    if log is None:
        return None
    if not isinstance(log, str):
        raise ApiError(422, "log must be a string")
    # Keep the tail; lone surrogates (from JSON escapes such as \ud800) become "?" so the log can be stored.
    return log[-LOG_LIMIT:].encode("utf-8", "replace").decode("utf-8")


def requeue_expired(db, now=None):
    """Return jobs whose lease expired to the queue, or fail them once attempts are exhausted."""
    now = now or utcnow()
    expired = and_(Job.status == "running", Job.lease_expires_at < now)
    requeued = db.execute(update(Job).where(expired, Job.attempts < Job.max_attempts).values(
        status="queued", worker=None, token_id=None, lease_expires_at=None,
    ).execution_options(synchronize_session=False)).rowcount
    failed = db.execute(update(Job).where(expired, Job.attempts >= Job.max_attempts).values(
        status="failed", lease_expires_at=None, finished_at=now,
        error="worker lease expired on the final attempt",
    ).execution_options(synchronize_session=False)).rowcount
    return requeued, failed


def touch_worker(db, name, token_id, capabilities=None, job_id=...):
    worker = db.scalar(select(Worker).where(Worker.name == name))
    if worker is None:
        worker = Worker(name=name, capabilities=capabilities or {"git": False}, token_id=token_id)
        db.add(worker)
    worker.last_seen_at = utcnow()
    worker.token_id = token_id
    if capabilities is not None:
        worker.capabilities = capabilities
    if job_id is not ...:
        worker.current_job_id = job_id
    return worker


def claim_job(db, settings, worker_name, git, token_id):
    """Atomically lease the oldest eligible queued job. A conditional UPDATE on status acts as
    compare-and-set, so concurrent claims on any database hand each job to one worker."""
    now = utcnow()
    requeue_expired(db, now)
    worker = touch_worker(db, worker_name, token_id, {"git": bool(git)})
    candidates = select(Job.id).where(Job.status == "queued").order_by(Job.created_at, Job.id).limit(25)
    if not git:
        candidates = candidates.where(Job.requires_git.is_(False))
    for job_id in list(db.scalars(candidates)):
        claimed = db.execute(update(Job).where(Job.id == job_id, Job.status == "queued").values(
            status="running", worker=worker_name, token_id=token_id, attempts=Job.attempts + 1,
            lease_expires_at=now + timedelta(seconds=settings.lease_seconds), started_at=now, error=None,
        ).execution_options(synchronize_session=False)).rowcount
        if claimed == 1:
            worker.current_job_id = job_id
            db.commit()
            job = db.get(Job, job_id)
            db.refresh(job)
            return job
    worker.current_job_id = None
    db.commit()
    return None


def locked_job(db, job_id):
    stmt = select(Job).where(Job.id == job_id).with_for_update().execution_options(populate_existing=True)
    job = db.scalar(stmt)
    if job is None:
        raise ApiError(404, "job not found")
    return job


def require_holder(job, token_id, worker_name, attempt):
    # Legacy workers can finish an initial claim. Reassignments require the claim generation.
    generation = 1 if attempt is None else attempt
    if (type(generation) is not int or generation != job.attempts or job.token_id != token_id
            or (worker_name is not None and job.worker != worker_name)):
        raise ApiError(409, "job lease is not held by this worker")


def held_job(db, job_id, token_id, worker_name, attempt=None, *, replay=False):
    job = locked_job(db, job_id)
    require_holder(job, token_id, worker_name, attempt)
    if replay and attempt is not None and job.status == "succeeded" and job.scan_id is not None:
        return job
    if job.status == "cancelled":
        raise ApiError(409, "job was cancelled")
    if job.status != "running" or job.lease_expires_at is None or job.lease_expires_at <= utcnow():
        raise ApiError(409, "job lease is no longer active")
    return job


def heartbeat(db, settings, job_id, token_id, worker_name=None, attempt=None):
    job = locked_job(db, job_id)
    if job.status == "cancelled":
        # Only the attempt that was cancelled hears so; a worker whose lease ran out earlier and
        # whose job was reassigned before the cancel learns that it lost the lease.
        require_holder(job, token_id, worker_name, attempt)
        return {"lease_seconds": 0, "cancelled": True}
    job = held_job(db, job_id, token_id, worker_name, attempt)
    job.lease_expires_at = utcnow() + timedelta(seconds=settings.lease_seconds)
    touch_worker(db, job.worker, token_id, job_id=job.id)
    db.commit()
    return {"lease_seconds": settings.lease_seconds, "cancelled": False}


def finish_job(db, job, status, *, error=None, log=None, scan_id=None):
    job.status = status
    job.finished_at = utcnow()
    job.lease_expires_at = None
    job.error = error[:ERROR_LIMIT] if error else None
    job.log = bounded_log(log)
    job.scan_id = scan_id
    worker = db.scalar(select(Worker).where(Worker.name == job.worker)) if job.worker else None
    if worker is not None and worker.current_job_id == job.id:
        worker.current_job_id = None
        worker.last_seen_at = utcnow()


def cancel_job(db, job):
    job = locked_job(db, job.id)
    if job.status not in ("queued", "running"):
        raise ApiError(409, f"job is already {job.status}")
    finish_job(db, job, "cancelled", log=job.log)


# Schedules ------------------------------------------------------------------------------------

def parse_cron(text):
    try:
        return CronExpression(text)
    except ValueError as exc:
        raise ApiError(422, str(exc)) from None


def schedule_item(schedule, key):
    return {"id": schedule.id, "project": key, "cron": schedule.cron, "source": schedule.source,
            "options": schedule.options, "enabled": schedule.enabled, "next_run_at": iso(schedule.next_run_at),
            "last_run_at": iso(schedule.last_run_at), "last_job_id": schedule.last_job_id,
            "skipped_runs": schedule.skipped_runs, "last_skipped_at": iso(schedule.last_skipped_at),
            "created_at": iso(schedule.created_at)}


def enqueue_due(db, settings, now=None):
    """Enqueue one job per due schedule. The conditional UPDATE on next_run_at is a compare-and-set:
    when several API instances run this loop, exactly one wins each due slot. A run that finds the
    project's queue full creates no job; the schedule counts it instead."""
    now = now or utcnow()
    created = []
    due = db.execute(select(Schedule.id, Schedule.project_id, Schedule.cron, Schedule.next_run_at, Schedule.source,
                            Schedule.options, Schedule.admin_source)
                     .where(Schedule.enabled.is_(True), Schedule.next_run_at.is_not(None),
                            Schedule.next_run_at <= now).order_by(Schedule.next_run_at)).all()
    db.commit()
    for schedule_id, project_id, cron, previous, source, options, admin_source in due:
        try:
            following = CronExpression(cron).next_after(now)
        except ValueError:
            following = None
        won = db.execute(update(Schedule).where(Schedule.id == schedule_id, Schedule.next_run_at == previous)
                         .values(next_run_at=following, last_run_at=now)
                         .execution_options(synchronize_session=False)).rowcount
        if won != 1:
            db.rollback()
            continue
        job = new_job(project_id, source, options, settings, schedule_id=schedule_id)
        try:
            scan_path = db.scalar(select(Project.scan_path).where(Project.id == project_id))
            checked = validate_source(source, settings, scan_path=scan_path, confined=not admin_source)
            job.source = queued_source(checked, admin_source=admin_source, scan_path=scan_path)
        except ApiError as exc:
            job.status, job.finished_at, job.error = "failed", now, f"schedule source rejected: {exc.detail}"
        else:
            try:
                job.options = validate_options(options)
            except ApiError as exc:
                job.status, job.finished_at, job.error = "failed", now, f"schedule options rejected: {exc.detail}"
        if job.status != "failed":
            try:
                check_queue_capacity(db, project_id)
            except ApiError:
                db.execute(update(Schedule).where(Schedule.id == schedule_id)
                           .values(skipped_runs=Schedule.skipped_runs + 1, last_skipped_at=now)
                           .execution_options(synchronize_session=False))
                db.commit()
                continue
        job.id = new_id(db, Job)
        db.add(job)
        db.flush()
        db.execute(update(Schedule).where(Schedule.id == schedule_id).values(last_job_id=job.id)
                   .execution_options(synchronize_session=False))
        db.commit()
        created.append(job.id)
    return created


# Sign-in failure bucket kinds in row lock order. Sign-ins lock one row of each kind in this order, and recovery and
# pruning delete the kinds in the same order, which keeps their lock order consistent on PostgreSQL.
LOGIN_BUCKETS = ("user", "pair", "client")


def pair_prefix(name):
    """The first half of the key of every bucket of the account `name` at one client address."""
    return digest(name)[:32]


def pair_key(name, client):
    """Key of the bucket of one account at one client address. Two SHA-256 halves keep it within the key column,
    and recovery finds every address of an account by the first. The digests only bound the length: names and
    addresses can be linked to them."""
    return pair_prefix(name) + digest(client)[:32]


def clear_login_failures(db, name, *names):
    """Delete the sign-in failures and locks of accounts, from every client address, in row lock order. Buckets of
    client addresses across accounts stay. Returns the number of rows deleted."""
    names = sorted({name, *names})
    deleted = db.execute(delete(LoginFailure).where(LoginFailure.kind == "user", LoginFailure.key.in_(names))
                         .execution_options(synchronize_session=False)).rowcount
    return deleted + db.execute(delete(LoginFailure).where(
        LoginFailure.kind == "pair", or_(*(LoginFailure.key.startswith(pair_prefix(name)) for name in names)),
    ).execution_options(synchronize_session=False)).rowcount


def prune_login_failures(db, settings, now=None):
    """Delete sign-in failure rows whose window has passed and that hold no active lock, one kind at a time in row
    lock order."""
    now = now or utcnow()
    horizon = now - timedelta(seconds=settings.login_lockout_seconds)
    return sum(db.execute(delete(LoginFailure).where(
        LoginFailure.kind == kind,
        LoginFailure.first_failure_at < horizon,
        or_(LoginFailure.locked_until.is_(None), LoginFailure.locked_until <= now),
    ).execution_options(synchronize_session=False)).rowcount for kind in LOGIN_BUCKETS)


# Dashboards -----------------------------------------------------------------------------------

def _top(db, scan_ids, columns, where, day, limit=10):
    if not scan_ids:
        return []
    totals = {}
    for batch in chunks(scan_ids):
        stmt = _exception_join(select(*columns, func.count()).select_from(Finding)).where(
            Finding.scan_id.in_(batch), not_(suppressed_clause(day)), *where).group_by(*columns)
        for row in db.execute(stmt):
            totals[tuple(row[:-1])] = totals.get(tuple(row[:-1]), 0) + row[-1]
    return sorted(totals.items(), key=lambda item: (-item[1], tuple("" if v is None else v for v in item[0])))[:limit]


def _sum(entries):
    counts, categories = zero_counts()
    for entry in entries:
        for level in SEVERITIES:
            counts[level] += entry["counts"][level]
        for category in CATEGORIES:
            categories[category] += entry["categories"][category]
    return counts, categories


def trend(db, project_ids, days, day=None):
    """Daily totals over the window: per day, the posture scan of each project up to that day."""
    end = utcnow().date()
    start = end - timedelta(days=days - 1)
    if not project_ids:
        return [{"date": (start + timedelta(days=i)).isoformat(), "counts": zero_counts()[0]} for i in range(days)]
    window_start = datetime.combine(start, time())
    history = {}
    for batch in chunks(project_ids):
        before = select(func.max(Scan.id)).where(Scan.project_id.in_(batch), Scan.created_at < window_start,
                                                 not_rejected()).group_by(Scan.project_id)
        rows = db.execute(select(Scan.id, Scan.project_id, Scan.created_at).where(
            Scan.project_id.in_(batch), not_rejected(), or_(Scan.created_at >= window_start, Scan.id.in_(before)))
            .order_by(Scan.id)).all()
        for scan_id, project_id, created in rows:
            history.setdefault(project_id, []).append((scan_id, created.date()))
    chosen = {}
    needed = set()
    for project_id, scans in history.items():
        pointer, current = 0, None
        for offset in range(days):
            moment = start + timedelta(days=offset)
            while pointer < len(scans) and scans[pointer][1] <= moment:
                current = scans[pointer][0]
                pointer += 1
            if current is not None:
                chosen.setdefault(offset, []).append(current)
                needed.add(current)
    totals = aggregate(db, sorted(needed), day)
    return [{"date": (start + timedelta(days=offset)).isoformat(),
             "counts": _sum(totals[scan_id] for scan_id in chosen.get(offset, []))[0]} for offset in range(days)]


def breakdown(db, projects, days):
    """Counts, categories, policy states and top lists over each project's posture scan."""
    day = today()
    keys = {project.id: project.key for project in projects}
    latest = latest_scans(db, list(keys))
    posture = posture_scans(db, list(keys))
    unique = {scan.id: scan for scan in [*latest.values(), *posture.values()]}
    items = {item["id"]: item for item in summaries(db, list(unique.values()), keys, day)}
    latest_summaries = {pid: items[scan.id] for pid, scan in latest.items()}
    posture_summaries = {pid: items[scan.id] for pid, scan in posture.items()}
    counts, categories = _sum(posture_summaries.values())
    policy = {"passed": 0, "failed": 0, "incomplete": 0}
    for item in posture_summaries.values():
        policy[item["status"]] += 1
    scan_ids = [scan.id for scan in posture.values()]
    rules = _top(db, scan_ids, (Finding.producer, Finding.rule), (), day)
    packages = _top(db, scan_ids, (Finding.package_name, Finding.package_version, Finding.package_purl),
                    (Finding.package_name.is_not(None),), day)
    total_scans = 0
    for batch in chunks(list(keys)):
        total_scans += db.scalar(select(func.count()).select_from(Scan).where(Scan.project_id.in_(batch))) or 0
    return {
        "projects": len(projects), "scans": total_scans, "counts": counts, "categories": categories,
        "policy": policy, "latest": latest_summaries, "posture": posture_summaries,
        "trend": trend(db, list(keys), days, day),
        "top_rules": [{"producer": producer, "rule": rule, "count": count} for (producer, rule), count in rules],
        "top_packages": [{"name": name, "version": version, "purl": purl, "count": count}
                         for (name, version, purl), count in packages],
    }

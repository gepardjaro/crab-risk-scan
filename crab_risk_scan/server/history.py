"""Per-finding history across the scans of a stream.

A stream holds the scans that can be compared with each other: one project, target, repository,
branch and scan root. Scans replay in ordering-key order through a small state machine:

    none/resolved/unverified --present--> open
    open --absent, absence not verified--> unverified
    open/unverified --absent, absence verified against the baseline scan--> resolved

The incremental step for a new head scan and a full rebuild share `Replay`, so both give the same
rows. Scans without a stream (legacy data, or uploads stored by an older API instance during a
rolling upgrade) are "pending" and processed later under the project lock.

Retention (#112) deletes scans but never history rows. A stream that lost scans is "truncated": it
is never rebuilt, so a scan that is not its newest state, which would need a rebuild, is stored
without changing history; newer scans still apply incrementally. The coverage of deleted scans that
rows still verify absences against is kept in history_coverage, revision epochs in history_revisions.
"""
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import and_, bindparam, delete, func, or_, select, update

from .. import dockerfile_build
from ..compose import unevaluated_rules
from ..evidence import credential
from ..policy import LICENSE_RULE, comparable_scopes, credential_producers, dockerfile_unevaluated_rules, verified_absence
from .db import Finding, FindingHistory, HistoryCoverage, HistoryRevision, HistoryStream, Scan
from .service import chunks, iso, lock_project, unpack

STATUSES = ("open", "unverified", "resolved")
EVENT_LIMIT = 200
TICK_BUDGET = 200
REQUEST_BUDGET = 50
COVERAGE_ERROR_KEYS = ("producer", "path", "reason")
HISTORY = FindingHistory.__table__
MUTABLE = ("status", "stable", "verifiable", "producer", "rule", "category", "framework", "severity", "path",
           "last_seen_scan_id", "last_seen_at", "baseline_scan_id", "absent_since_scan_id", "absent_since_at",
           "resolved_scan_id", "resolved_at", "reopened_count", "events", "events_truncated", "owners")
FINDING_COLUMNS = ("ownership", "services", "owners", "framework", "image_digest")


# Ingestion helpers ------------------------------------------------------------------------------

def coverage_subset(report):
    """The report fields that decide whether an absent finding was verifiably fixed.

    ScanSummary `coverage_complete` runs `reports.summary.coverage_complete` on this subset, so keep every
    key that function reads (errors, imports, parser_coverage, container_coverage).
    """
    policy = report.get("policy") or {}
    return {
        "tool": report.get("tool"), "target": report.get("target"), "repository": report.get("repository"),
        "files_scanned": report.get("files_scanned"),
        "credential_key_id": report.get("credential_key_id"),
        "credential_producers": credential_producers(report),
        "errors": [{key: error[key] for key in COVERAGE_ERROR_KEYS if key in error}
                   for error in report.get("errors") or []],
        "imports": report.get("imports") or [],
        "parser_coverage": report.get("parser_coverage") or {},
        "container_coverage": report.get("container_coverage") or {},
        "policy": {key: policy[key] for key in ("disabled_findings", "disabled_rules") if key in policy},
    }


def wrapped(values):
    """Lowercased "\\n"-wrapped list so `LIKE '%\\nvalue\\n%'` matches one whole entry."""
    return "\n" + "\n".join(value.lower() for value in values) + "\n" if values else None


def finding_columns(finding):
    ownership = finding.get("ownership")
    return {"ownership": ownership["service"] if ownership else None,
            "services": wrapped(ownership["services"]) if ownership else None,
            "owners": wrapped(ownership["owners"]) if ownership else None,
            "framework": finding.get("framework"), "image_digest": finding.get("image_digest")}


def revision_epochs(scans):
    """revision -> (time, id) of its first scan."""
    epochs = {}
    for scan in scans:
        if scan.revision is not None:
            epochs[scan.revision] = min(epochs.get(scan.revision, (scan.scanned_at, scan.id)), (scan.scanned_at, scan.id))
    return epochs


def ordering_keys(scans):
    """Ordering key per scan id. A revision already in the stream sorts at its first scan (time, then id), so
    a re-run of an old commit replays next to that commit rather than as the newest state."""
    epochs = revision_epochs(scans)
    return {scan.id: ordering_key(scan.id, scan.scanned_at, epochs.get(scan.revision, (scan.scanned_at, scan.id)))
            for scan in scans}


def ordering_key(scan_id, scanned_at, epoch):
    """`epoch` is the (time, id) of the revision's first scan; its id breaks ties between revisions first
    scanned in the same second."""
    return [iso(epoch[0]), epoch[1], iso(scanned_at), scan_id]


def superseded(scans, keys):
    """Ids of scans that ran after a scan sorting later than them: re-runs of a revision that a newer revision
    had already replaced. They keep their place in the stream but never change its lifecycle state."""
    result, newest = set(), None
    for scan in sorted(scans, key=lambda item: (item.scanned_at, item.id)):
        key = keys[scan.id]
        if newest is not None and newest > key:
            result.add(scan.id)
        else:
            newest = key
    return result


def stream_key(target, repository, branch, scan_root):
    text = json.dumps([target, repository, branch, scan_root], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stream_for(db, project_id, scan):
    key = stream_key(scan.target, scan.repository, scan.branch, scan.scan_root)
    stream = db.scalar(select(HistoryStream).where(HistoryStream.project_id == project_id,
                                                   HistoryStream.key_sha256 == key))
    if stream is None:
        stream = HistoryStream(project_id=project_id, key_sha256=key, target=scan.target,
                               repository=scan.repository, branch=scan.branch, scan_root=scan.scan_root,
                               stale=False, latest_key=None)
        db.add(stream)
        db.flush()
    return stream


# State machine ----------------------------------------------------------------------------------

@dataclass
class Head:
    id: int
    at: datetime
    coverage: dict

    @property
    def complete(self):
        return not self.coverage.get("errors")


def present_findings(db, scan_id):
    """First occurrence of each fingerprint in a scan, with the attributes history keeps."""
    present = {}
    rows = db.execute(select(Finding.fingerprint, Finding.severity, Finding.category, Finding.producer, Finding.rule,
                             Finding.path, Finding.framework, Finding.image_digest, Finding.credential_match,
                             Finding.owners)
                      .where(Finding.scan_id == scan_id).order_by(Finding.position))
    for fp, severity, category, producer, rule, path, framework, image_digest, credential_match, owners in rows:
        if fp in present:
            continue
        stable = not credential({"category": category, "producer": producer, "rule": rule}) or bool(credential_match)
        present[fp] = {
            "stable": stable, "producer": producer, "rule": rule, "category": category, "framework": framework,
            "severity": severity, "path": path, "owners": owners,
            # Absence can never be verified for these; skipping them keeps every step cheap.
            "verifiable": (stable and category != "container" and rule != LICENSE_RULE
                           and producer != "trivy-image" and framework != "compose-rendered" and image_digest is None),
        }
    return present


def candidate(row):
    """Rows whose state can change while their finding is absent."""
    return row["status"] == "open" or (row["status"] == "unverified" and row["verifiable"])


class Replay:
    """Applies head scans to fingerprint -> row dicts. `coverage(scan_id)` returns a stored subset."""

    def __init__(self, rows, coverage, stream_id, project_id):
        self.rows = rows
        self.coverage = coverage
        self.stream_id = stream_id
        self.project_id = project_id
        self.active = {fp for fp, row in rows.items() if candidate(row)}
        self.changed = set()

    def event(self, row, name, head):
        events = row["events"] + [{"event": name, "scan_id": head.id, "at": iso(head.at)}]
        if len(events) > EVENT_LIMIT:
            events = events[-EVENT_LIMIT:]
            row["events_truncated"] = True
        row["events"] = events

    def apply(self, head, present):
        for fp, meta in present.items():
            row = self.rows.get(fp)
            if row is None:
                row = self.rows[fp] = {
                    "stream_id": self.stream_id, "project_id": self.project_id, "fingerprint": fp,
                    "status": "open", "first_seen_scan_id": head.id, "first_seen_at": head.at,
                    "baseline_scan_id": None, "absent_since_scan_id": None, "absent_since_at": None,
                    "resolved_scan_id": None, "resolved_at": None, "reopened_count": 0, "events": [],
                    "events_truncated": False}
                self.event(row, "detected", head)
            elif row["status"] == "resolved":
                row.update(status="open", resolved_scan_id=None, resolved_at=None,
                           reopened_count=row["reopened_count"] + 1)
                self.event(row, "reopened", head)
            elif row["status"] == "unverified":
                row.update(status="open", absent_since_scan_id=None, absent_since_at=None)
                self.event(row, "present", head)
            row.update(meta, last_seen_scan_id=head.id, last_seen_at=head.at)
            if head.complete:
                row["baseline_scan_id"] = head.id
            self.changed.add(fp)
            self.active.add(fp)
        scopes = {}
        for fp in list(self.active - present.keys()):
            row = self.rows[fp]
            if row["verifiable"] and head.complete and self.verified(row, head, scopes):
                row.update(status="resolved", resolved_scan_id=head.id, resolved_at=head.at,
                           absent_since_scan_id=None, absent_since_at=None)
                self.event(row, "resolved", head)
                self.active.discard(fp)
                self.changed.add(fp)
            elif row["status"] == "open":
                row.update(status="unverified", absent_since_scan_id=head.id, absent_since_at=head.at)
                self.event(row, "missing", head)
                self.changed.add(fp)
                if not row["verifiable"]:
                    self.active.discard(fp)

    def verified(self, row, head, scopes):
        """Verified absence against the baseline: the latest complete scan that had the finding."""
        base_id = row["baseline_scan_id"] or row["last_seen_scan_id"]
        if base_id not in scopes:
            base = self.coverage(base_id)
            scopes[base_id] = (comparable_scopes(base, head.coverage),
                               set(head.coverage["policy"].get("disabled_rules", []))
                               | unevaluated_rules(base, head.coverage)
                               | dockerfile_build.unevaluated_rules(head.coverage)
                               | dockerfile_unevaluated_rules(head.coverage))
        covered, disabled = scopes[base_id]
        stable = {row["fingerprint"]} if row["stable"] else set()
        return verified_absence(row, covered, stable, disabled)


# Stream maintenance -----------------------------------------------------------------------------

def attach(db, scan):
    """Put a stored scan into its stream. Apply it incrementally when it is the newest state of a
    healthy stream, both by ordering key and by run time; otherwise mark the stream stale for a rebuild."""
    stream = stream_for(db, scan.project_id, scan)
    scan.stream_id = stream.id
    db.flush()
    if stream.truncated:
        return attach_truncated(db, stream, scan)
    epoch = (scan.scanned_at, scan.id)
    if scan.revision is not None:
        first = db.execute(select(Scan.scanned_at, Scan.id).where(
            Scan.stream_id == stream.id, Scan.revision == scan.revision, Scan.id != scan.id)
            .order_by(Scan.scanned_at, Scan.id).limit(1)).first()
        if first is not None and tuple(first) < epoch:
            epoch = tuple(first)
    key = ordering_key(scan.id, scan.scanned_at, epoch)
    later = db.scalar(select(Scan.id).where(
        Scan.stream_id == stream.id, Scan.id != scan.id,
        or_(Scan.scanned_at > scan.scanned_at, and_(Scan.scanned_at == scan.scanned_at, Scan.id > scan.id))).limit(1))
    if not stream.stale and later is None and (stream.latest_key is None or key > stream.latest_key):
        advance(db, stream, Head(scan.id, scan.scanned_at, scan.coverage), key)
    else:
        stream.stale = True
    return stream


def attach_truncated(db, stream, scan):
    """Apply a scan to a truncated stream only when it ran after every scan the stream accounted for and sorts
    after its newest state; otherwise it changes nothing. Epochs and runs come from what the stream recorded,
    never from its stored scans: those miss the deleted scans and include scans that changed nothing."""
    epoch = (scan.scanned_at, scan.id)
    if scan.revision is not None:
        known = db.execute(select(HistoryRevision.first_at, HistoryRevision.first_scan_id).where(
            HistoryRevision.stream_id == stream.id, HistoryRevision.revision == scan.revision)).first()
        if known is None:
            db.execute(HistoryRevision.__table__.insert().values(stream_id=stream.id, revision=scan.revision,
                                                                 first_at=scan.scanned_at, first_scan_id=scan.id))
        else:
            epoch = tuple(known)
    key = ordering_key(scan.id, scan.scanned_at, epoch)
    run = [iso(scan.scanned_at), scan.id]
    if run > stream.applied_run and key > stream.latest_key:
        advance(db, stream, Head(scan.id, scan.scanned_at, scan.coverage), key)
        stream.applied_run = run
    return stream


def truncate(db, stream):
    """Record what a consistent (not stale) stream needs before retention deletes some of its scans: the first
    run of each revision, and the run of its newest state, which is the newest run it applied (a scan that ran
    later sorts earlier: a superseded re-run that changed nothing). From then on scans apply through
    `attach_truncated`."""
    if stream.truncated:
        return
    scans = db.execute(select(Scan.id, Scan.revision, Scan.scanned_at).where(Scan.stream_id == stream.id)).all()
    rows = [{"stream_id": stream.id, "revision": revision, "first_at": at, "first_scan_id": scan_id}
            for revision, (at, scan_id) in revision_epochs(scans).items()]
    for batch in chunks(rows):
        db.execute(HistoryRevision.__table__.insert(), batch)
    stream.applied_run = stream.latest_key[2:]
    stream.truncated = True


def ingest(db, scan):
    """History for a newly stored scan; the caller holds the project lock."""
    stream = attach(db, scan)
    if stream.stale:
        rebuild(db, stream)


def advance(db, stream, head, key):
    present = present_findings(db, head.id)
    rows = {}
    base = select(HISTORY).where(HISTORY.c.stream_id == stream.id)
    for batch in chunks(present):
        for row in db.execute(base.where(HISTORY.c.fingerprint.in_(batch))).mappings():
            rows[row["fingerprint"]] = dict(row)
    absent = base.where(or_(HISTORY.c.status == "open",
                            and_(HISTORY.c.status == "unverified", HISTORY.c.verifiable.is_(True))))
    for row in db.execute(absent).mappings():
        rows.setdefault(row["fingerprint"], dict(row))
    cache = {head.id: head.coverage}

    def coverage(scan_id):
        if scan_id not in cache:
            cache[scan_id] = db.scalar(select(Scan.coverage).where(Scan.id == scan_id))
            if cache[scan_id] is None:  # deleted by retention, which kept its coverage
                cache[scan_id] = db.scalar(select(HistoryCoverage.coverage).where(HistoryCoverage.scan_id == scan_id))
        return cache[scan_id]

    replay = Replay(rows, coverage, stream.id, stream.project_id)
    replay.apply(head, present)
    write(db, [replay.rows[fp] for fp in replay.changed])
    stream.latest_key = key


def write(db, rows):
    inserts = [row for row in rows if "id" not in row]
    for batch in chunks(inserts):
        db.execute(HISTORY.insert(), batch)
    bulk_update(db, HISTORY, {"id": [row["id"] for row in rows if "id" in row]},
                [row for row in rows if "id" in row], MUTABLE)


def bulk_update(db, table, keys, rows, names):
    """UPDATE ... WHERE key columns match, one executemany; bind names avoid the reserved column names."""
    if not rows:
        return
    where = [table.c[column] == bindparam("k_" + column, type_=table.c[column].type) for column in keys]
    statement = update(table).where(*where).values(
        {name: bindparam("v_" + name, type_=table.c[name].type) for name in names})
    params = [{**{"k_" + column: values[index] for column, values in keys.items()},
               **{"v_" + name: row[name] for name in names}} for index, row in enumerate(rows)]
    for batch in chunks(params):
        db.connection().execute(statement, batch)


def rebuild(db, stream):
    """Replay every scan of the stream from scratch. Returns the number of scans replayed. A truncated stream
    (rebuilt only when a scan is deleted) forgets what it learned from the scans retention deleted."""
    scans = db.execute(select(Scan.id, Scan.revision, Scan.scanned_at, Scan.coverage)
                       .where(Scan.stream_id == stream.id)).all()
    keys = ordering_keys(scans)
    skipped = superseded(scans, keys)
    coverage = {scan.id: scan.coverage for scan in scans}
    replay = Replay({}, coverage.get, stream.id, stream.project_id)
    for scan in sorted(scans, key=lambda item: keys[item.id]):
        if scan.id not in skipped:
            replay.apply(Head(scan.id, scan.scanned_at, scan.coverage), present_findings(db, scan.id))
    db.execute(delete(FindingHistory).where(FindingHistory.stream_id == stream.id)
               .execution_options(synchronize_session=False))
    write(db, list(replay.rows.values()))
    stream.latest_key = max(keys.values()) if keys else None
    stream.stale = False
    if stream.truncated:
        db.execute(delete(HistoryRevision).where(HistoryRevision.stream_id == stream.id)
                   .execution_options(synchronize_session=False))
        db.execute(delete(HistoryCoverage).where(HistoryCoverage.stream_id == stream.id)
                   .execution_options(synchronize_session=False))
        stream.truncated = False
        stream.applied_run = None
    return len(scans)


# Pending scans ----------------------------------------------------------------------------------

def prepare(db, scan):
    """Fill the schema 3 columns of a scan stored without them, from its compressed report."""
    report = unpack(db.scalar(select(Scan.report_gz).where(Scan.id == scan.id)))
    scan.scanned_at = scan.scanned_at or scan.created_at
    scan.repository = report.get("repository")
    scan.coverage = coverage_subset(report)
    rows = [finding_columns(finding) for finding in report["findings"]]
    positions = [position for position, row in enumerate(rows) if any(value is not None for value in row.values())]
    bulk_update(db, Finding.__table__, {"scan_id": [scan.id] * len(positions), "position": positions},
                [rows[position] for position in positions], FINDING_COLUMNS)
    db.flush()


def has_pending(db, project_id):
    scan = db.scalar(select(Scan.id).where(Scan.project_id == project_id, Scan.stream_id.is_(None)).limit(1))
    stale = db.scalar(select(HistoryStream.id).where(HistoryStream.project_id == project_id,
                                                      HistoryStream.stale.is_(True)).limit(1))
    return scan is not None or stale is not None


def process_project(db, project_id, budget):
    """Attach pending scans, then rebuild stale streams, committing after each scan and stream.
    Returns the unused budget; a rebuild costs one unit per replayed scan."""
    while budget > 0:
        lock_project(db, project_id)
        scan = db.scalar(select(Scan).where(Scan.project_id == project_id, Scan.stream_id.is_(None))
                         .order_by(Scan.id).limit(1).execution_options(populate_existing=True))
        if scan is None:
            db.commit()
            break
        prepare(db, scan)
        attach(db, scan)
        db.commit()
        budget -= 1
    while budget > 0:
        lock_project(db, project_id)
        stream = db.scalar(select(HistoryStream).where(HistoryStream.project_id == project_id,
                                                       HistoryStream.stale.is_(True))
                           .order_by(HistoryStream.id).limit(1).execution_options(populate_existing=True))
        if stream is None:
            db.commit()
            break
        budget -= max(1, rebuild(db, stream))
        db.commit()
    return budget


def refresh(db, project_id, budget=REQUEST_BUDGET):
    """Bring one project's history up to date within a budget; True while work remains."""
    if not has_pending(db, project_id):
        return False
    process_project(db, project_id, budget)
    pending = has_pending(db, project_id)
    db.commit()
    return pending


def process_pending(db, budget=TICK_BUDGET):
    """Scheduler entry point: pending scans and stale streams of every project, within a budget."""
    projects = set(db.scalars(select(Scan.project_id).where(Scan.stream_id.is_(None)).distinct()))
    projects |= set(db.scalars(select(HistoryStream.project_id).where(HistoryStream.stale.is_(True)).distinct()))
    db.commit()
    start = budget
    for project_id in sorted(projects):
        if budget <= 0:
            break
        budget = process_project(db, project_id, budget)
    return start - budget


# API representation -----------------------------------------------------------------------------

def stored_scans(db, rows):
    """The ids, among the scans the history rows refer to, of scans that are still stored."""
    wanted = set()
    for row in rows:
        wanted.update((row.first_seen_scan_id, row.last_seen_scan_id, row.absent_since_scan_id, row.resolved_scan_id))
        wanted.update(event["scan_id"] for event in row.events)
    wanted.discard(None)
    found = set()
    for batch in chunks(wanted):
        found.update(db.scalars(select(Scan.id).where(Scan.id.in_(batch))))
    return found


def point(scan_id, moment, stored):
    return None if scan_id is None else {"scan_id": scan_id, "at": iso(moment), "available": scan_id in stored}


def entry(row, stream, review, stored):
    """API form of a history row; `stored` holds the ids of referenced scans that were not deleted."""
    return {"fingerprint": row.fingerprint,
            "stream": {"id": stream.id, "target": stream.target, "repository": stream.repository,
                       "branch": stream.branch, "scan_root": stream.scan_root, "truncated": stream.truncated},
            "status": row.status, "identity": "stable" if row.stable else "tracking",
            "first_seen": point(row.first_seen_scan_id, row.first_seen_at, stored),
            "last_seen": point(row.last_seen_scan_id, row.last_seen_at, stored),
            "absent_since": point(row.absent_since_scan_id, row.absent_since_at, stored),
            "resolved": point(row.resolved_scan_id, row.resolved_at, stored),
            "reopened": row.reopened_count,
            "events": [{**event, "available": event["scan_id"] in stored} for event in row.events],
            "events_truncated": row.events_truncated,
            "rule": row.rule, "producer": row.producer, "severity": row.severity, "category": row.category,
            "path": row.path, "review": review}

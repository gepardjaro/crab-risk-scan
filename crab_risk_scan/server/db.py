"""SQLAlchemy 2 persistence: SQLite by default, PostgreSQL through postgresql+psycopg:// URLs."""
import logging
import os
import re
import stat
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text,
                        UniqueConstraint, create_engine, event, false, func, inspect, select, update)
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.schema import CreateIndex
from sqlalchemy.util import asbool

from ..reports.files import UnsafeOutputError, checked_parent, existing_file, normalize

SCHEMA_VERSION = 5


def utcnow():
    """Naive UTC timestamp, the storage convention for every DateTime column."""
    return datetime.now(UTC).replace(tzinfo=None, microsecond=0)


class Base(DeclarativeBase):
    pass


class SchemaInfo(Base):
    __tablename__ = "crab_schema"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    applied_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="member")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class SessionToken(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)


class LoginFailure(Base):
    """Failed sign-in counter. `kind` separates account buckets ("user"), buckets of one account at one client
    address ("pair", keyed by digests: service.pair_key) and client buckets ("client"), so a username can never
    collide with a client address."""
    __tablename__ = "login_failures"
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    first_failure_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    repository_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    default_branch: Mapped[str | None] = mapped_column(String(256), nullable=True)
    scan_path: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class RemediationPolicy(Base):
    __tablename__ = "remediation_policies"
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    windows: Mapped[dict] = mapped_column(JSON)


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    scopes: Mapped[list] = mapped_column(JSON)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("project_id", "user_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16))


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("uq_scans_job", "job_id", unique=True),
                      Index("uq_scans_upload", "project_id", "upload_id", unique=True),
                      # Schema 4: posture lookups read this index only, never the rows behind the report blobs.
                      Index("ix_scans_project_posture", "project_id", "posture", "id"),
                      # Schema 5: retention ranks the scans of each project branch in scan-list order.
                      Index("ix_scans_project_branch", "project_id", "branch", "created_at", "id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    revision: Mapped[str | None] = mapped_column(String(256), nullable=True)
    branch: Mapped[str | None] = mapped_column(String(256), nullable=True)
    source: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    target: Mapped[str] = mapped_column(Text)
    tool_version: Mapped[str] = mapped_column(String(64))
    policy_passed: Mapped[bool] = mapped_column(Boolean)
    violations: Mapped[list] = mapped_column(JSON)
    finding_total: Mapped[int] = mapped_column(Integer)
    new_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    report_gz: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    sbom_gz: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    ci: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Schema 3. Rows written before the upgrade, or by an older API instance during a rolling
    # upgrade, have stream_id NULL ("pending") until history processing fills these columns in.
    scanned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    upload_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_root: Mapped[str | None] = mapped_column(Text, nullable=True)
    repository: Mapped[str | None] = mapped_column(Text, nullable=True)
    stream_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    coverage: Mapped[dict | None] = mapped_column(JSON, nullable=True, deferred=True)
    # Schema 4: whether the scan replaced the project's posture scan (see posture.py); NULL is undecided.
    posture: Mapped[bool | None] = mapped_column(Boolean, nullable=True)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_project_fingerprint", "project_id", "fingerprint"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    position: Mapped[int] = mapped_column(Integer)
    fingerprint: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(16))
    producer: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))
    rule: Mapped[str] = mapped_column(Text)
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    package_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    package_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    package_purl: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_new: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    credential_match: Mapped[bool] = mapped_column(Boolean, default=False)
    embedded_suppressed: Mapped[bool] = mapped_column(Boolean)
    embedded_expires: Mapped[str | None] = mapped_column(String(10), nullable=True)
    data: Mapped[str] = mapped_column(Text)
    # Schema 3: ownership state, lowercased "\n"-wrapped service and owner lists for filtering,
    # and the attributes history needs to judge verified absence without parsing `data`.
    ownership: Mapped[str | None] = mapped_column(String(16), nullable=True)
    services: Mapped[str | None] = mapped_column(Text, nullable=True)
    owners: Mapped[str | None] = mapped_column(Text, nullable=True)
    framework: Mapped[str | None] = mapped_column(String(256), nullable=True)
    image_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)


class HistoryStream(Base):
    """Scans that history compares with each other: same project, target, repository, branch and scan root."""
    __tablename__ = "history_streams"
    __table_args__ = (UniqueConstraint("project_id", "key_sha256"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    key_sha256: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(Text)
    repository: Mapped[str | None] = mapped_column(Text, nullable=True)
    branch: Mapped[str | None] = mapped_column(String(256), nullable=True)
    scan_root: Mapped[str | None] = mapped_column(Text, nullable=True)
    stale: Mapped[bool] = mapped_column(Boolean, default=False)
    latest_key: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Schema 5: retention deleted scans of this stream, so it is never rebuilt from its stored scans. A truncated
    # stream applies a scan only when it ran after `applied_run` ([time, id] of the newest run the stream
    # accounted for) and sorts after `latest_key`; revision epochs come from history_revisions.
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    applied_run: Mapped[list | None] = mapped_column(JSON, nullable=True)


class FindingHistory(Base):
    __tablename__ = "finding_history"
    __table_args__ = (UniqueConstraint("stream_id", "fingerprint"),
                      Index("ix_finding_history_project_fingerprint", "project_id", "fingerprint"),
                      Index("ix_finding_history_project_status", "project_id", "status"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stream_id: Mapped[int] = mapped_column(ForeignKey("history_streams.id", ondelete="CASCADE"))
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    stable: Mapped[bool] = mapped_column(Boolean)
    # False when absence can never be verified (tracking identity, container, image, license).
    verifiable: Mapped[bool] = mapped_column(Boolean)
    producer: Mapped[str] = mapped_column(String(64))
    rule: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(16))
    framework: Mapped[str | None] = mapped_column(String(256), nullable=True)
    severity: Mapped[str] = mapped_column(String(16))
    path: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_scan_id: Mapped[int] = mapped_column(Integer)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime)
    last_seen_scan_id: Mapped[int] = mapped_column(Integer)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime)
    baseline_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    absent_since_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    absent_since_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    events: Mapped[list] = mapped_column(JSON)
    events_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    # Schema 5: owners of the finding in the last scan that had it ("\n"-wrapped, as in findings.owners).
    owners: Mapped[str | None] = mapped_column(Text, nullable=True)


class HistoryRevision(Base):
    """Schema 5: the first run of each revision of a truncated stream, which ordering keys need after retention
    deleted that run (see history.ordering_keys)."""
    __tablename__ = "history_revisions"
    stream_id: Mapped[int] = mapped_column(ForeignKey("history_streams.id", ondelete="CASCADE"), primary_key=True)
    revision: Mapped[str] = mapped_column(String(256), primary_key=True)
    first_at: Mapped[datetime] = mapped_column(DateTime)
    first_scan_id: Mapped[int] = mapped_column(Integer)


class HistoryCoverage(Base):
    """Schema 5: the stored coverage of a scan that retention deleted while finding history still verifies
    absences against it (`baseline_scan_id`, or `last_seen_scan_id` without a baseline)."""
    __tablename__ = "history_coverage"
    scan_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    stream_id: Mapped[int] = mapped_column(ForeignKey("history_streams.id", ondelete="CASCADE"), index=True)
    coverage: Mapped[dict] = mapped_column(JSON)


class ProjectException(Base):
    __tablename__ = "exceptions"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32))
    justification: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(String(1000))
    reviewer: Mapped[str] = mapped_column(String(64))
    expires: Mapped[str | None] = mapped_column(String(10), nullable=True)
    ticket: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True)
    source: Mapped[dict] = mapped_column(JSON)
    options: Mapped[dict] = mapped_column(JSON)
    requires_git: Mapped[bool] = mapped_column(Boolean, default=False)
    worker: Mapped[str | None] = mapped_column(String(64), nullable=True)
    token_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    log: Mapped[str | None] = mapped_column(Text, nullable=True)
    schedule_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Worker(Base):
    __tablename__ = "workers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    current_job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    capabilities: Mapped[dict] = mapped_column(JSON)
    token_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    cron: Mapped[str] = mapped_column(String(128))
    source: Mapped[dict] = mapped_column(JSON)
    # True when an admin set the source: path sources then need only the scan roots, otherwise
    # they must stay inside the project's scan_path at every run.
    admin_source: Mapped[bool] = mapped_column(Boolean, default=False)
    options: Mapped[dict] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Schema 5: due runs skipped because the project's queue was full; they create no job.
    skipped_runs: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_skipped_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class IdSequence(Base):
    """Schema 5, SQLite only: the highest id given to a scan or job. SQLite reuses the largest id once its row is
    deleted; finding history and retention keep ids of deleted scans, so new rows take ids above this mark."""
    __tablename__ = "crab_sequences"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_id: Mapped[int] = mapped_column(Integer)


def new_id(db, model):
    """The id for a new `model` row: on SQLite one above both the highest id ever given and the current maximum,
    read and raised in the caller's immediate transaction; None elsewhere, where sequences never reuse ids."""
    if db.get_bind().dialect.name != "sqlite":
        return None
    name = model.__tablename__
    last = db.scalar(select(IdSequence.last_id).where(IdSequence.name == name))
    value = max(db.scalar(select(func.max(model.id))) or 0, last or 0) + 1
    if last is None:
        db.execute(IdSequence.__table__.insert().values(name=name, last_id=value))
    else:
        db.execute(update(IdSequence).where(IdSequence.name == name).values(last_id=value))
    return value


class StorageError(RuntimeError):
    """The SQLite database location is unsafe or cannot be prepared."""


log = logging.getLogger("crab_risk_scan.server")
# Files SQLite keeps beside the database: WAL mode uses -wal and -shm, a rollback journal -journal.
COMPANIONS = ("-wal", "-shm", "-journal")
# Diagnostics name the only untrusted directory for the server: its working directory.
WORKING_DIRECTORY = "the working directory"


def _uri_mode(value):
    """Whether SQLAlchemy's pysqlite dialect opens the database as an SQLite URI (its `uri` query flag)."""
    if value is None:
        return False
    try:
        return asbool(value)
    except ValueError:
        return True  # SQLAlchemy rejects the URL when it connects; leave the path alone.


def _sqlite_location(database, windows=None):
    r"""The path CRAB prepares for `database`, and whether the link checks apply to it.

    POSIX `//dir` is `/dir`. On Windows, `\\?\C:\dir` is `C:\dir` and `\\?\UNC\server\share` is
    `\\server\share`. A UNC path is the operator's own choice (a checkout cannot name one in a relative
    data directory), so it is created without the link checks, which refuse network paths. Device paths
    are refused.
    """
    windows = os.name == "nt" if windows is None else windows
    text = str(database)
    if not windows:
        return ("/" + text.lstrip("/") if text.startswith("//") else text), True
    text = text.replace("/", "\\")
    if text[:8].upper() == "\\\\?\\UNC\\":
        text = "\\\\" + text[8:]
    elif text.startswith("\\\\?\\") and re.match(r"[A-Za-z]:\\", text[4:]):
        text = text[4:]
    if text.startswith(("\\\\?\\", "\\\\.\\")):
        raise UnsafeOutputError(f"{database}: is a device path", "path")
    return text, not text.startswith("\\\\")


class _PlainParent:
    """An operator-chosen network directory, addressed by path (no link checks)."""

    def __init__(self, path):
        self.path = path

    def file(self, name):
        """The lstat result of a regular file, None if absent; refuses links and other file types."""
        try:
            st = os.lstat(self.path / name)
        except FileNotFoundError:
            return None
        if (stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or not stat.S_ISREG(st.st_mode)):
            raise UnsafeOutputError(f"{self.path / name}: exists and is not a regular file", "not_regular_file")
        return st


def _plain_directories(directory):
    """Create the missing components of an operator-chosen network directory, each with mode 0700."""
    missing = []
    while not directory.exists() and directory.parent != directory:
        missing.append(directory)
        directory = directory.parent
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass


def _check_database(file, target, existing):
    """Refuse linked companions, and companions left without their database; report exposed files.

    `file(name)` returns the lstat result of a regular file in the database directory or None.
    """
    found = {suffix: file(target.name + suffix) for suffix in COMPANIONS}
    if existing is None and any(found.values()):
        # Another instance may have created the database meanwhile; otherwise these files are stale and
        # SQLite would replay a stale journal into the new database.
        existing = file(target.name)
        if existing is None:
            names = ", ".join(target.name + suffix for suffix, st in found.items() if st)
            raise UnsafeOutputError(f"{target.parent}: {names} exist without {target.name}; remove them")
    if os.name == "nt":
        return []
    files = [(target.name, existing)] + [(target.name + suffix, st) for suffix, st in found.items()]
    return [name for name, st in files if st is not None and st.st_mode & 0o077]


def _prepare_sqlite(database):
    """Create the database's directory and, on POSIX, the database file itself, privately and without links.

    Missing directories are created with mode 0700 and existing ones keep their permissions; links follow the
    report output rules (crab_risk_scan.reports.files). A missing database file is created empty with mode
    0600 before SQLite opens it: SQLite gives the -wal and -shm files the database file's permissions. An
    existing file keeps its permissions. On Windows SQLite creates the file, which inherits the directory's ACL.
    Returns the names of existing database files that other accounts can access (POSIX).
    """
    location, checked = _sqlite_location(database)
    if not checked:
        target = Path(os.path.abspath(location))
        _plain_directories(target.parent)
        parent = _PlainParent(target.parent)
        return _check_database(parent.file, target, parent.file(target.name))
    target = normalize(location)
    with checked_parent(target, label=WORKING_DIRECTORY) as parent:
        existing = existing_file(parent, target.name, target)
        exposed = _check_database(lambda name: existing_file(parent, name, target.with_name(name)), target, existing)
        if existing is None and os.name != "nt":
            try:
                os.close(parent.create(target.name))
            except FileExistsError:
                pass  # Another instance created it first.
            existing_file(parent, target.name, target)
        return exposed


def make_engine(url):
    """Create an engine. SQLite gets WAL, foreign keys, a busy timeout and immediate transactions
    so that read-then-write sequences (claims, schedule enqueues) serialize instead of failing."""
    parsed = make_url(url)
    if parsed.get_backend_name() != "sqlite":
        return create_engine(url, pool_pre_ping=True)
    if parsed.database and parsed.database != ":memory:" and not _uri_mode(parsed.query.get("uri")):
        try:
            exposed = _prepare_sqlite(parsed.database)
        except (UnsafeOutputError, OSError) as exc:
            reason = exc if isinstance(exc, UnsafeOutputError) else (exc.strerror or type(exc).__name__)
            raise StorageError(f"cannot prepare the SQLite database: {reason}") from None
        if exposed:
            log.warning("SQLite database files are accessible to other accounts: %s. Stop the server and run "
                        "chmod 600 on them; see 'SQLite data directory' in docs/server.md.", ", ".join(exposed))
    engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

    @event.listens_for(engine, "connect")
    def _connect(dbapi_connection, _record):
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _begin(connection):
        connection.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


# Arbitrary constant key for the PostgreSQL advisory lock that serializes schema creation across instances.
SCHEMA_LOCK = 0x43524142


def initialize(engine):
    """Create missing tables and record the schema version. Refuses newer databases."""
    if engine.dialect.name == "postgresql":
        # Concurrent CREATE TABLE races on the catalog (UniqueViolation), so instances take turns.
        with engine.begin() as connection:
            connection.exec_driver_sql(f"SELECT pg_advisory_xact_lock({SCHEMA_LOCK})")
            Base.metadata.create_all(connection)
    else:
        try:
            Base.metadata.create_all(engine)
        except OperationalError:
            # Another instance created the tables concurrently; a second pass sees them.
            Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    with factory() as session:
        info = session.scalar(select(SchemaInfo).where(SchemaInfo.id == 1).with_for_update())
        if info is None:
            session.add(SchemaInfo(id=1, version=SCHEMA_VERSION))
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                info = session.scalar(select(SchemaInfo).where(SchemaInfo.id == 1).with_for_update())
        if info is not None and info.version > SCHEMA_VERSION:
            raise RuntimeError(f"database schema {info.version} is newer than this CRAB release "
                               f"(schema {SCHEMA_VERSION}); upgrade crab-risk-scan")
        if info is not None and info.version < 2:
            # Preserve historical scans. Keep the job's selected result when early servers
            # recorded duplicates, and detach only the redundant associations.
            session.connection().exec_driver_sql("""
                WITH duplicates AS (
                    SELECT s.job_id, COALESCE(MAX(CASE WHEN s.id = j.scan_id THEN s.id END), MIN(s.id)) AS keep_id
                    FROM scans s LEFT JOIN jobs j ON j.id = s.job_id
                    WHERE s.job_id IS NOT NULL GROUP BY s.job_id HAVING COUNT(*) > 1
                )
                UPDATE scans SET job_id = NULL
                WHERE job_id IN (SELECT job_id FROM duplicates) AND id NOT IN (SELECT keep_id FROM duplicates)
            """)
            session.connection().exec_driver_sql(
                "ALTER TABLE findings ADD COLUMN credential_match BOOLEAN DEFAULT FALSE NOT NULL")
            session.connection().exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS uq_scans_job ON scans (job_id)")
            info.version = 2
        if info is not None and info.version < 3:
            migrate_v3(session.connection())
            info.version = 3
        if info is not None and info.version < 4:
            migrate_v4(session.connection())
            info.version = 4
        if info is not None and info.version < 5:
            migrate_v5(session.connection())
            info.version = 5
        session.commit()
    return factory


# Columns and indexes added to existing tables by schema 3; new tables come from create_all.
V3_COLUMNS = {"scans": ("scanned_at", "upload_id", "report_sha256", "scan_root", "repository", "stream_id",
                        "coverage"),
              "findings": ("ownership", "services", "owners", "framework", "image_digest")}
V3_INDEXES = ("uq_scans_upload", "ix_scans_stream_id")
V4_INDEXES = ("ix_scans_project_posture",)
# Columns added to existing tables by schema 5, with the DDL suffix that keeps older writers valid.
V5_COLUMNS = {"schedules": (("skipped_runs", " DEFAULT 0 NOT NULL"), ("last_skipped_at", "")),
              "history_streams": (("truncated", " DEFAULT FALSE NOT NULL"), ("applied_run", "")),
              "finding_history": (("owners", ""),)}
V5_INDEXES = ("ix_scans_project_branch",)


def migrate_v3(connection):
    """Idempotent schema 2 -> 3 upgrade: a crash between statements leaves a state this can resume.
    Existing scans stay pending (stream_id NULL); history processing reads their reports later."""
    inspector = inspect(connection)
    for name, columns in V3_COLUMNS.items():
        table = Base.metadata.tables[name]
        present = {column["name"] for column in inspector.get_columns(name)}
        for column in columns:
            if column not in present:
                kind = table.c[column].type.compile(dialect=connection.dialect)
                connection.exec_driver_sql(f"ALTER TABLE {name} ADD COLUMN {column} {kind}")
    for index in Base.metadata.tables["scans"].indexes:
        if index.name in V3_INDEXES:
            connection.execute(CreateIndex(index, if_not_exists=True))
    connection.exec_driver_sql("UPDATE scans SET scanned_at = created_at WHERE scanned_at IS NULL")


def migrate_v4(connection):
    """Idempotent schema 3 -> 4 upgrade. Existing scans stay undecided (posture NULL) until decided
    from their stored coverage; no report is read. Scans stored at schema 3 have no `files_scanned`
    in that coverage, so their not-applicable producers count as missing (see posture.missing)."""
    present = {column["name"] for column in inspect(connection).get_columns("scans")}
    if "posture" not in present:
        kind = Base.metadata.tables["scans"].c.posture.type.compile(dialect=connection.dialect)
        connection.exec_driver_sql(f"ALTER TABLE scans ADD COLUMN posture {kind}")
    for index in Base.metadata.tables["scans"].indexes:
        if index.name in V4_INDEXES:
            connection.execute(CreateIndex(index, if_not_exists=True))


def migrate_v5(connection):
    """Idempotent schema 4 -> 5 upgrade (#112): skipped schedule runs, truncated streams, the owners snapshot of
    finding history, filled from the first finding of each row's last-seen scan, and the retention index. The
    new tables come from create_all."""
    inspector = inspect(connection)
    for name, columns in V5_COLUMNS.items():
        table = Base.metadata.tables[name]
        present = {column["name"] for column in inspector.get_columns(name)}
        for column, suffix in columns:
            if column not in present:
                kind = table.c[column].type.compile(dialect=connection.dialect)
                connection.exec_driver_sql(f"ALTER TABLE {name} ADD COLUMN {column} {kind}{suffix}")
    connection.exec_driver_sql("""
        UPDATE finding_history SET owners = (
            SELECT f.owners FROM findings f
            WHERE f.project_id = finding_history.project_id AND f.fingerprint = finding_history.fingerprint
              AND f.scan_id = finding_history.last_seen_scan_id
            ORDER BY f.position LIMIT 1)
        WHERE owners IS NULL
    """)
    for index in Base.metadata.tables["scans"].indexes:
        if index.name in V5_INDEXES:
            connection.execute(CreateIndex(index, if_not_exists=True))
    if connection.dialect.name == "sqlite":
        for table in ("scans", "jobs"):
            connection.exec_driver_sql(
                f"INSERT INTO crab_sequences (name, last_id) SELECT '{table}', (SELECT COALESCE(MAX(id), 0) FROM "
                f"{table}) WHERE NOT EXISTS (SELECT 1 FROM crab_sequences WHERE name = '{table}')")


def schema_version(factory):
    with factory() as session:
        return session.scalar(select(SchemaInfo.version).where(SchemaInfo.id == 1))

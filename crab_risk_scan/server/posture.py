"""Posture scan: the scan whose figures a project's dashboard shows.

A newer scan replaces the posture scan only when it evaluated every producer the posture scan
evaluated, so a job that ran fewer engines, or whose engines failed, cannot zero the dashboard.
Each scan's decision is stored in `scans.posture`: True replaced the posture, False did not, NULL
is undecided. Undecided rows always follow every decided row of their project. They come from the
schema 4 upgrade and are decided in id order from the stored coverage, by the next upload of the
project and by the schedule loop.
"""
from sqlalchemy import func, select, update

from ..engines import REGISTRY
from ..policy import builtin_unevaluated
from .db import Scan
from .service import ApiError, lock_project

# Image scans depend on the run's --image input, not on the repository, so they never hold posture.
ENGINE_PRODUCERS = frozenset(engine.producer for engine in REGISTRY.values()) - {"trivy-image"}
KNOWN_PRODUCERS = ENGINE_PRODUCERS | {"crab"}
EVALUATED = frozenset({"complete", "partial"})
NEUTRAL = frozenset({"not_applicable", "no_packages"})
BATCH = 500
TICK_BUDGET = 2000
COLUMNS = (Scan.id, Scan.branch, Scan.target, Scan.repository, Scan.scan_root, Scan.posture, Scan.coverage)


def signature(coverage):
    """(evaluated, neutral, files) of a scan from its stored coverage subset.

    Only engine imports of known producers count, so report and manifest attachments, which CI adds
    on some builds only, and producer names from untrusted uploads never decide posture. An engine
    is evaluated when each of its imports completed or partly completed, and neutral when it was
    skipped because the target had nothing for it. The built-in rules are evaluated unless an error
    names `crab` or a built-in family lacked its parser. A scan of zero files evaluated nothing.
    """
    if not isinstance(coverage, dict):
        return frozenset(), frozenset(), None
    files = coverage.get("files_scanned")
    files = files if type(files) is int else None
    if files == 0:
        return frozenset(), frozenset(), files
    statuses = {}
    for entry in coverage.get("imports") or []:
        if (isinstance(entry, dict) and entry.get("origin") == "engine"
                and entry.get("producer") in ENGINE_PRODUCERS):
            statuses.setdefault(entry["producer"], []).append(entry)
    evaluated, neutral = set(), set()
    for producer, entries in statuses.items():
        if all(entry.get("status") in EVALUATED for entry in entries):
            evaluated.add(producer)
        elif all(entry.get("status") == "skipped" and entry.get("reason") in NEUTRAL for entry in entries):
            neutral.add(producer)
    errors = coverage.get("errors") or []
    try:
        unevaluated = builtin_unevaluated(coverage)
    except (AttributeError, KeyError, TypeError):
        unevaluated = True
    if not unevaluated and not any(isinstance(error, dict) and error.get("producer") == "crab" for error in errors):
        evaluated.add("crab")
    return frozenset(evaluated), frozenset(neutral), files


def eligible(branch, default_branch):
    """Scans without a branch count toward the default branch, as job scans carry none yet (#138)."""
    return default_branch is None or branch is None or branch == default_branch


def missing(row, current):
    """Producers the posture scan `current` evaluated that `row` did not. A producer the newer scan
    skipped as not applicable still counts as covered when the scan read files in the same scope,
    so a repository can drop its last Terraform or lock file without freezing posture. Scans stored
    at schema 3 did not record `files_scanned`, so for them such a producer counts as missing."""
    evaluated, neutral, files = signature(row.coverage)
    required = signature(current.coverage)[0]
    same_scope = (row.target, row.repository, row.scan_root) == (current.target, current.repository,
                                                                 current.scan_root)
    return sorted(producer for producer in required - evaluated
                  if not (producer in neutral and files and same_scope))


def qualifies(row, current, default_branch):
    """Whether scan `row` replaces the posture scan `current` (None when the project has none)."""
    if current is None:
        return True
    if not eligible(row.branch, default_branch):
        return False
    if not eligible(current.branch, default_branch):
        return True
    return not missing(row, current)


def decide(db, project, limit=None):
    """Decide up to `limit` (default BATCH) undecided scans of a project in id order; the caller holds
    the project lock. Stops at a scan stored before schema 3 that history processing has not prepared
    yet. Returns the number of scans decided."""
    limit = BATCH if limit is None else limit
    rows = db.execute(select(*COLUMNS).where(Scan.project_id == project.id, Scan.posture.is_(None))
                      .order_by(Scan.id).limit(limit)).all()
    if not rows:
        return 0
    current = db.execute(select(*COLUMNS).where(Scan.project_id == project.id, Scan.posture.is_(True),
                                                Scan.id < rows[0].id).order_by(Scan.id.desc()).limit(1)).first()
    chosen, rejected = [], []
    for row in rows:
        if row.coverage is None:
            break
        if qualifies(row, current, project.default_branch):
            chosen.append(row.id)
            current = row
        else:
            rejected.append(row.id)
    for ids, value in ((chosen, True), (rejected, False)):
        if ids:
            db.execute(update(Scan).where(Scan.id.in_(ids)).values(posture=value)
                       .execution_options(synchronize_session=False))
    return len(chosen) + len(rejected)


def process_pending(db, budget=TICK_BUDGET):
    """Scheduler entry point: decide undecided scans of every project within a budget."""
    projects = sorted(set(db.scalars(select(Scan.project_id).where(Scan.posture.is_(None)).distinct())))
    db.commit()
    start = budget
    for project_id in projects:
        while budget > 0:
            project = lock_project(db, project_id)
            done = decide(db, project, min(BATCH, budget)) if project is not None else 0
            db.commit()
            budget -= done
            if done == 0 or done < BATCH:
                break
    return start - budget


def choose(db, project, scan_id):
    """Make a scan the posture scan and decide every later scan against it again (maintainer override
    for a posture that no newer scan can replace, e.g. after an engine left the runner image)."""
    lock_project(db, project.id)
    scan = db.scalar(select(Scan.id).where(Scan.id == scan_id, Scan.project_id == project.id))
    if scan is None:
        raise ApiError(404, "scan not found")
    if db.scalar(select(Scan.id).where(Scan.project_id == project.id, Scan.posture.is_(None),
                                       Scan.id < scan_id).limit(1)) is not None:
        raise ApiError(409, "older scans are still waiting for a posture decision; try again later")
    db.execute(update(Scan).where(Scan.id == scan_id).values(posture=True)
               .execution_options(synchronize_session=False))
    db.execute(update(Scan).where(Scan.project_id == project.id, Scan.id > scan_id).values(posture=None)
               .execution_options(synchronize_session=False))
    # Decide every later scan now, so no undecided later scan stands in for the choice on dashboards.
    while decide(db, project) == BATCH:
        pass
    if db.scalar(select(Scan.id).where(Scan.project_id == project.id, Scan.posture.is_(None)).limit(1)) is not None:
        # A later scan stored before schema 3 still waits for history processing to prepare its coverage.
        db.rollback()
        raise ApiError(409, "later scans are still waiting for history processing; try again later")


def withdraw(db, project):
    """Decide again, after the project's posture scan was deleted, every scan after the newest remaining posture
    scan, or every scan when none remains, as `decide` would have without the deleted scan. Earlier decisions,
    including a maintainer's choice, stand. The caller holds the project lock; scans waiting for history
    processing stay undecided for the schedule loop."""
    previous = db.scalar(select(func.max(Scan.id)).where(Scan.project_id == project.id, Scan.posture.is_(True)))
    db.execute(update(Scan).where(Scan.project_id == project.id, Scan.id > (previous or 0)).values(posture=None)
               .execution_options(synchronize_session=False))
    while decide(db, project) == BATCH:
        pass


def gap(db, project, latest_id, posture_id):
    """Why the dashboard does not show the latest scan, or None when it does."""
    if latest_id is None or posture_id is None or latest_id == posture_id:
        return None
    rows = {row.id: row for row in db.execute(select(*COLUMNS).where(Scan.id.in_((latest_id, posture_id))))}
    latest, current = rows.get(latest_id), rows.get(posture_id)
    if latest is None or current is None:
        return None
    reasons = []
    if not eligible(latest.branch, project.default_branch):
        reasons.append("branch")
    absent = missing(latest, current)
    if absent:
        reasons.append("missing_producers")
    return {"reasons": reasons, "missing_producers": absent}


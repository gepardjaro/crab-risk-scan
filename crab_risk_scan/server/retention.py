"""Retention and deletion of stored scans and finished jobs (#112).

Retention is off until configured (CRAB_RETAIN_SCANS, CRAB_RETAIN_JOB_DAYS); the schedule loop applies it in
bounded, committed batches. Deleting scans never rewrites finding history: their streams become truncated
(see history.py) and the coverage that history rows still verify absences against is kept. Lock order: the
project, then job rows in id order, then scans; job pruning also locks job rows before it detaches scans.
"""
from datetime import timedelta

from sqlalchemy import delete, exists, func, insert, select, update

from . import history, posture
from .db import FindingHistory, HistoryCoverage, HistoryStream, Job, Scan, Schedule, Worker, utcnow
from .service import ApiError, lock_project

FINISHED = ("succeeded", "failed", "cancelled")
SCAN_BUDGET = 100
JOB_BATCH = 500
JOB_BATCHES = 10


def prune(db, settings, now=None):
    """Schedule loop entry point; returns (scans deleted, jobs deleted)."""
    scans = prune_scans(db, settings.retain_scans) if settings.retain_scans else 0
    jobs = prune_jobs(db, settings.retain_job_days, now) if settings.retain_job_days else 0
    return scans, jobs


# Scans ----------------------------------------------------------------------------------------

def prune_scans(db, keep, budget=SCAN_BUDGET):
    """Delete up to `budget` scans beyond the newest `keep` of each project branch, in scan-list order. Each
    project keeps its newest scan, its posture scan and undecided scans; a project waits while finding history
    has pending scans or stale streams. Commits per project; returns the number of scans deleted."""
    crowded = set(db.scalars(select(Scan.project_id).group_by(Scan.project_id, Scan.branch)
                             .having(func.count() > keep)))
    db.commit()
    deleted = 0
    for project_id in sorted(crowded):
        if deleted >= budget:
            break
        if lock_project(db, project_id) is not None and not history.has_pending(db, project_id):
            deleted += remove_scans(db, project_id, expired_scans(db, project_id, keep, budget - deleted))
        db.commit()
    return deleted


def expired_scans(db, project_id, keep, limit):
    """Ids of the project's scans that retention may delete, oldest first."""
    rank = func.row_number().over(partition_by=Scan.branch, order_by=(Scan.created_at.desc(), Scan.id.desc()))
    ranked = select(Scan.id, Scan.posture, rank.label("rank")).where(Scan.project_id == project_id).subquery()
    newest = select(func.max(Scan.id)).where(Scan.project_id == project_id).scalar_subquery()
    current = select(func.max(Scan.id)).where(Scan.project_id == project_id, Scan.posture.is_(True)).scalar_subquery()
    return db.scalars(select(ranked.c.id).where(ranked.c.rank > keep, ranked.c.posture.is_not(None),
                                                ranked.c.id != newest, ranked.c.id != func.coalesce(current, 0))
                      .order_by(ranked.c.id).limit(limit)).all()


def remove_scans(db, project_id, ids):
    """Delete attached scans of one locked project with their findings: truncate their streams, keep the coverage
    that history rows verify absences against, detach their jobs. Returns the number deleted."""
    if not ids:
        return 0
    rows = db.execute(select(Scan.id, Scan.stream_id, Scan.job_id).where(Scan.id.in_(ids))).all()
    streams = {row.stream_id for row in rows}
    for stream in db.scalars(select(HistoryStream).where(HistoryStream.id.in_(streams))
                             .execution_options(populate_existing=True)):
        history.truncate(db, stream)
    reference = func.coalesce(FindingHistory.baseline_scan_id, FindingHistory.last_seen_scan_id)
    # Copied inside the database: coverage holds every import and error of a report.
    needed = select(reference).where(FindingHistory.stream_id.in_(streams), reference.in_(ids))
    db.execute(insert(HistoryCoverage).from_select(["scan_id", "stream_id", "coverage"], select(
        Scan.id, Scan.stream_id, Scan.coverage).where(Scan.id.in_(needed))))
    detach_jobs(db, [row.job_id for row in rows if row.job_id is not None])
    db.execute(delete(Scan).where(Scan.id.in_(ids)).execution_options(synchronize_session=False))
    # Coverage kept earlier that no row of the project verifies against any more: its rows moved to newer scans.
    db.execute(delete(HistoryCoverage).where(
        HistoryCoverage.stream_id.in_(select(HistoryStream.id).where(HistoryStream.project_id == project_id)),
        ~exists().where(FindingHistory.stream_id == HistoryCoverage.stream_id, reference == HistoryCoverage.scan_id),
    ).execution_options(synchronize_session=False))
    return len(rows)


def detach_jobs(db, job_ids):
    """Clear the scan of jobs whose scan is being deleted, locking them in id order first."""
    if job_ids:
        locked = db.scalars(select(Job.id).where(Job.id.in_(job_ids)).order_by(Job.id).with_for_update()).all()
        db.execute(update(Job).where(Job.id.in_(locked)).values(scan_id=None)
                   .execution_options(synchronize_session=False))


def delete_scan(db, project, scan_id):
    """Delete one scan of `project` with its findings, report and SBOM. The finding history of its stream is then
    recalculated from the stream's remaining scans, which in a truncated stream forgets what history learned
    from scans retention deleted. Deleting the posture scan decides the later scans again."""
    lock_project(db, project.id)
    scan = db.execute(select(Scan.id, Scan.stream_id, Scan.job_id).where(Scan.id == scan_id)).first()
    if scan is None:
        raise ApiError(404, "scan not found")
    current = db.scalar(select(func.max(Scan.id)).where(Scan.project_id == project.id, Scan.posture.is_(True)))
    detach_jobs(db, [scan.job_id] if scan.job_id is not None else [])
    db.execute(delete(Scan).where(Scan.id == scan_id).execution_options(synchronize_session=False))
    if scan.stream_id is not None:
        stream = db.scalar(select(HistoryStream).where(HistoryStream.id == scan.stream_id)
                           .execution_options(populate_existing=True))
        if db.scalar(select(Scan.id).where(Scan.stream_id == stream.id).limit(1)) is None:
            db.execute(delete(HistoryStream).where(HistoryStream.id == stream.id)
                       .execution_options(synchronize_session=False))
        else:
            history.rebuild(db, stream)
    if scan_id == current:
        posture.withdraw(db, project)


# Jobs -----------------------------------------------------------------------------------------

def prune_jobs(db, days, now=None, batches=JOB_BATCHES):
    """Delete up to `batches` batches of jobs that finished more than `days` ago, except each schedule's last job.
    Jobs without a finish time stay. Scans and workers keep no link to a deleted job. Returns the count."""
    horizon = (now or utcnow()) - timedelta(days=days)
    expired = select(Job.id).where(Job.status.in_(FINISHED), Job.finished_at < horizon,
                                   ~exists().where(Schedule.last_job_id == Job.id))
    deleted = 0
    for _ in range(batches):
        ids = db.scalars(expired.order_by(Job.id).limit(JOB_BATCH).with_for_update()).all()
        if ids:
            db.execute(update(Scan).where(Scan.job_id.in_(ids)).values(job_id=None)
                       .execution_options(synchronize_session=False))
            db.execute(update(Worker).where(Worker.current_job_id.in_(ids)).values(current_job_id=None)
                       .execution_options(synchronize_session=False))
            deleted += db.execute(delete(Job).where(Job.id.in_(ids))
                                  .execution_options(synchronize_session=False)).rowcount
        db.commit()
        if len(ids) < JOB_BATCH:
            break
    return deleted

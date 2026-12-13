"""Background maintenance loop: lease expiry, sign-in failure pruning, scheduled scan enqueueing,
finding history for pending scans, posture decisions for undecided scans and retention."""
import logging
import threading

from . import posture, retention
from .history import process_pending
from .service import enqueue_due, prune_login_failures, requeue_expired

log = logging.getLogger("crab_risk_scan.server")


class Scheduler:
    """Runs `tick` every `interval` seconds on a daemon thread until stopped."""

    def __init__(self, sessions, settings):
        self.sessions = sessions
        self.settings = settings
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="crab-scheduler", daemon=True)

    def tick(self):
        with self.sessions() as db:
            requeued, failed = requeue_expired(db)
            pruned = prune_login_failures(db, self.settings)
            db.commit()
            if requeued or failed:
                log.info("lease expiry: %d jobs requeued, %d failed", requeued, failed)
            if pruned:
                log.info("pruned %d expired sign-in failure records", pruned)
        with self.sessions() as db:
            created = enqueue_due(db, self.settings)
            if created:
                log.info("scheduler enqueued %d jobs", len(created))
        with self.sessions() as db:
            processed = process_pending(db)
            if processed:
                log.info("finding history processed %d pending scans or stream replays", processed)
        with self.sessions() as db:
            decided = posture.process_pending(db)
            if decided:
                log.info("posture decided for %d scans", decided)
        with self.sessions() as db:
            scans, jobs = retention.prune(db, self.settings)
            if scans or jobs:
                log.info("retention deleted %d scans and %d finished jobs", scans, jobs)
        return created

    def _run(self):
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - keep the loop alive across transient database errors
                log.exception("scheduler tick failed")
            self._stop.wait(self.settings.scheduler_interval)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)

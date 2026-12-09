"""Pure remediation deadline calculations over existing finding history.

No deadline is inferred for unstable identities or incomplete history. Review
decisions do not reset the clock, and an unverified absence is not a fix.
"""
from datetime import datetime, timedelta, timezone

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def validate_windows(windows):
    """Validate opt-in severity -> calendar days; omitted severities have no SLA."""
    if not isinstance(windows, dict):
        raise ValueError("remediation windows must be an object")
    for level, days in windows.items():
        if level not in SEVERITIES or type(days) is not int or not 1 <= days <= 3650:
            raise ValueError("remediation windows require known severities and 1–3650 integer days")
    return dict(windows)


def _utc(value):
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("history timestamp must include a timezone")
    return moment.astimezone(timezone.utc)


def deadline(entry, windows, now, *, pending=False):
    """Calculate the current episode's SLA from a history API entry.

    A verified resolution ends an episode; a verified recurrence restarts it.
    An active review suspends overdue classification but not the underlying age.
    Reviews expire at the beginning of the specified UTC calendar date.
    """
    if now.tzinfo is None:
        raise ValueError("now must include a timezone")
    now = now.astimezone(timezone.utc)
    result = {"started_at": None, "due_at": None, "age_days": None,
              "overdue": None, "state": "insufficient_history"}
    if pending or entry.get("identity") != "stable":
        return result
    days = windows.get(entry["severity"])
    if days is None:
        return dict(result, state="not_configured")
    if entry["status"] == "resolved":
        return dict(result, state="resolved", overdue=False)
    first = entry.get("first_seen")
    if not first:
        return result
    start = _utc(first["at"])
    if entry.get("reopened"):
        reopened = [event for event in entry.get("events", []) if event["event"] == "reopened"]
        if not reopened:
            return result
        start = _utc(reopened[-1]["at"])
    if start > now:
        return result
    due = start + timedelta(days=days)
    review = entry.get("review") or {}
    expires = review.get("expires")
    reviewed = review.get("status") in ("accepted", "false_positive", "not_affected")
    active = reviewed and (expires is None or expires > now.date().isoformat())
    state = "reviewed" if active else ("overdue" if now >= due else "within_window")
    return {"started_at": start.isoformat(), "due_at": due.isoformat(),
            "age_days": (now - start).days, "overdue": not active and now >= due, "state": state}

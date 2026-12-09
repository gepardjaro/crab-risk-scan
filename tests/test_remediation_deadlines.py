import unittest
from datetime import datetime, timezone

from crab_risk_scan.server.remediation_deadlines import deadline, validate_windows


class DeadlineTests(unittest.TestCase):
    def setUp(self):
        self.entry = {"identity": "stable", "status": "open", "severity": "high",
                      "first_seen": {"at": "2026-01-01T00:00:00Z"},
                      "reopened": 0, "events": [], "review": None}
        self.now = datetime(2026, 1, 8, tzinfo=timezone.utc)
        self.windows = {"high": 7}

    def evaluate(self, **kwargs):
        return deadline(self.entry, self.windows, self.now, **kwargs)

    def test_exact_boundary_and_unverified_absence(self):
        self.assertTrue(self.evaluate()["overdue"])
        self.entry["status"] = "unverified"
        self.assertTrue(self.evaluate()["overdue"])
        self.assertEqual(self.evaluate()["age_days"], 7)

    def test_reopened_episode(self):
        self.entry.update(reopened=1, events=[{"event": "reopened", "at": "2026-01-06T00:00:00Z"}])
        self.assertEqual(self.evaluate()["age_days"], 2)
        self.assertFalse(self.evaluate()["overdue"])

    def test_review_expiry_does_not_reset_age(self):
        self.entry["review"] = {"status": "accepted", "expires": "2026-01-08"}
        self.assertEqual(self.evaluate()["state"], "reviewed")
        self.entry["review"]["expires"] = "2026-01-07"
        self.assertTrue(self.evaluate()["overdue"])

    def test_unknown_history(self):
        self.assertIsNone(self.evaluate(pending=True)["overdue"])
        self.entry["identity"] = "tracking"
        self.assertIsNone(self.evaluate()["overdue"])

    def test_resolved_and_unconfigured(self):
        self.entry["status"] = "resolved"
        self.assertEqual(self.evaluate()["state"], "resolved")
        self.windows = {}
        self.assertEqual(self.evaluate()["state"], "not_configured")

    def test_validate(self):
        self.assertEqual(validate_windows({"high": 7}), {"high": 7})
        for invalid in ([], {"high": True}, {"high": 0}, {"high": 3651}, {"other": 1}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_windows(invalid)

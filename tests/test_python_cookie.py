import unittest
import tempfile
from pathlib import Path

from crab_risk_scan.pipeline import scan


class PythonEncoding(unittest.TestCase):
    def test_invalid_cookie_is_an_error_without_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_bytes(b"# coding: SYNTHETIC_CANARY\n")
            result = scan(root)
            self.assertEqual(len(result["errors"]), 1)
            self.assertNotIn("SYNTHETIC_CANARY", str(result))

    def test_latin1_cookie(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_bytes(b"# coding: latin-1\n# caf\xe9\nssl._create_unverified_context()")
            result = scan(root)
            self.assertEqual(result["errors"], [])
            self.assertEqual([hit["line"] for hit in result["findings"]], [3])

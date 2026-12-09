"""Schema validation for consumers of saved reports (server and remediation extras)."""
from functools import lru_cache
import json
from pathlib import Path

from jsonschema import Draft202012Validator


@lru_cache(maxsize=1)
def report_validator():
    schema = Path(__file__).with_name("schemas") / "report-v3.schema.json"
    return Draft202012Validator(json.loads(schema.read_bytes()))

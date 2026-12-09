"""Schema validation for consumers of saved reports (server, remediation and analysis extras)."""
from functools import lru_cache
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).with_name("schemas")


def _schema(name):
    return json.loads((SCHEMAS / name).read_bytes())


@lru_cache(maxsize=1)
def report_validator():
    return Draft202012Validator(_schema("report-v3.schema.json"))


@lru_cache(maxsize=1)
def analysis_validator():
    # analysis-v1 reuses report-v3 definitions; resolve them from the packaged file, never the network.
    report = _schema("report-v3.schema.json")
    registry = Registry().with_resource(report["$id"], Resource.from_contents(report))
    return Draft202012Validator(_schema("analysis-v1.schema.json"), registry=registry)

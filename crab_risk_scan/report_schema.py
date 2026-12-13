"""Validate saved schema-3 reports with the standard library, for `gate`, `report` and `--new-since`.

The core cannot depend on jsonschema. `mismatch` implements the Draft 2020-12 keywords that
report-v3.schema.json uses (KEYWORDS) with jsonschema's semantics: booleans are not numbers, 1.0 is
an integer, const, enum and uniqueItems compare JSON values, and pattern searches with Python `re`,
as the schema's `(?!\\n)$` anchors expect. `validate` also refuses finding evidence that `gate` and
the renderers read but the schema leaves optional. Messages name a JSON path and a keyword or field,
never a value or an unexpected property name: saved reports may hold sensitive data."""
from datetime import date
from functools import lru_cache
import json
from pathlib import Path
import re

SCHEMA = Path(__file__).with_name("schemas") / "report-v3.schema.json"
KEYWORDS = frozenset((
    "$ref", "type", "const", "enum", "required", "additionalProperties", "properties", "minItems", "maxItems",
    "items", "uniqueItems", "minLength", "maxLength", "pattern", "minimum", "maximum", "allOf", "anyOf",
    "oneOf", "not", "if", "then", "else"))
# Keywords that validation ignores: annotations and the $defs container.
ANNOTATIONS = frozenset(("$schema", "$id", "$defs", "title", "description"))

_TYPES = {dict: frozenset(("object",)), list: frozenset(("array",)), str: frozenset(("string",)),
          bool: frozenset(("boolean",)), type(None): frozenset(("null",)), int: frozenset(("integer", "number")),
          float: frozenset(("number",))}
_INTEGRAL = _TYPES[int]
_NUMBERS = (int, float)


class Mismatch(Exception):
    """The first failing keyword; `path` collects the instance location, innermost first."""

    def __init__(self, keyword):
        super().__init__(keyword)
        self.keyword = keyword
        self.path = []


def _types(value):
    return _INTEGRAL if type(value) is float and value.is_integer() else _TYPES[type(value)]


def _key(value):
    """Hashable JSON value: booleans differ from numbers and 1 equals 1.0, as JSON Schema requires."""
    kind = type(value)
    if kind is dict:
        return dict, frozenset((name, _key(item)) for name, item in value.items())
    if kind is list:
        return list, tuple(map(_key, value))
    return (float, value) if kind in _NUMBERS else (kind, value)


def _valid(check, value):
    try:
        check(value)
    except Mismatch:
        return False
    return True


def _fail(keyword):
    raise Mismatch(keyword)


def _membership(keyword, values):
    """The const or enum check. Unless a permitted value is a container, a container fails without being walked."""
    keys = frozenset(map(_key, values))
    containers = any(type(value) in (dict, list) for value in values)

    def check(value):
        if (not containers and type(value) in (dict, list)) or _key(value) not in keys:
            _fail(keyword)

    return check


class Compiler:
    """Compile each subschema once into a check that raises Mismatch at the first failing keyword.

    Keywords run in a fixed order: `type` before the keywords that inspect values, `items` before
    `uniqueItems`. Only declared properties are descended into, so recursion follows the schema.
    The steps of one subschema share a generator scope: each closes over a name of its own."""

    def __init__(self, root):
        self.root = root
        self.checks = {}

    def resolve(self, ref):
        node = self.root
        for part in ref.removeprefix("#/").split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node

    def compile(self, schema):
        check = self.checks.get(id(schema))
        if check is None:
            steps = []

            def check(value):
                for step in steps:
                    step(value)

            # Registered before its subschemas compile, so a recursive $ref reuses it.
            self.checks[id(schema)] = check
            steps.extend(self.steps(schema))
        return check

    def steps(self, schema):
        if schema is True:
            return
        if schema is False:
            yield lambda value: _fail("false")
            return
        if "$ref" in schema:
            yield self.compile(self.resolve(schema["$ref"]))
        if "type" in schema:
            allowed = frozenset([schema["type"]] if isinstance(schema["type"], str) else schema["type"])
            yield lambda value: allowed.isdisjoint(_types(value)) and _fail("type")
        if "const" in schema:
            yield _membership("const", [schema["const"]])
        if "enum" in schema:
            yield _membership("enum", schema["enum"])
        yield from self.object_steps(schema)
        yield from self.array_steps(schema)
        yield from self.scalar_steps(schema)
        yield from self.applicator_steps(schema)

    def object_steps(self, schema):
        if "required" in schema:
            required = frozenset(schema["required"])
            yield lambda value: type(value) is dict and not value.keys() >= required and _fail("required")
        declared = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        if extra is not True:
            if extra is not False:
                raise NotImplementedError("additionalProperties must be a boolean")
            names = frozenset(declared)
            yield lambda value: type(value) is dict and not names.issuperset(value) and _fail("additionalProperties")
        if declared:
            checks = {name: self.compile(sub) for name, sub in declared.items()}

            def properties(value):
                if type(value) is dict:
                    for name, item in value.items():
                        if (check := checks.get(name)) is not None:
                            try:
                                check(item)
                            except Mismatch as exc:
                                exc.path.append(name)
                                raise

            yield properties

    def array_steps(self, schema):
        if "minItems" in schema:
            min_items = schema["minItems"]
            yield lambda value: type(value) is list and len(value) < min_items and _fail("minItems")
        if "maxItems" in schema:
            max_items = schema["maxItems"]
            yield lambda value: type(value) is list and len(value) > max_items and _fail("maxItems")
        if "items" in schema:
            item_check = self.compile(schema["items"])

            def items(value):
                if type(value) is list:
                    for index, item in enumerate(value):
                        try:
                            item_check(item)
                        except Mismatch as exc:
                            exc.path.append(index)
                            raise

            yield items
        if schema.get("uniqueItems"):
            yield lambda value: (type(value) is list and len(set(map(_key, value))) != len(value)
                                 and _fail("uniqueItems"))

    def scalar_steps(self, schema):
        if "minLength" in schema:
            min_length = schema["minLength"]
            yield lambda value: type(value) is str and len(value) < min_length and _fail("minLength")
        if "maxLength" in schema:
            max_length = schema["maxLength"]
            yield lambda value: type(value) is str and len(value) > max_length and _fail("maxLength")
        if "pattern" in schema:
            search = re.compile(schema["pattern"]).search
            yield lambda value: type(value) is str and search(value) is None and _fail("pattern")
        if "minimum" in schema:
            minimum = schema["minimum"]
            yield lambda value: type(value) in _NUMBERS and value < minimum and _fail("minimum")
        if "maximum" in schema:
            maximum = schema["maximum"]
            yield lambda value: type(value) in _NUMBERS and value > maximum and _fail("maximum")

    def applicator_steps(self, schema):
        for sub in schema.get("allOf", ()):
            yield self.compile(sub)
        if "anyOf" in schema:
            any_of = [self.compile(sub) for sub in schema["anyOf"]]
            yield lambda value: not any(_valid(option, value) for option in any_of) and _fail("anyOf")
        if "oneOf" in schema:
            one_of = [self.compile(sub) for sub in schema["oneOf"]]
            yield lambda value: sum(_valid(option, value) for option in one_of) != 1 and _fail("oneOf")
        if "not" in schema:
            negated = self.compile(schema["not"])
            yield lambda value: _valid(negated, value) and _fail("not")
        if "if" in schema:
            condition = self.compile(schema["if"])
            then = self.compile(schema["then"]) if "then" in schema else None
            otherwise = self.compile(schema["else"]) if "else" in schema else None

            def conditional(value):
                branch = then if _valid(condition, value) else otherwise
                if branch is not None:
                    branch(value)

            yield conditional


@lru_cache(maxsize=1)
def report_check():
    schema = json.loads(SCHEMA.read_bytes())
    return Compiler(schema).compile(schema)


def location(path):
    return "/" + "/".join(map(str, path))


def mismatch(report):
    """(JSON path, keyword) of the first place where `report` departs from report-v3.schema.json, or None."""
    try:
        report_check()(report)
    except Mismatch as exc:
        return location(reversed(exc.path)), exc.keyword
    return None


def missing_evidence(report):
    """(JSON path, field) of the first finding evidence that consumers need but the schema leaves optional.

    CRAB writes each of these fields together with the evidence that needs it; the renderers and
    re-evaluation read them without a fallback."""
    for index, hit in enumerate(report["findings"]):
        if (secret := hit.get("image_secret")) is not None:
            if "image_digest" not in hit:
                return location(("findings", index)), "image_digest"
            if "layer" in secret:
                for name in ("member", "safe_path"):
                    if name not in secret:
                        return location(("findings", index, "image_secret")), name
        if "rendered_compose" in hit and "resource" not in hit:
            return location(("findings", index)), "resource"
    return None


def invalid_date(report):
    """JSON path of the first saved exception expiry that is not a calendar date, or None.

    The schema checks only the YYYY-MM-DD form; re-evaluation parses the date to expire the exception."""
    for index, hit in enumerate(report["findings"]):
        if (expires := hit.get("exception", {}).get("expires")) is not None:
            try:
                date.fromisoformat(expires)
            except ValueError:
                return location(("findings", index, "exception", "expires"))
    return None


def validate(report):
    """Raise ValueError when a saved report does not match schema 3 or lacks evidence consumers read."""
    if found := mismatch(report):
        raise ValueError("report does not match schema 3 at %s (%s)" % found)
    if found := missing_evidence(report):
        raise ValueError("report evidence is incomplete at %s (%s)" % found)
    if found := invalid_date(report):
        raise ValueError(f"report date is invalid at {found}")

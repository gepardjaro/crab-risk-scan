"""Offline OS lifecycle evidence from verified archive layers and trusted dated data."""
from datetime import date
from pathlib import Path
import re
import tarfile

from .evidence import load_json, network_path

_LABEL = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_SOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_PATHS = ("etc/os-release", "usr/lib/os-release")
_REGULAR = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE)


def _date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("invalid lifecycle date")
    return date.fromisoformat(value)


def parse(doc):
    if (not isinstance(doc, dict) or set(doc) != {"version", "source", "as_of", "releases"}
            or type(doc["version"]) is not int or doc["version"] != 1
            or not isinstance(doc["source"], str) or not _SOURCE.fullmatch(doc["source"])
            or not isinstance(doc["releases"], list) or len(doc["releases"]) > 4096):
        raise ValueError("invalid lifecycle data")
    releases = {}
    for row in doc["releases"]:
        if not isinstance(row, dict) or set(row) != {"family", "version", "end_of_support"}:
            raise ValueError("invalid lifecycle data")
        family, version = row["family"], row["version"]
        if not all(isinstance(v, str) and _LABEL.fullmatch(v) for v in (family, version)):
            raise ValueError("invalid lifecycle data")
        key = family, version
        if key in releases:
            raise ValueError("ambiguous lifecycle data")
        releases[key] = _date(row["end_of_support"])
    return doc["source"], _date(doc["as_of"]), releases


def load(path, root):
    try:
        if network_path(str(path)) or Path(path).resolve().is_relative_to(root.resolve()):
            raise ValueError()
        return parse(load_json(path, 1024 * 1024))
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        raise ValueError("invalid lifecycle data (use a trusted file outside the checkout)") from None


def os_release(raw):
    """Parse only literal ID and VERSION_ID; do not evaluate shell syntax."""
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return None
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if key not in ("ID", "VERSION_ID"):
            continue
        if not sep or key in values:
            return None
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not _LABEL.fullmatch(value):
            return None
        values[key] = value
    return (values["ID"], values["VERSION_ID"]) if values.keys() >= {"ID", "VERSION_ID"} else None


class OSProbe:
    """Track only OS release paths across layer overlay operations. No filesystem extraction."""
    def __init__(self):
        self.state = {}
        self.changes = {}
        self.removed = set()

    def start_layer(self, index):
        self.changes = {}
        self.removed = set()

    def capture(self, name, kind, size):
        return name in _PATHS and kind in _REGULAR and size <= 65536

    def member(self, name, kind, link, size, data):
        parent, _, base = name.rpartition("/")
        if base.startswith(".wh."):
            if base == ".wh..wh..opq":
                self.removed.update(p for p in _PATHS if not parent or p.startswith(parent + "/"))
            else:
                removed = (parent + "/" if parent else "") + base[4:]
                self.removed.update(p for p in _PATHS if p == removed or p.startswith(removed + "/"))
            return
        if name in _PATHS:
            if kind in _REGULAR:
                self.changes[name] = os_release(data) if data is not None else None
            elif name == _PATHS[0] and kind == tarfile.SYMTYPE and link in ("../usr/lib/os-release", "/usr/lib/os-release"):
                self.changes[name] = "link"
            else:
                self.changes[name] = None
        elif kind != tarfile.DIRTYPE:
            for path in _PATHS:
                if path.startswith(name + "/"):
                    self.changes[path] = None

    def end_layer(self):
        for path in self.removed:
            self.state.pop(path, None)
        self.state.update(self.changes)

    def identity(self):
        if _PATHS[0] in self.state:
            value = self.state[_PATHS[0]]
            return self.state.get(_PATHS[1]) if value == "link" else value
        return self.state.get(_PATHS[1])


def assess(image, probe, data, *, today=None):
    today = today or date.today()
    source, as_of, releases = data
    result = {"status": "unknown", "source": source, "as_of": as_of.isoformat(),
              "evaluated_on": today.isoformat()}
    identity = probe.identity() if image.platform.startswith("linux/") else None
    if isinstance(identity, tuple):
        result.update(family=identity[0], version=identity[1])
    if not identity:
        result["reason"] = "os_identity_unknown"
    elif as_of > today or (today - as_of).days > 90:
        result["reason"] = "lifecycle_data_stale"
    elif identity not in releases:
        result["reason"] = "os_release_not_listed"
    else:
        end = releases[identity]
        result.update(status="eol" if today > end else "supported",
                      end_of_support=end.isoformat(), days_remaining=(end - today).days)
    return result

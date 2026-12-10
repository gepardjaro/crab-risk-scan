"""Service and CODEOWNERS ownership for findings.

Ownership is reporting metadata only: it never enters fingerprints, exceptions, gates or authorization.
Paths are matched as `root_prefix + finding.path`, where the prefix places the scanned directory inside the
ownership root; the stored finding path stays unchanged. A CODEOWNERS file inside the checkout is untrusted
data: it is opened through a link-free walk, bounded in size and rule count, matched segment by segment
without regular-expression backtracking, and only owner-shaped values from it reach the report.
"""
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

SERVICE_MAP_LIMIT = 1024 * 1024
CODEOWNERS_LIMIT = 3 * 1024 * 1024
MAX_SERVICES = 1000
MAX_SERVICE_PATHS = 200
MAX_SERVICE_OWNERS = 50
MAX_RULES = 10_000
MAX_PATTERN = 1024
MAX_OWNER = 256
CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS")
SERVICE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
OWNER = re.compile(r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99})?"
                   r"|[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+", re.ASCII)
SERVICE_STATES = ("matched", "shared", "unmatched", "no_path")
COUNT_KEYS = (*SERVICE_STATES, "unowned")
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class OwnershipError(ValueError):
    """A rejected ownership input. The message is a fixed string without file content."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class Settings:
    """Requested ownership inputs. `root` is the ownership root, `prefix` the scanned directory inside it."""
    root: Path
    prefix: str = ""
    service_map: Path | None = None
    codeowners: str | Path | None = None   # "auto", a file, or None


def no_path():
    return {"service": "no_path", "services": [], "owners": [], "owner_source": None}


# Service map v1.

def _require(condition, reason, message):
    if not condition:
        raise OwnershipError(reason, message)


def _only_keys(value, allowed, where):
    _require(isinstance(value, dict), "invalid_service_map", f"{where} must be a JSON object")
    _require(set(value) <= set(allowed), "invalid_service_map", f"{where} has unsupported keys")


def _no_control(value):
    return not any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in value)


def valid_owner(value):
    return isinstance(value, str) and len(value) <= MAX_OWNER and OWNER.fullmatch(value) is not None


def _service_path(value):
    """A root-relative POSIX path: `dir/` covers a subtree, anything else names one file."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_PATTERN or not _no_control(value):
        return False
    if value.startswith("/") or any(c in value for c in "\\:*?[]{}!"):
        return False
    parts = value[:-1].split("/") if value.endswith("/") else value.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def parse_service_map(doc):
    reason = "invalid_service_map"
    _only_keys(doc, ("version", "services"), "service map")
    _require(type(doc.get("version")) is int and doc["version"] == 1, reason, "service map version must be 1")
    services = doc.get("services")
    _require(isinstance(services, list) and len(services) <= MAX_SERVICES, reason,
             f"services must be an array of at most {MAX_SERVICES} entries")
    result, names = [], set()
    for service in services:
        _only_keys(service, ("name", "paths", "owners"), "a service")
        name = service.get("name")
        _require(isinstance(name, str) and SERVICE_NAME.fullmatch(name), reason,
                 "service names use lowercase letters, digits, '.', '_' and '-' (at most 64)")
        _require(name not in names, reason, "service names must be unique")
        names.add(name)
        paths = service.get("paths")
        _require(isinstance(paths, list) and 0 < len(paths) <= MAX_SERVICE_PATHS, reason,
                 f"service paths must be a non-empty array of at most {MAX_SERVICE_PATHS} entries")
        _require(all(_service_path(p) for p in paths), reason,
                 "service paths must be relative POSIX paths without '..', globs, '\\' or ':'")
        owners = service.get("owners", [])
        _require(isinstance(owners, list) and len(owners) <= MAX_SERVICE_OWNERS, reason,
                 f"service owners must be an array of at most {MAX_SERVICE_OWNERS} entries")
        _require(all(valid_owner(o) for o in owners), reason,
                 "service owners must be @user, @org/team or an email address")
        result.append({"name": name, "paths": list(dict.fromkeys(paths)), "owners": list(dict.fromkeys(owners))})
    return result


def _read_regular(path, limit):
    with open(path, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("expected regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file size limit")
    return raw


def load_service_map(path):
    try:
        raw = _read_regular(path, SERVICE_MAP_LIMIT)
        doc = json.loads(raw, parse_constant=_reject_constant)
    except (OSError, ValueError, RecursionError):
        raise OwnershipError("invalid_service_map", "the service map could not be read as JSON") from None
    services = parse_service_map(doc)
    meta = {"version": 1, "sha256": hashlib.sha256(raw).hexdigest(), "services": len(services)}
    return services, meta


def _reject_constant(value):
    raise ValueError("invalid JSON constant")


# CODEOWNERS.

def _glob(pattern, name):
    """`*` and `?` within one path segment. Linear-space two-pointer matcher: no exponential backtracking."""
    if "*" not in pattern and "?" not in pattern:
        return pattern == name
    p = n = 0
    star = mark = -1
    while n < len(name):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, n
            p += 1
        elif p < len(pattern) and (pattern[p] == "?" or pattern[p] == name[n]):
            p += 1
            n += 1
        elif star != -1:
            p = star + 1
            mark += 1
            n = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


@dataclass(frozen=True)
class Rule:
    segments: tuple
    directory: bool     # trailing `/`: matches only what lies below a matching directory
    cascade: bool       # a matching directory also covers its descendants
    owners: tuple

    def matches(self, parts):
        reached = {0}
        for segment in self.segments:
            if segment == "**":
                reached = set(range(min(reached), len(parts) + 1))
            else:
                reached = {j + 1 for j in reached if j < len(parts) and _glob(segment, parts[j])}
            if not reached:
                return False
        if len(parts) in reached and not self.directory:
            return True
        return (self.directory or self.cascade) and any(0 < j < len(parts) for j in reached)


def compile_pattern(pattern, owners=()):
    """Compile a gitignore-style CODEOWNERS pattern, or return None when it is unusable."""
    anchored = pattern.startswith("/")
    body = pattern.lstrip("/") if anchored else pattern
    directory = body.endswith("/")
    body = body.rstrip("/")
    if not body:
        return None
    anchored = anchored or "/" in body
    segments = body.split("/")
    if any(part in ("", ".", "..") for part in segments):
        return None
    collapsed = []
    for segment in segments:
        if not (segment == "**" and collapsed and collapsed[-1] == "**"):
            collapsed.append(segment)
    if collapsed[-1] == "**":
        # `dir/**` covers everything inside dir; a lone `**` covers everything.
        collapsed.pop()
        directory = bool(collapsed)
        if not collapsed:
            collapsed, anchored = ["*"], False
    if not anchored and collapsed[0] != "**":
        collapsed.insert(0, "**")
    return Rule(tuple(collapsed), directory, collapsed[-1] != "*", tuple(owners))


def _tokens(line):
    """Whitespace-separated tokens up to an unescaped `#` that starts a token. `\\#` is a literal `#`."""
    tokens, current, index = [], [], 0
    while index < len(line):
        char = line[index]
        if char == "\\" and index + 1 < len(line) and line[index + 1] in "# ":
            current.append(line[index + 1])
            index += 2
            continue
        if char in " \t":
            if current:
                tokens.append("".join(current))
                current = []
        elif char == "#" and not current:
            break
        else:
            current.append(char)
        index += 1
    if current:
        tokens.append("".join(current))
    return tokens


def parse_codeowners(text):
    """Return (rules, ignored line count). Raises OwnershipError above the rule limit."""
    rules, ignored = [], 0
    for line in text.splitlines():
        if not line.strip():
            continue
        tokens = _tokens(line.strip())
        if not tokens:
            continue
        pattern, owners = tokens[0], tokens[1:]
        rule = None
        if (len(pattern) <= MAX_PATTERN and _no_control(pattern) and not any(c in pattern for c in "![\\")
                and all(valid_owner(o) for o in owners)):
            rule = compile_pattern(pattern, dict.fromkeys(owners))
        if rule is None:
            ignored += 1
            continue
        rules.append(rule)
        if len(rules) > MAX_RULES:
            raise OwnershipError("invalid_codeowners", f"the CODEOWNERS file has more than {MAX_RULES} rules")
    return rules, ignored


def _unsafe(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE_POINT


def _safe_read(root, relative, limit=CODEOWNERS_LIMIT):
    """At most `limit` + 1 bytes of `root/relative`, or None when absent. No link or junction is followed at
    any level, and the file must be a single-link regular file."""
    parts = relative.split("/")
    try:
        if _PINNED:
            return _read_pinned(root, parts, limit)
        return _read_verified(Path(root), parts, limit)
    except OSError:
        raise OwnershipError("invalid_codeowners", "the CODEOWNERS file could not be read") from None


_UNUSABLE = "the CODEOWNERS file is a link or not a regular file"
_PINNED = os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")


def _inspect(part, dir_fd, last):
    """lstat of one walk component: None when absent or not a directory on the way; raises on links."""
    try:
        info = os.stat(part, dir_fd=dir_fd, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if _unsafe(info):
        raise OwnershipError("invalid_codeowners", _UNUSABLE)
    if not last and not stat.S_ISDIR(info.st_mode):
        return None
    return info


def _same(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _read_pinned(root, parts, limit):
    # POSIX: each parent stays open, so a component swapped for a link after inspection cannot redirect the walk.
    descriptors = []
    try:
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        descriptors.append(parent)
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            info = _inspect(part, parent, last)
            if info is None:
                return None
            if last:
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise OwnershipError("invalid_codeowners", _UNUSABLE)
                flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            else:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            try:
                fd = os.open(part, flags, dir_fd=parent)
            except OSError:   # replaced after inspection
                raise OwnershipError("invalid_codeowners", _UNUSABLE) from None
            descriptors.append(fd)
            opened = os.fstat(fd)
            if not _same(opened, info) or (last and not stat.S_ISREG(opened.st_mode)):
                raise OwnershipError("invalid_codeowners", _UNUSABLE)
            parent = fd
        with os.fdopen(descriptors.pop(), "rb", buffering=0) as stream:
            return stream.read(limit + 1)
    finally:
        for fd in descriptors:
            os.close(fd)


def _final_path(fd):
    """Final path of an open handle (Windows), as the kernel resolved it: links and junctions expanded."""
    import ctypes
    import msvcrt
    from ctypes import wintypes
    function = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    function.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    function.restype = wintypes.DWORD
    handle = msvcrt.get_osfhandle(fd)
    size = 512
    while True:
        buffer = ctypes.create_unicode_buffer(size)
        length = function(handle, buffer, size, 0)
        if length == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        if length < size:
            return _plain_path(buffer.value)
        size = length + 1


def _plain_path(value):
    if value.startswith("\\\\?\\UNC\\"):
        return "\\\\" + value[8:]
    return value[4:] if value.startswith("\\\\?\\") else value


def _read_verified(root, parts, limit):
    # Without dir_fd (Windows) names can be swapped between any check and the open, so the opened handle is the
    # boundary: its final path must be exactly the expected file under the resolved root, and it must still be the
    # inspected single-link regular file. The walk before the open only refuses visible links early.
    path, info = root, None
    for index, part in enumerate(parts):
        path = path / part
        info = _inspect(path, None, index == len(parts) - 1)
        if info is None:
            return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OwnershipError("invalid_codeowners", _UNUSABLE)
    expected = os.path.normcase(os.path.join(_plain_path(os.path.realpath(root)), *parts))
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with open(path, "rb", buffering=0, opener=lambda p, f: os.open(p, flags)) as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or not _same(opened, info)
                or os.path.normcase(_final_path(stream.fileno())) != expected):
            raise OwnershipError("invalid_codeowners", _UNUSABLE)
        return stream.read(limit + 1)


def read_checkout_file(root, relative, limit):
    """At most `limit` + 1 bytes of the canonical relative path `relative` inside the checkout `root`, or None
    when absent. Raises ValueError for a link, junction, special or hard-linked file at any level."""
    return _safe_read(root, relative, limit)


def load_codeowners(value, root):
    """Return (rules, meta) for `auto` or an explicit file."""
    location = None
    if value == "auto":
        raw = None
        for candidate in CODEOWNERS_LOCATIONS:
            raw = _safe_read(root, candidate)
            if raw is not None:
                location = candidate
                break
        if raw is None:
            return [], {"status": "not_found", "path": None, "sha256": None, "rules": 0, "ignored_lines": 0}
    else:
        try:
            raw = _read_regular(value, CODEOWNERS_LIMIT)
        except (OSError, ValueError):
            raise OwnershipError("invalid_codeowners", "the CODEOWNERS file could not be read") from None
    if len(raw) > CODEOWNERS_LIMIT:
        raise OwnershipError("invalid_codeowners", "the CODEOWNERS file exceeds 3 MiB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise OwnershipError("invalid_codeowners", "the CODEOWNERS file is not UTF-8") from None
    rules, ignored = parse_codeowners(text)
    return rules, {"status": "complete", "path": location, "sha256": hashlib.sha256(raw).hexdigest(),
                   "rules": len(rules), "ignored_lines": ignored}


# Assignment.

class Ownership:
    """Loaded ownership inputs. `assign` is cached per path."""

    def __init__(self, prefix="", services=None, service_meta=None, rules=None, codeowners_meta=None):
        self.prefix = prefix
        self.services = services or []
        self.service_meta = service_meta
        self.rules = rules or []
        self.codeowners_meta = codeowners_meta
        self.exact, self.trees = {}, {}
        for service in self.services:
            for path in service["paths"]:
                table = self.trees if path.endswith("/") else self.exact
                table.setdefault(path, set()).add(service["name"])
        self.owners = {service["name"]: service["owners"] for service in self.services}
        self.cache = {}

    def block(self):
        return {"root_prefix": self.prefix, "service_map": self.service_meta, "codeowners": self.codeowners_meta,
                "services": [{"name": s["name"], "owners": list(s["owners"]), "findings": 0} for s in self.services],
                "owners": [], "counts": dict.fromkeys(COUNT_KEYS, 0)}

    def assign(self, finding):
        runtime = finding.get("runtime_assessment")
        if isinstance(runtime, dict):
            label = runtime["target"].split(":", 1)[1]
            if label in self.owners:
                return {"service": "matched", "services": [label], "owners": list(self.owners[label]),
                        "owner_source": "service_map"}
            return no_path()
        if finding.get("rendered_compose"):
            name = finding.get("resource")
            if name in self.owners:
                return {"service": "matched", "services": [name], "owners": list(self.owners[name]),
                        "owner_source": "service_map"}
            return {"service": "unmatched", "services": [], "owners": [], "owner_source": None}
        path = finding.get("path")
        if not isinstance(path, str) or not path or finding.get("image_digest"):
            return no_path()
        full = self.prefix + path
        if full not in self.cache:
            self.cache[full] = self._resolve(full)
        service, services, owners, source = self.cache[full]
        return {"service": service, "services": list(services), "owners": list(owners), "owner_source": source}

    def _resolve(self, full):
        parts = full.split("/")
        if any(part in ("", ".", "..") for part in parts) or "\\" in full:
            return "unmatched", (), (), None
        names = self.exact.get(full)
        if not names:
            for end in range(len(parts) - 1, 0, -1):
                names = self.trees.get("/".join(parts[:end]) + "/")
                if names:
                    break
        names = sorted(names or ())
        service = "unmatched" if not names else "matched" if len(names) == 1 else "shared"
        for rule in reversed(self.rules):
            if rule.matches(parts):
                return service, tuple(names), rule.owners, "codeowners"
        if names:
            union = dict.fromkeys(owner for name in names for owner in self.owners[name])
            return service, tuple(names), tuple(union), "service_map"
        return service, (), (), None


def load(settings):
    """Load the requested inputs. Returns (Ownership or None, [OwnershipError]); None when nothing loaded."""
    failures = []
    services = service_meta = rules = codeowners_meta = None
    if settings.service_map is not None:
        try:
            services, service_meta = load_service_map(settings.service_map)
        except OwnershipError as exc:
            failures.append(exc)
    if settings.codeowners is not None:
        try:
            rules, codeowners_meta = load_codeowners(settings.codeowners, settings.root)
        except OwnershipError as exc:
            failures.append(exc)
    if service_meta is None and codeowners_meta is None:
        return None, failures
    return Ownership(settings.prefix, services, service_meta, rules, codeowners_meta), failures


def summarize(report):
    """Recompute the top-level ownership block in place from the per-finding values and suppression."""
    block = report.get("ownership")
    if not isinstance(block, dict):
        return report
    catalogue = {}
    for row in block.get("services") or []:
        if isinstance(row, dict) and isinstance(row.get("name"), str):
            catalogue[row["name"]] = [o for o in row.get("owners") or [] if isinstance(o, str)]
    service_counts = dict.fromkeys(catalogue, 0)
    owner_counts = {}
    counts = dict.fromkeys(COUNT_KEYS, 0)
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict) or finding.get("suppressed"):
            continue
        value = finding.get("ownership")
        value = value if isinstance(value, dict) else no_path()
        if value.get("service") in SERVICE_STATES:
            counts[value["service"]] += 1
        for name in dict.fromkeys(n for n in value.get("services") or [] if isinstance(n, str)):
            catalogue.setdefault(name, [])
            service_counts[name] = service_counts.get(name, 0) + 1
        owners = [o for o in value.get("owners") or [] if isinstance(o, str)]
        if not owners:
            counts["unowned"] += 1
        for owner in dict.fromkeys(owners):
            owner_counts[owner] = owner_counts.get(owner, 0) + 1
    block["services"] = [{"name": name, "owners": catalogue[name], "findings": count}
                         for name, count in sorted(service_counts.items(), key=lambda item: (-item[1], item[0]))]
    block["owners"] = [{"owner": owner, "findings": count}
                       for owner, count in sorted(owner_counts.items(), key=lambda item: (-item[1], item[0]))]
    block["counts"] = counts
    return report

"""Static Compose service checks. Never expand environment variables or open referenced files."""
import ipaddress
import posixpath
import re
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from .rules import Hit


@dataclass(frozen=True)
class ComposeHit(Hit):
    resource: str = ""


_NAME = re.compile(r"(?:docker-)?compose(?:\.[a-z0-9_-]+)*\.ya?ml", re.IGNORECASE | re.ASCII)
_ID = re.compile(r"[a-zA-Z0-9._-]+")
_TAG = "tag:yaml.org,2002:"
_INVALID = "compose_invalid"
_OVERRIDE = "compose_override"
_EXPANDED = 100000
_BINDING = "compose_port_binding"
_HIGH_CAPS = frozenset("ALL BPF CHECKPOINT_RESTORE DAC_OVERRIDE DAC_READ_SEARCH MKNOD NET_ADMIN NET_RAW "
                       "PERFMON SYS_ADMIN SYS_BOOT SYS_MODULE SYS_PTRACE SYS_RAWIO SYS_TIME SYSLOG".split())
_OTHER_CAPS = frozenset("AUDIT_CONTROL AUDIT_READ AUDIT_WRITE BLOCK_SUSPEND CHOWN FOWNER FSETID IPC_LOCK "
                        "IPC_OWNER KILL LEASE LINUX_IMMUTABLE MAC_ADMIN MAC_OVERRIDE NET_BIND_SERVICE "
                        "NET_BROADCAST SETFCAP SETGID SETPCAP SETUID SYS_CHROOT SYS_NICE SYS_PACCT "
                        "SYS_RESOURCE SYS_TTY_CONFIG WAKE_ALARM".split())
_NAMESPACES = {
    "network_mode": {"none", "bridge", "default"}, "pid": {"private"},
    "ipc": {"none", "private", "shareable"}, "uts": {"private"}, "cgroup": {"private"},
    "userns_mode": {"private", "auto", "keep-id", "nomap"},
}
_SHORT_PATH = r"(?:[a-zA-Z]:[/\\])?[^:]+"
_SHORT_MOUNT = re.compile(rf"({_SHORT_PATH})(?::({_SHORT_PATH})(?::([^:]+))?)?")
_VOLUME_MODES = frozenset("ro rw z Z cached delegated consistent private rprivate shared rshared slave rslave nocopy".split())
# Host paths: exact, below or above one of these is sensitive when writable (Windows paths are case-folded).
_SENSITIVE = ("/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64",
              "/libx32", "/var/lib/docker", "/var/lib/containerd", "/var/lib/kubelet")
_WINDOWS_SENSITIVE = ("/windows", "/programdata/docker")
# Directories that usually hold container runtime sockets, and the host root above them. The LXD
# entries are the directories of the sockets in _RUNTIME_PATHS and their LXD-only snap parents.
_SOCKET_DIRS = frozenset(("/", "/run", "/var/run", "/run/containerd", "/var/run/containerd", "/run/crio", "/var/run/crio",
                          "/run/podman", "/var/run/podman", "/run/user", "/var/run/user", "/var/lib/lxd",
                          "/var/snap/lxd", "/var/snap/lxd/common", "/var/snap/lxd/common/lxd"))
_USER_RUN = re.compile(r"/(?:var/)?run/user/[0-9]{1,10}(?:/podman)?")
_RUNTIME_SOCKETS = frozenset("containerd.sock containerd.sock.ttrpc crio.sock podman.sock dockershim.sock "
                             "cri-dockerd.sock buildkitd.sock balena-engine.sock".split())
_RUNTIME_PATHS = frozenset(("/var/lib/lxd/unix.socket", "/var/snap/lxd/common/lxd/unix.socket"))
_DEVICE_MODE = re.compile(r"[rwm]{1,3}")
_CDI = re.compile(r"[a-z0-9][a-z0-9.-]*/[a-zA-Z0-9][a-zA-Z0-9._-]*=[a-zA-Z0-9*][a-zA-Z0-9._:*-]*")
_CGROUP_RULE = re.compile(r"([abc]) (\*|[0-9]{1,9}):(\*|[0-9]{1,9}) ([rwm]{1,3})")
_BOOLEANS = {"1": True, "t": True, "true": True, "0": False, "f": False, "false": False}
_DISABLED = {("seccomp", "unconfined"): "seccomp", ("apparmor", "unconfined"): "AppArmor", ("label", "disable"): "SELinux"}
_MEMORY = re.compile(r"([0-9]{1,15}(?:\.[0-9]{1,9})?) ?([kKmMgGtTpP]?)[iI]?[bB]?")
_UNITS = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4, "p": 1024 ** 5}
_CPUS = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,9})?")
_QUOTA = re.compile(r"-1|[0-9]{1,15}")  # -1 is the engine's explicit "no quota".
_PORT_RANGE = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")
_PROTOCOLS = frozenset(("tcp", "udp", "sctp"))
_EXPRESSION = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
_SEVERITY = {"001": "high", "002": "high", "003": "high", "004": "high", "005": "high", "006": "high",
             "007": "medium", "008": "high", "009": "medium", "010": "medium", "011": "medium",
             "012": "low", "013": "low", "014": "low", "015": "low"}

HARDENING = {"no-new-privileges": "CRAB-COMPOSE-012", "read-only": "CRAB-COMPOSE-013",
             "memory-limit": "CRAB-COMPOSE-014", "cpu-limit": "CRAB-COMPOSE-015"}
ADMIN_PORTS_RULE = "CRAB-COMPOSE-011"
# SSH, Telnet, Docker Engine API, etcd, RDP, VNC, WinRM, Kubernetes API server and kubelet.
DEFAULT_ADMIN_PORTS = ((22, 23), (2375, 2376), (2379, 2380), (3389, 3389), (5900, 5900), (5985, 5986), (6443, 6443),
                       (10250, 10250))


def _merge_ranges(ranges):
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return tuple(merged)


def parse_admin_ports(value):
    """`none` or a comma list of ports and LOW-HIGH ranges. Raises ValueError."""
    if value.strip().lower() == "none":
        return ()
    items = value.split(",")
    if len(items) > 64:
        raise ValueError("at most 64 ports or ranges")
    ranges = []
    for item in items:
        parts = _PORT_RANGE.fullmatch(item.strip())
        bounds = parts and _port_range(parts)
        if not bounds:
            raise ValueError("expected none or ports and LOW-HIGH ranges between 1 and 65535")
        ranges.append(bounds)
    return _merge_ranges(ranges)


def parse_hardening(value):
    """`all` or a comma list of hardening check names. Raises ValueError."""
    names = {item.strip() for item in value.split(",")}
    if names == {"all"}:
        return frozenset(HARDENING)
    if not names or not names <= HARDENING.keys():
        raise ValueError(f"expected all or a comma list of {', '.join(HARDENING)}")
    return frozenset(names)


@dataclass(frozen=True)
class ComposeSettings:
    """Scan-time options. Hardening checks are opt-in; the administrative port list is replaceable."""
    hardening: frozenset = field(default_factory=frozenset)
    admin_ports: tuple = DEFAULT_ADMIN_PORTS

    def recorded(self):
        """Report form of settings that differ from the defaults, otherwise None."""
        if self == ComposeSettings():
            return None
        return {"hardening": sorted(self.hardening),
                "admin_ports": [str(a) if a == b else f"{a}-{b}" for a, b in self.admin_ports]}


def _report_settings(report):
    """Settings recorded in an untrusted report; defaults when absent, None when malformed."""
    coverage = report.get("container_coverage") if isinstance(report, dict) else None
    scope = coverage.get("compose") if isinstance(coverage, dict) else None
    if not isinstance(scope, dict) or "settings" not in scope:
        return ComposeSettings()
    value = scope["settings"]
    if not isinstance(value, dict) or set(value) != {"hardening", "admin_ports"}:
        return None
    hardening, ports = value["hardening"], value["admin_ports"]
    if (not isinstance(hardening, list) or not isinstance(ports, list) or len(ports) > 64
            or not all(isinstance(item, str) and item in HARDENING for item in hardening)
            or not all(isinstance(item, str) for item in ports)):
        return None
    try:
        return ComposeSettings(frozenset(hardening), parse_admin_ports(",".join(ports)) if ports else ())
    except ValueError:
        return None


def unevaluated_rules(base, head):
    """Configurable Compose rules whose absence from head does not show that a base finding was fixed."""
    old, new = _report_settings(base), _report_settings(head)
    configurable = {"crab/" + rule for rule in (ADMIN_PORTS_RULE, *HARDENING.values())}
    if old is None or new is None:
        return configurable
    rules = {"crab/" + rule for name, rule in HARDENING.items() if name not in new.hardening}
    if old.admin_ports != new.admin_ports:
        rules.add("crab/" + ADMIN_PORTS_RULE)
    return rules


def is_compose(path):
    return _NAME.fullmatch(Path(path).name) is not None


class _LimitError(Exception):
    pass


class _Invalid(Exception):
    """A structural error with a fixed detail token and the node or event that locates it."""

    def __init__(self, detail, node):
        super().__init__(detail)
        self.detail, self.node = detail, node


def _flag(reasons, base, detail, node=None):
    """Add `base.detail[.line-N]`. Details are literals here; lines come only from integer marks."""
    line = getattr(getattr(node, "start_mark", node), "line", None)
    reasons.add(f"{base}.{detail}.line-{line + 1}" if type(line) is int and line >= 0 else f"{base}.{detail}")


@cache
def _loader():
    import yaml

    class ComposeLoader(yaml.BaseLoader):
        # Compose YAML nodes only, never construct objects. An alias returns the
        # shared anchored node; _expand copies it under a budget before inspection.
        depth = nodes = 0

        def compose_node(self, parent, index):
            self.nodes += 1
            if self.depth >= 64 or self.nodes > 25000:
                raise _LimitError
            if self.check_event(yaml.AliasEvent):
                if self.peek_event().anchor not in self.anchors:
                    raise _Invalid("undefined_alias", self.peek_event())
                node = super().compose_node(parent, index)
                if node.id != "scalar":
                    return node
                # A scalar copy remembers it came from an alias: an aliased << is a literal key.
                copy = yaml.ScalarNode(node.tag, node.value, node.start_mark, node.end_mark, node.style)
                copy.aliased = True
                return copy
            # Compose lets a later anchor redefine an earlier name; PyYAML would reject it.
            self.anchors.pop(self.peek_event().anchor, None)
            self.depth += 1
            try:
                return super().compose_node(parent, index)
            finally:
                self.depth -= 1

        def compose_document(self):
            node = super().compose_document()
            if not self.check_event(yaml.StreamEndEvent):
                raise _Invalid("multiple_documents", self.peek_event())
            return node

    return ComposeLoader


def _merge_key(node):
    # A plain or !!merge-tagged << written in place is a merge key; a quoted or aliased one is a literal key.
    return (node.id == "scalar" and node.value == "<<" and not getattr(node, "aliased", False)
            and (node.tag == _TAG + "merge" or (node.tag == _TAG + "str" and node.style is None)))


def _key(node):
    return (node.tag, node.value) if node.id == "scalar" else id(node)


def _expand(root, reasons):
    """Resolve aliases and merge keys within one file into a tree of at most _EXPANDED nodes.

    Copying shared nodes bounds every later traversal, so an alias bomb stops at the budget.
    Compose rejects cyclic anchors, repeated merge keys and non-mapping merge values.
    """
    import yaml

    budget = [_EXPANDED]
    active = set()

    def walk(node, depth):
        budget[0] -= 1
        if budget[0] < 0 or depth >= 64:
            raise _LimitError
        if node.id == "scalar":
            return node
        if id(node) in active:
            raise _Invalid("cyclic_alias", node)
        active.add(id(node))
        try:
            if node.id == "sequence":
                return yaml.SequenceNode(node.tag, [walk(item, depth + 1) for item in node.value],
                                         node.start_mark, node.end_mark, node.flow_style)
            pairs, sources = [], None
            for key, value in node.value:
                if not _merge_key(key):
                    pairs.append((walk(key, depth + 1), walk(value, depth + 1)))
                    continue
                if sources is not None:
                    raise _Invalid("repeated_merge_key", key)
                merged = walk(value, depth + 1)
                sources = merged.value if merged.id == "sequence" else [merged]
                if merged.id == "scalar" and not merged.tag.startswith("!"):
                    raise _Invalid("merge_not_mapping", merged)
                if merged.id == "sequence" and any(item.id != "mapping" for item in sources):
                    raise _Invalid("merge_not_mapping", merged)
                kinds = [(merged, _NODE_TAGS[merged.id])] + ([(item, _TAG + "map") for item in sources]
                                                            if merged.id == "sequence" else [])
                if any(node.tag.startswith("!") for node, _ in kinds):
                    # A tagged source such as !reset is a Compose directive.
                    _flag(reasons, _OVERRIDE, "tagged_merge", merged)
                elif all(node.tag == tag for node, tag in kinds):
                    continue
                else:  # Each merge node needs the tag of its kind, as everywhere else.
                    _flag(reasons, _INVALID, "wrong_type",
                          next(node for node, tag in kinds if node.tag != tag))
                # Unresolved: keep the key so the mapping is not read as complete.
                pairs.append((key, merged))
                sources = []
            # Explicit keys win, then earlier merge sources over later ones. Duplicates
            # inside one mapping stay visible so the field reader can reject them.
            seen = {_key(key) for key, _ in pairs}
            for source in sources or ():
                pairs.extend((key, value) for key, value in source.value if _key(key) not in seen)
                seen.update(_key(key) for key, _ in source.value)
            return yaml.MappingNode(node.tag, pairs, node.start_mark, node.end_mark, node.flow_style)
        finally:
            active.discard(id(node))

    return walk(root, 0) if root is not None else None


_NODE_TAGS = {"mapping": _TAG + "map", "sequence": _TAG + "seq", "scalar": _TAG + "str"}


def _typed(node, kind, reasons, parent=None):
    """A missing required value is located at its parent mapping.

    Without `parent` a None node is a duplicated key (`_fields`), which is already reported."""
    if node is not None and node.id == kind and node.tag == _NODE_TAGS[kind]:
        return True
    if node is None:
        if parent is not None:
            _flag(reasons, _INVALID, "missing_value", parent)
    elif node.tag.startswith("!"):
        _flag(reasons, _OVERRIDE, "custom_tag", node)
    else:
        _flag(reasons, _INVALID, "wrong_type", node)
    return False


def _interpolated(value):
    return "$" in value and re.search(r"\$(?:[A-Za-z_]|\{)", value.replace("$$", "")) is not None


def _interpolation(node, reasons):
    reasons.add(f"compose_interpolation.line-{node.start_mark.line + 1}")


def _raw(node, reasons, parent=None):
    """A plain string value that may still contain interpolation."""
    if not _typed(node, "scalar", reasons, parent):
        return None
    value = node.value
    if not value or (node.style is None and value.lower() in {"null", "~"}):
        _flag(reasons, _INVALID, "null_value", node)
        return None
    if re.search(r"[\x00-\x1f]", value):
        _flag(reasons, _INVALID, "control_character", node)
        return None
    return value


def _scalar(node, reasons, parent=None):
    value = _raw(node, reasons, parent)
    if value is None:
        return None
    if _interpolated(value):
        _interpolation(node, reasons)
        return None
    return value.replace("$$", "$") if "$$" in value else value


def _null(node):
    return (node is not None and node.id == "scalar" and node.tag == _TAG + "str" and node.style is None
            and node.value.lower() in {"", "~", "null"})


def _fields(node, reasons, parent=None, keys=None):
    """Keys of a mapping. A duplicated key maps to None: neither value is authoritative.

    `keys`, if given, receives key -> key node for locating a key."""
    fields = {}
    if _typed(node, "mapping", reasons, parent):
        for key_node, value in node.value:
            if _merge_key(key_node):
                continue  # A merge _expand could not resolve; its reason is recorded.
            key = _scalar(key_node, reasons)
            if key is None:
                continue
            if key in fields:
                fields[key] = None
                _flag(reasons, _INVALID, "duplicate_key", key_node)
            else:
                fields[key] = value
                if keys is not None:
                    keys[key] = key_node
    return fields


def _merged(node):
    """True while an unresolved merge key remains, so absence in the mapping proves nothing."""
    return any(_merge_key(key) for key, _ in node.value)


def _absolute(path):
    return path.startswith(("/", "\\\\")) or bool(re.match(r"^[a-zA-Z]:[/\\]", path))


def _socket(path):
    path = path.replace("\\", "/")
    if path.lower() == "//./pipe/docker_engine":
        return True
    return posixpath.basename(posixpath.normpath(path)) == "docker.sock"


def _related(path, roots):
    """True if path is a root, lies below one, or is an ancestor of one (component-wise)."""
    above = path.rstrip("/") + "/"
    return any(path == root or path.startswith(root + "/") or root.startswith(above) for root in roots)


def _host_kind(source):
    """Classify a host path lexically: runtime socket, socket directory, sensitive path or None."""
    text = source.replace("\\", "/")
    if text.lower().startswith("//./pipe/"):
        name = text[9:].lower()
        return "runtime" if name == "containerd-containerd" or name.startswith("podman-") else None
    if re.match(r"[a-zA-Z]:/", text):
        path = posixpath.normpath("/" + text[3:].lower())
        return "sensitive" if path == "/" or _related(path, _WINDOWS_SENSITIVE) else None
    path = posixpath.normpath(text)
    if posixpath.basename(path) in _RUNTIME_SOCKETS:
        return "runtime"
    if not path.startswith("/") or path.startswith("//"):
        return None  # Relative to an unknown project directory, or a UNC share.
    if path in _RUNTIME_PATHS:
        return "runtime"
    if path in _SOCKET_DIRS or _USER_RUN.fullmatch(path):
        return "socket_dir"
    return "sensitive" if _related(path, _SENSITIVE) else None


def _host_rule(source, read_only):
    """Rule for a host bind source. read_only None means the mode is unresolved."""
    if _socket(source):
        return "002"
    kind = _host_kind(source)
    if kind == "runtime":
        return "006"
    if kind is None or read_only is None:
        return None
    if not read_only:
        return "005"
    return "006" if kind == "socket_dir" else None


def _mount(mount, volumes, reasons):
    """Return (rule, evidence node) for a host mount, never for a container-only target."""
    if mount.id == "scalar":
        spec = _scalar(mount, reasons)
        if spec is None:
            return None
        parts = _SHORT_MOUNT.fullmatch(spec)
        if not parts:
            _flag(reasons, _INVALID, "invalid_mount", mount)
            return None
        source, target, modes = parts.groups()
        if target is None:  # Anonymous volume; its single path is a target.
            if not _absolute(source):
                _flag(reasons, _INVALID, "relative_target", mount)
            return None
        modes = modes.split(",") if modes else []
        if not _absolute(target):
            _flag(reasons, _INVALID, "relative_target", mount)
            return None
        if not set(modes) <= _VOLUME_MODES:
            _flag(reasons, _INVALID, "unknown_mount_mode", mount)
            return None
        # Compose binds any source that starts with ".", "/" or "~" (".", ".env", "~").
        if _absolute(source) or source.startswith((".", "~")):
            read_only = False
            for mode in modes:  # Compose applies ro and rw in order.
                if mode in {"ro", "rw"}:
                    read_only = mode == "ro"
            rule = _host_rule(source, read_only)
            return (rule, mount) if rule else None
        if _ID.fullmatch(source):
            volumes.setdefault(source, mount)
        else:
            _flag(reasons, _INVALID, "invalid_volume_name", mount)
        return None

    fields = _fields(mount, reasons)
    kind = _scalar(fields.get("type"), reasons, mount)
    target = _scalar(fields.get("target"), reasons, mount)
    if target is not None and not _absolute(target):
        _flag(reasons, _INVALID, "relative_target", fields["target"])
        return None
    read_only = _boolean(fields["read_only"], reasons) if "read_only" in fields else False
    required = kind in {"bind", "npipe", "image"}
    source = _scalar(fields.get("source"), reasons, mount) if required or "source" in fields else None
    if kind in {"bind", "npipe"} and target and source:
        rule = _host_rule(source, read_only)
        return (rule, fields["source"]) if rule else None
    if kind == "volume" and source:
        if _ID.fullmatch(source):
            volumes.setdefault(source, fields["source"])
        else:
            _flag(reasons, _INVALID, "invalid_volume_name", fields["source"])
    if kind == "tmpfs" and "source" in fields:
        _flag(reasons, _INVALID, "tmpfs_source", fields["source"])
    if kind is not None and kind not in {"bind", "npipe", "volume", "tmpfs", "image", "cluster"}:
        _flag(reasons, _INVALID, "unknown_mount_type", fields["type"])
    return None


def _boolean(node, reasons):
    value = _scalar(node, reasons)
    if value is not None:
        if value.lower() in {"true", "false"}:
            return value.lower() == "true"
        _flag(reasons, _INVALID, "invalid_boolean", node)
    return None


def _device(item, reasons):
    """True for a device mapping, also when its unresolved value cannot change that verdict."""
    if item.id == "mapping":
        fields = _fields(item, reasons)
        if "source" not in fields or set(fields) - {"source", "target", "permissions"} - {
                k for k in fields if k.startswith("x-")}:
            _flag(reasons, _INVALID, "invalid_device", item)
            return False
        values = {key: _raw(fields[key], reasons) for key in ("source", "target", "permissions") if key in fields}
        if None in values.values():
            return False
        literal = {key: value for key, value in values.items() if not _interpolated(value)}
        if (("source" in literal and not _absolute(literal["source"]))
                or ("target" in literal and not _absolute(literal["target"]))
                or ("permissions" in literal and not _DEVICE_MODE.fullmatch(literal["permissions"]))):
            _flag(reasons, _INVALID, "invalid_device", item)
            return False
        return True
    value = _raw(item, reasons)
    if value is None:
        return False
    if _interpolated(value) or _CDI.fullmatch(value):
        return True
    parts = value.split(":")
    if len(parts) == 2 and _DEVICE_MODE.fullmatch(parts[1]):
        parts = [parts[0], parts[0], parts[1]]
    if (len(parts) > 3 or not all(_absolute(part) for part in parts[:2])
            or (len(parts) == 3 and not _DEVICE_MODE.fullmatch(parts[2]))):
        _flag(reasons, _INVALID, "invalid_device", item)
        return False
    return True


def _broad_cgroup_rule(item, reasons):
    value = _scalar(item, reasons)
    if value is None:
        return False
    rule = _CGROUP_RULE.fullmatch(value)
    if not rule:
        _flag(reasons, _INVALID, "invalid_cgroup_rule", item)
        return False
    kind, major, minor, access = rule.groups()
    return kind == "a" or major == "*" or (minor == "*" and bool(set(access) & {"w", "m"}))


def _security_option(item, reasons):
    """(key, value) of a security_opt entry, split like Compose: `=` first, then the legacy `:`."""
    value = _scalar(item, reasons)
    if value is None:
        return None
    if value == "no-new-privileges":
        return value, "true"
    key, separator, option = value.partition("=")
    if not separator:
        key, separator, option = value.partition(":")
    if not separator or not key or not option:
        _flag(reasons, _INVALID, "invalid_security_opt", item)
        return None
    return key, option


def _root_user(node, reasons):
    """True or False for an explicit user; None when unresolved or invalid. Only the user part decides."""
    value = _raw(node, reasons)
    if value is None:
        return None
    user, separator, group = value.partition(":")
    if not user or (separator and (not group or ":" in group)):
        _flag(reasons, _INVALID, "invalid_user", node)
        return None
    if _interpolated(user):
        _interpolation(node, reasons)
        return None
    return user == "root" or re.fullmatch("0+", user) is not None


def _port_range(match):
    low = int(match.group(1))
    high = int(match.group(2)) if match.group(2) else low
    return (low, high) if 1 <= low <= high <= 65535 else None


def _ports(text):
    match = _PORT_RANGE.fullmatch(text)
    return _port_range(match) if match else None


def _intersects(bounds, ranges):
    return any(bounds[0] <= high and low <= bounds[1] for low, high in ranges)


def _address(value, node, reasons):
    """'all', 'loopback' or 'specific' for a literal host address; None when invalid."""
    text = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        _flag(reasons, _INVALID, "invalid_address", node)
        return None
    if address.is_unspecified:
        return "all"
    return "loopback" if address.is_loopback else "specific"


def _short_port(item, admin, reasons):
    """(host address class or "default", evidence) when the entry publishes an admin port, else None."""
    value = _raw(item, reasons)
    if value is None:
        return None
    # Mask whole interpolation expressions so a colon inside a default value cannot shift the fields.
    masked = _EXPRESSION.sub("\x00", value.replace("$$", "\x01"))
    parts = masked.split(":")
    container, slash, protocol = parts[-1].partition("/")
    host = parts[-2] if len(parts) > 1 else ""
    address = ":".join(parts[:-2])

    def unresolved(text):
        return any(c in text for c in "\x00${}")

    if unresolved(parts[-1]):
        _interpolation(item, reasons)
        return None
    bounds = _ports(container)
    if not bounds or (slash and protocol not in _PROTOCOLS):
        _flag(reasons, _INVALID, "invalid_port", item)
        return None
    if not _intersects(bounds, admin):
        return None  # The host part cannot change a literal container port.
    if unresolved(host) or unresolved(address):
        _interpolation(item, reasons)
        return None
    if host:
        published = _ports(host)
        if not published or (bounds[0] != bounds[1] and published[1] - published[0] != bounds[1] - bounds[0]):
            _flag(reasons, _INVALID, "invalid_port", item)
            return None
    if not address:
        return "default", item
    state = _address(address, item, reasons)
    return (state, item) if state else None


def _long_port(item, admin, reasons):
    fields = _fields(item, reasons)
    if "target" not in fields:
        _flag(reasons, _INVALID, "missing_value", item)
        return None
    target = _scalar(fields["target"], reasons)
    if target is None:
        return None
    bounds = re.fullmatch(r"[0-9]{1,5}", target) and _ports(target)
    if not bounds:
        _flag(reasons, _INVALID, "invalid_port", fields["target"])
        return None
    if not _intersects(bounds, admin):
        return None
    if "host_ip" not in fields:
        return "default", fields["target"]
    host = _scalar(fields["host_ip"], reasons)
    state = host and _address(host, fields["host_ip"], reasons)
    return (state, fields["target"]) if state else None


def _mapping(node):
    return node is not None and node.id == "mapping" and node.tag == _TAG + "map" and not _merged(node)


def _default_binding(fields, document, reasons):
    """Address class for ports published without a host address, from the in-file networks of the service."""
    if "network_mode" in fields:
        return "all"  # Not attached to Compose networks: the engine default applies.
    names = ["default"]
    if "networks" in fields:
        node = fields["networks"]
        if node is not None and node.id == "sequence":
            names = [_scalar(item, reasons) for item in node.value] if _typed(node, "sequence", reasons) else [None]
        elif _mapping(node):
            names = list(_fields(node, reasons))
        else:
            _fields(node, reasons)
            return None
        if not names:
            _flag(reasons, _INVALID, "invalid_networks", node)
        if not names or None in names:
            return None
    declarations = _fields(document["networks"], reasons) if "networks" in document else {}
    states = set()
    for name in names:
        if name not in declarations or _null(declarations[name]):
            states.add("all")
            continue
        if declarations[name] is None:
            states.add(None)  # A duplicated declaration, already recorded as invalid.
            continue
        options = _fields(declarations[name], reasons).get("driver_opts")
        binding = _fields(options, reasons).get("com.docker.network.bridge.host_binding_ipv4") if options else None
        if binding is None:
            states.add("all")
            continue
        address = _scalar(binding, reasons)
        states.add(_address(address, binding, reasons) if address else None)
    if None in states:
        return None  # The unresolved or invalid binding is already recorded.
    if len(states) > 1:
        reasons.add(_BINDING)  # The engine picks one network's binding; the file does not say which.
        return None
    return states.pop()


def _amount(node, kind, reasons):
    """A resource value; zero or negative means unlimited. None when unresolved or invalid."""
    value = _scalar(node, reasons)
    if value is None:
        return None
    if kind == "memory":
        match = _MEMORY.fullmatch(value)
        if match:
            return float(match.group(1)) * _UNITS[match.group(2).lower()]
    elif (_CPUS if kind == "cpus" else _QUOTA).fullmatch(value):
        return float(value)
    _flag(reasons, _INVALID, "invalid_resource_limit", node)
    return None


def _limit(fields, keys, deploy, kind, reasons):
    """(state, evidence): 'limited', 'unlimited' (evidence: first value), 'absent' or 'unknown'."""
    values = [(fields[key], _amount(fields[key], parser, reasons)) for key, parser in keys if key in fields]
    paired = values[0][1] if values and keys[0][0] in fields else None
    if deploy is not False:
        values.append((deploy, _amount(deploy, kind, reasons)))
    if not values:
        return "absent", None
    if any(amount is None for _, amount in values):
        return "unknown", None
    if deploy is not False and paired and paired > 0 and values[-1][1] > 0 and paired != values[-1][1]:
        _flag(reasons, _INVALID, "conflicting_limits", deploy)  # Compose rejects distinct service and deploy limits.
        return "unknown", None
    if any(amount > 0 for _, amount in values):
        return "limited", None
    return "unlimited", values[0][0]


def _deploy_limits(fields, reasons):
    """deploy.resources.limits fields; {} when not declared, None when unresolved."""
    node = fields
    for key in ("deploy", "resources", "limits"):
        if key not in node:
            return {}
        child = node[key]
        if not _mapping(child):
            _fields(child, reasons)  # Records why the path is unresolved.
            return None
        node = _fields(child, reasons)
    return node


def _service(name, key_line, node, context, hits, volumes, reasons, inventory, path):
    settings, document, inherits = context

    emitted = set()

    def emit(rule, evidence, message):
        # Alias copies keep their declaration's position: one finding per declaration and service.
        key = (rule, "line", evidence) if isinstance(evidence, int) else (rule, "mark", evidence.start_mark.index)
        if key in emitted:
            return
        emitted.add(key)
        line = evidence if isinstance(evidence, int) else evidence.start_mark.line + 1
        hits.append(ComposeHit(f"CRAB-COMPOSE-{rule}", line, _SEVERITY[rule], message, resource=name))

    keys = {}
    fields = _fields(node, reasons, keys=keys)
    if inventory is not None and "image" in fields:
        if fields["image"] is None or ("platform" in fields and fields["platform"] is None):
            inventory.add(None, path, key_line, service=name)
        elif not inventory.compose(path, name, fields["image"], fields.get("platform")):
            for value in (fields["image"], fields.get("platform")):
                if value is not None:
                    _typed(value, "scalar", reasons)  # Names the node that is not a string scalar.
    for key in ("extends", "volumes_from"):
        if key in fields:
            _flag(reasons, _OVERRIDE, key, keys[key])
    # Absence is evidence only for a literal service mapping that inherits nothing.
    complete = not inherits and _mapping(node) and "extends" not in fields
    host_network = False
    no_new_privileges = set()
    for key, value in fields.items():
        if key == "privileged" and _boolean(value, reasons):
            emit("001", value, "Disable privileged mode and grant only the permissions the service needs.")
        elif key in _NAMESPACES:
            mode = _scalar(value, reasons)
            if mode == "host":
                host_network = host_network or key == "network_mode"
                emit("003", value, f"Use an isolated namespace instead of host {key}.")
            elif mode is not None and mode not in _NAMESPACES[key]:
                if key in {"network_mode", "ipc", "pid"} and re.fullmatch(r"(?:service|container):[a-zA-Z0-9_.-]+", mode):
                    continue
                # Network names are open-ended, but a plain YAML boolean isn't a name.
                if key == "network_mode" and _ID.fullmatch(mode) and (value.style or mode.lower() not in {"true", "false"}):
                    continue
                _flag(reasons, _INVALID, "invalid_namespace", value)
        elif key == "volumes" and _typed(value, "sequence", reasons):
            for mount in value.value:
                found = _mount(mount, volumes, reasons)
                if found and found[0] == "002":
                    emit("002", found[1], "Remove the host Docker socket mount; read-only access still exposes the daemon API.")
                elif found and found[0] == "006":
                    emit("006", found[1], "Remove the host mount of a container runtime socket or socket directory; "
                                          "read-only access can still expose the runtime API.")
                elif found:
                    emit("005", found[1], "Mount the sensitive host path read-only or remove it; "
                                          "a writable mount lets the service modify the host.")
        elif key == "use_api_socket" and _boolean(value, reasons):
            emit("002", value, "Remove use_api_socket; it mounts the Docker API socket into the service.")
        elif key == "cap_add" and _typed(value, "sequence", reasons):
            for item in value.value:
                cap = _scalar(item, reasons)
                if cap is None:
                    continue
                cap = cap.upper().removeprefix("CAP_")
                if cap in _HIGH_CAPS:
                    emit("004", item, "Remove the explicitly added high-risk capability unless required.")
                elif cap not in _OTHER_CAPS:
                    _flag(reasons, _INVALID, "unknown_capability", item)
        elif key == "devices" and _typed(value, "sequence", reasons):
            for item in value.value:
                if _device(item, reasons):
                    emit("007", item, "Remove the host device mapping unless the service requires that device.")
        elif key == "device_cgroup_rules" and _typed(value, "sequence", reasons):
            for item in value.value:
                if _broad_cgroup_rule(item, reasons):
                    emit("008", item, "Narrow the device cgroup rule to the device type, major and minor number "
                                      "the service needs.")
        elif key == "security_opt":
            if not _typed(value, "sequence", reasons):
                no_new_privileges.add("unknown")
                continue
            for item in value.value:
                option = _security_option(item, reasons)
                if option is None:
                    no_new_privileges.add("unknown")
                elif option in _DISABLED:
                    emit("009", item, f"Keep the default {_DISABLED[option]} confinement instead of disabling it.")
                elif option[0] == "no-new-privileges":
                    enabled = _BOOLEANS.get(option[1].lower())
                    if enabled is None:
                        _flag(reasons, _INVALID, "invalid_boolean", item)
                        no_new_privileges.add("unknown")
                    elif enabled:
                        no_new_privileges.add("enabled")
                    else:
                        no_new_privileges.add("disabled")
                        if "no-new-privileges" in settings.hardening:
                            emit("012", item, "Set no-new-privileges:true so service processes cannot gain privileges.")
        elif key == "user" and _root_user(value, reasons):
            emit("010", value, "Run the service as a non-root user.")

    if settings.admin_ports and not host_network and "ports" in fields and _typed(fields["ports"], "sequence", reasons):
        binding = None
        for item in fields["ports"].value:
            exposed = (_long_port if item.id == "mapping" else _short_port)(item, settings.admin_ports, reasons)
            if not exposed:
                continue
            state, evidence = exposed
            if state == "default":
                binding = binding or [_default_binding(fields, document, reasons)]
                state = binding[0]
            if state == "all":
                emit("011", evidence, "Publish the administrative port on a loopback or specific host address, "
                                      "or keep it container-only with expose.")

    hardening = settings.hardening
    if "no-new-privileges" in hardening and complete and not no_new_privileges:
        emit("012", key_line, "Set no-new-privileges:true so service processes cannot gain privileges.")
    if "read-only" in hardening:
        if "read_only" in fields:
            if _boolean(fields["read_only"], reasons) is False:
                emit("013", fields["read_only"], "Set read_only: true and mount only the paths the service writes.")
        elif complete:
            emit("013", key_line, "Set read_only: true and mount only the paths the service writes.")
    if hardening & {"memory-limit", "cpu-limit"}:
        limits = _deploy_limits(fields, reasons)
        for check, rule, keys, kind, message in (
                ("memory-limit", "014", (("mem_limit", "memory"),), "memory",
                 "Set a memory limit with mem_limit or deploy.resources.limits.memory."),
                ("cpu-limit", "015", (("cpus", "cpus"), ("cpu_quota", "quota")), "cpus",
                 "Set a CPU limit with cpus or deploy.resources.limits.cpus.")):
            if check not in hardening or limits is None:
                continue
            state, evidence = _limit(fields, keys, limits.get(kind, False), kind, reasons)
            if state == "unlimited":
                emit(rule, evidence, message)
            elif state == "absent" and complete:
                emit(rule, key_line, message)


def _named_volumes(document, referenced, reasons):
    """Only referenced declarations can affect service mounts. Never consult a daemon.

    `referenced` maps each volume name to the first mount node that uses it.
    """
    if not referenced:
        return
    declarations = _fields(document["volumes"], reasons) if "volumes" in document else {}
    for name, reference in referenced.items():
        if name not in declarations:
            _flag(reasons, _INVALID, "undeclared_volume", reference)
            continue
        node = declarations[name]
        # A duplicate is already recorded; a null declaration requests an ordinary local volume.
        if node is None or _null(node):
            continue
        fields = _fields(node, reasons)
        if "name" in fields:
            _scalar(fields["name"], reasons)
        if "driver" in fields:
            driver = _scalar(fields["driver"], reasons)
            if driver and driver != "local":
                reasons.add("compose_indirect_volume")
        if "external" in fields and _boolean(fields["external"], reasons):
            reasons.add("compose_indirect_volume")
        if "driver_opts" in fields:
            options = _fields(fields["driver_opts"], reasons)
            if options:
                reasons.add("compose_indirect_volume")
                for value in options.values():
                    _scalar(value, reasons)


_LINED = re.compile(r"(compose_(?:invalid|override)\.[a-z_]+)\.line-([1-9][0-9]*)")


def _bounded(reasons):
    """Keep the first line of each detail, so one malformed file gives at most one reason per detail."""
    first = {}
    for reason in reasons:
        match = _LINED.fullmatch(reason)
        if match and int(match[2]) < first.get(match[1], (float("inf"), ""))[0]:
            first[match[1]] = (int(match[2]), reason)
    return sorted({first[m[1]][1] if (m := _LINED.fullmatch(r)) else r for r in reasons})


def inspect_compose(source, path, settings=None, *, inventory=None):
    """Inspect one file independently. Return explicit service evidence and stable coverage reasons."""
    try:
        import yaml
    except ImportError:
        return [], ["compose_parser_unavailable"]
    reasons = set()
    try:
        root = _expand(yaml.compose(source, Loader=_loader()), reasons)
    except _LimitError:
        return [], ["compose_limit"]
    except _Invalid as exc:
        _flag(reasons, _INVALID, exc.detail, exc.node)
        return [], _bounded(reasons)
    except yaml.MarkedYAMLError as exc:  # Only the integer mark is used, never the problem text.
        _flag(reasons, _INVALID, "yaml_syntax", exc.problem_mark)
        return [], _bounded(reasons)
    except yaml.reader.ReaderError:
        return [], [f"{_INVALID}.unprintable_character"]
    except (yaml.YAMLError, ValueError, RecursionError):
        return [], [_INVALID]
    if root is None:
        return [], [f"{_INVALID}.empty_document"]

    hits, volumes, keys, names = [], {}, {}, {}
    document = _fields(root, reasons, keys=keys)
    override = "override" in Path(path).name.lower().split(".")[1:-1]
    if override:
        reasons.add(f"{_OVERRIDE}.override_file")
    if "include" in document:
        _flag(reasons, _OVERRIDE, "include", keys["include"])
    context = (settings or ComposeSettings(), document, override)
    services = _fields(document.get("services"), reasons, root, names)
    for name, service in services.items():
        if len(name) <= 128 and _ID.fullmatch(name):
            _service(name, names[name].start_mark.line + 1, service, context, hits, volumes, reasons, inventory, path)
        else:
            _flag(reasons, _INVALID, "invalid_service_name", names[name])
    _named_volumes(document, volumes, reasons)
    return hits, _bounded(reasons)

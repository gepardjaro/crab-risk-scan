"""Static Compose service checks. Never expand environment variables or open referenced files."""
import posixpath
import re
from dataclasses import dataclass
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
                standard = {_TAG + "map", _TAG + "seq", _TAG + "str"}
                if merged.tag not in standard or any(item.tag not in standard for item in sources):
                    # A tagged source such as !reset is a Compose directive.
                    _flag(reasons, _OVERRIDE, "tagged_merge", merged)
                    sources = []
                elif merged.id == "scalar" or any(item.id != "mapping" for item in sources):
                    raise _Invalid("merge_not_mapping", merged)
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
    """A missing required value is located at its parent mapping."""
    if node is not None and node.id == kind and node.tag == _NODE_TAGS[kind]:
        return True
    if node is None:
        _flag(reasons, _INVALID, "missing_value", parent)
    elif node.tag.startswith("!"):
        _flag(reasons, _OVERRIDE, "custom_tag", node)
    else:
        _flag(reasons, _INVALID, "wrong_type", node)
    return False


def _scalar(node, reasons, parent=None):
    if not _typed(node, "scalar", reasons, parent):
        return None
    value = node.value
    if not value or (node.style is None and value.lower() in {"null", "~"}):
        _flag(reasons, _INVALID, "null_value", node)
        return None
    if re.search(r"[\x00-\x1f]", value):
        _flag(reasons, _INVALID, "control_character", node)
        return None
    if "$" in value and re.search(r"\$(?:[A-Za-z_]|\{)", value.replace("$$", "")):
        reasons.add(f"compose_interpolation.line-{node.start_mark.line + 1}")
        return None
    return value.replace("$$", "$") if "$$" in value else value


def _fields(node, reasons, parent=None, keys=None):
    """Return key -> value node; `keys`, if given, receives key -> key node for locating a key."""
    fields = {}
    if _typed(node, "mapping", reasons, parent):
        duplicates = set()
        for key_node, value in node.value:
            key = _scalar(key_node, reasons)
            if key is None:
                continue
            if key in fields:
                duplicates.add(key)
                _flag(reasons, _INVALID, "duplicate_key", key_node)
            else:
                fields[key] = value
                if keys is not None:
                    keys[key] = key_node
        for key in duplicates:
            del fields[key]  # Neither value is authoritative.
    return fields


def _absolute(path):
    return path.startswith(("/", "\\\\")) or bool(re.match(r"^[a-zA-Z]:[/\\]", path))


def _socket(path):
    path = path.replace("\\", "/")
    if path.lower() == "//./pipe/docker_engine":
        return True
    return posixpath.basename(posixpath.normpath(path)) == "docker.sock"


def _socket_source(mount, volumes, reasons):
    """Return the evidence node for a host socket, never a container-only target."""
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
        if not _absolute(target):
            _flag(reasons, _INVALID, "relative_target", mount)
            return None
        if modes and not set(modes.split(",")) <= _VOLUME_MODES:
            _flag(reasons, _INVALID, "unknown_mount_mode", mount)
            return None
        # Compose binds any source that starts with ".", "/" or "~" (".", ".env", "~").
        if _absolute(source) or source.startswith((".", "~")):
            return mount if _socket(source) else None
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
    if "read_only" in fields:
        _boolean(fields["read_only"], reasons)
    required = kind in {"bind", "npipe", "image"}
    source = _scalar(fields.get("source"), reasons, mount) if required or "source" in fields else None
    if kind in {"bind", "npipe"} and target and source and _socket(source):
        return fields["source"]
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


def _service(name, node, hits, volumes, reasons):
    emitted = set()

    def emit(rule, value, message):
        # Alias copies keep their declaration's position: one finding per declaration and service.
        key = (rule, value.start_mark.index)
        if key in emitted:
            return
        emitted.add(key)
        hits.append(ComposeHit(f"CRAB-COMPOSE-{rule}", value.start_mark.line + 1, "high", message, resource=name))

    keys = {}
    fields = _fields(node, reasons, keys=keys)
    for key in ("extends", "volumes_from"):
        if key in fields:
            _flag(reasons, _OVERRIDE, key, keys[key])
    for key, value in fields.items():
        if key == "privileged" and _boolean(value, reasons):
            emit("001", value, "Disable privileged mode and grant only the permissions the service needs.")
        elif key in _NAMESPACES:
            mode = _scalar(value, reasons)
            if mode == "host":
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
                source = _socket_source(mount, volumes, reasons)
                if source is not None:
                    emit("002", source, "Remove the host Docker socket mount; read-only access still exposes the daemon API.")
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
        # A null declaration requests an ordinary local volume with default options.
        if (node is not None and node.id == "scalar" and node.tag == _TAG + "str" and node.style is None
                and node.value.lower() in {"", "~", "null"}):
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


def inspect_compose(source, path):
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
    if "override" in Path(path).name.lower().split(".")[1:-1]:
        reasons.add(f"{_OVERRIDE}.override_file")
    if "include" in document:
        _flag(reasons, _OVERRIDE, "include", keys["include"])
    services = _fields(document.get("services"), reasons, root, names)
    for name, service in services.items():
        if len(name) <= 128 and _ID.fullmatch(name):
            _service(name, service, hits, volumes, reasons)
        else:
            _flag(reasons, _INVALID, "invalid_service_name", names[name])
    _named_volumes(document, volumes, reasons)
    return hits, _bounded(reasons)

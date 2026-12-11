"""Dependency graphs derived from lockfiles in the scanned checkout (scan --derive-dependency-paths).

Each supported lockfile becomes a CycloneDX-shaped document that `DependencyGraph` reads, so the node, edge,
depth, path and step limits and the walker are the ones used for supplied BOMs. Lockfiles are untrusted:
nothing is fetched, installed or executed, and failures are reported as fixed statuses without file content.

Supported: npm `package-lock.json` and `npm-shrinkwrap.json` with lockfileVersion 2 or 3, and `Cargo.lock`.
Copies of one npm name@version in several node_modules folders count as one package with several paths; one
Cargo name@version from two sources stays `ambiguous_component`.
"""
import fnmatch
import hashlib
import json
import re
import tomllib
from collections import defaultdict
from itertools import accumulate
from pathlib import PurePosixPath

from .. import ownership
from ..evidence import INVALID, array, flow_path, mapping, package_url, reject_constant
from .remediation_graph import MAX_EDGES, MAX_GRAPH_BYTES, MAX_NODES, DependencyGraph

ROOT_REF = "."
MAX_KEY = 4096
# Folders probed by npm module lookups in one lockfile; deep install locations make each lookup expensive.
MAX_LOOKUP_STEPS = 1 << 19
MAX_WORKSPACE_PATTERNS = 1024
MAX_WORKSPACE_PATTERN = 256
# Characters compared while matching link targets against the root's workspace patterns.
MAX_WORKSPACE_STEPS = 1 << 22
NPM_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")
CARGO_LOCKFILES = ("Cargo.lock",)
SUPPORTED = NPM_LOCKFILES + CARGO_LOCKFILES


class Unsupported(ValueError):
    """CRAB derives no graph from this lockfile format."""


def _ref(key):
    """A bounded, unique component reference for a lockfile key."""
    return key if len(key) <= 256 else "sha256:" + hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def _string(value):
    if not isinstance(value, str) or len(value) > MAX_KEY:
        raise ValueError("invalid lockfile string")
    return value


def _document(root_name, root_version, components, edges):
    root = {"bom-ref": ROOT_REF, "name": root_name}
    if root_version is not None:
        root["version"] = root_version
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": root},
            "components": components,
            "dependencies": [{"ref": ref, "dependsOn": sorted(children)} for ref, children in sorted(edges.items())]}


def _meter(limit, message):
    """A function that adds to a running count and raises ValueError(message) once it exceeds `limit`."""
    used = 0

    def spend(count):
        nonlocal used
        used += count
        if used > limit:
            raise ValueError(message)
    return spend


def _budget(count, total):
    if count > MAX_NODES or total > MAX_EDGES:
        raise ValueError("lockfile graph limit")


# npm ------------------------------------------------------------------------------------------------------

def _folder_name(key):
    """The package name an install location implies: the part after the last node_modules folder."""
    marker = key.rfind("node_modules/")
    if marker == 0 or (marker > 0 and key[marker - 1] == "/"):
        return key[marker + len("node_modules/"):]
    return PurePosixPath(key).name or key


def _installed(key):
    """True for a folder npm installs into node_modules; false for the root and workspace folders."""
    return key.startswith("node_modules/") or "/node_modules/" in key


def _search_folders(key, spend):
    """The folders whose node_modules Node's lookup from the folder `key` searches, nearest first.

    Inside node_modules only the package folders that own a node_modules folder are searched; above the first
    node_modules every parent folder is, up to the root. A folder outside the root (`../`) is searched up to the
    folder that it shares with the root (`..` for `../ext/sub`): Node resolves from its real location, so it
    searches the node_modules of its parent folders but never the root's.
    """
    parts = key.split("/") if key else []
    first = parts.index("node_modules") if "node_modules" in parts else len(parts)
    floor = 0
    while floor < first and parts[floor] == "..":
        floor += 1
    indices = [len(parts)] + [i for i in range(len(parts) - 1, first, -1) if parts[i] == "node_modules"]
    indices = list(dict.fromkeys(indices + list(range(first, floor - 1, -1))))
    spend(len(indices))
    ends = [0, *accumulate(len(part) + 1 for part in parts)]
    return [key[:max(ends[index] - 1, 0)] for index in indices]


def _lookup(packages, folders, name, spend):
    """The lockfile key Node's module lookup reaches through `folders` for `name`, following one link."""
    for folder in folders:
        spend(1)
        entry = packages.get((folder + "/" if folder else "") + "node_modules/" + name)
        if entry is None:
            continue
        if entry.get("link") is True:
            return _link_target(packages, entry)
        return (folder + "/" if folder else "") + "node_modules/" + name
    return None


def _link_target(packages, entry):
    target = entry.get("resolved")
    if not isinstance(target, str) or not target or target not in packages or packages[target].get("link") is True:
        return None
    return target


def _workspace_patterns(declared):
    """The root's workspace patterns, in order, from a list or `{"packages": [...]}`: (negated, segments), where
    each segment is `**`, a literal folder name or a compiled pattern for one folder name."""
    if isinstance(declared, dict):
        declared = declared.get("packages")
    if declared is None:
        return []
    declared = array(declared)
    if len(declared) > MAX_WORKSPACE_PATTERNS:
        raise ValueError("lockfile workspace limit")
    compiled, patterns = {}, []
    for pattern in declared:
        if not isinstance(pattern, str) or len(pattern) > MAX_WORKSPACE_PATTERN:
            raise ValueError("invalid lockfile workspace")
        bangs = len(pattern) - len(pattern.lstrip("!"))
        # As in @npmcli/map-workspaces: an odd number of leading `!` excludes, and leading `/` is ignored.
        segments = []
        for part in pattern[bangs:].lstrip("/").split("/"):
            if part in ("", "."):
                continue
            if part != "**" and any(c in part for c in "*?["):
                if part not in compiled:
                    compiled[part] = re.compile(fnmatch.translate(part)).match
                segments.append((part, compiled[part]))
            else:
                segments.append((part, None))
        if segments:
            patterns.append((bangs % 2 == 1, segments))
    return patterns


def _segment_matches(segment, part, spend):
    pattern, match = segment
    if match is None:
        return pattern == part
    # Like glob without `dot`, a wildcard does not match a hidden folder.
    if part.startswith(".") and not pattern.startswith("."):
        return False
    spend(len(pattern) + len(part))
    return match(part) is not None


def _glob_matches(segments, parts, spend):
    """True when the folder `parts` matches the glob `segments`: `*`, `?` and `[...]` within one folder name,
    `**` for any number of folders."""
    spend((len(segments) + 1) * (len(parts) + 1))
    reach = [True] + [False] * len(parts)  # reach[j]: the segments so far match the first j folders
    for segment in segments:
        if segment[0] == "**":
            for j in range(1, len(parts) + 1):
                reach[j] = reach[j] or (reach[j - 1] and not parts[j - 1].startswith("."))
        else:
            reach = [False] + [reach[j - 1] and _segment_matches(segment, parts[j - 1], spend)
                               for j in range(1, len(parts) + 1)]
    return reach[-1]


def _is_workspace(patterns, folder, spend):
    """True when the last of the root's workspace patterns that matches `folder` includes it."""
    parts = folder.split("/")
    included = False
    for negated, segments in patterns:
        if included == negated and _glob_matches(segments, parts, spend):
            included = not negated
    return included


def npm_document(raw, manifest):
    doc = mapping(json.loads(raw.decode("utf-8-sig"), parse_constant=reject_constant))
    if doc.get("lockfileVersion") not in (2, 3) or "packages" not in doc:
        # lockfileVersion 1 records a nested tree without install locations for every package.
        raise Unsupported("unsupported npm lockfile version")
    packages = mapping(doc["packages"])
    total = 0
    for key, entry in packages.items():
        _string(key)
        mapping(entry)
        for field in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
            total += len(mapping(entry.get(field, {})))
    _budget(len(packages), total)
    # Deep install locations make each lookup expensive, so the lookup work has its own budget.
    spend = _meter(MAX_LOOKUP_STEPS, "lockfile lookup limit")

    root = packages.get("", {})
    components, edges = [], defaultdict(set)
    for key in sorted(packages):
        entry = packages[key]
        if key and entry.get("link") is not True:
            name = entry.get("name", _folder_name(key))
            component = {"bom-ref": _ref(key), "name": name}
            version = entry.get("version")
            if version is not None:
                component["version"] = version
                purl = package_url("npm", _string(name), _string(version))
                if purl:
                    component["purl"] = purl
            components.append(component)
        if entry.get("link") is True:
            continue
        fields = ["dependencies", "optionalDependencies", "peerDependencies"]
        if not _installed(key):
            fields.append("devDependencies")
        children = edges[_ref(key) if key else ROOT_REF]
        names = [_string(name) for field in fields for name in entry.get(field, {})]
        folders = _search_folders(key, spend) if names else []
        for name in names:
            target = _lookup(packages, folders, name, spend)
            if target and target != key:
                children.add(_ref(target))
    patterns = _workspace_patterns(root.get("workspaces"))
    if patterns:
        spend = _meter(MAX_WORKSPACE_STEPS, "lockfile workspace limit")
        # npm records workspaces only in the root's `workspaces` patterns and as links in the root's node_modules
        # to folders inside the root; like npm, the root depends on each linked folder that the patterns match.
        # Other links there, such as a workspace's `file:` dependency, are not dependencies of the root.
        for key, entry in packages.items():
            if entry.get("link") is True and key.rfind("node_modules/") == 0:
                target = _link_target(packages, entry)
                if (target and not _installed(target) and target.split("/", 1)[0] != ".."
                        and _is_workspace(patterns, target, spend)):
                    edges[ROOT_REF].add(_ref(target))
    name = root.get("name") if isinstance(root.get("name"), str) and root["name"].strip() else None
    version = root.get("version") if name and isinstance(root.get("version"), str) else None
    return _document(name or PurePosixPath(manifest).name, version, components, edges)


# Cargo ----------------------------------------------------------------------------------------------------

def cargo_document(raw, manifest):
    doc = tomllib.loads(raw.decode("utf-8-sig"))
    rows = array(doc.get("package", []))
    if "root" in doc:
        # Version 1 lockfiles name the root crate in a [root] table; Cargo reads it as the first package.
        rows = [doc["root"], *rows]
    total = 0
    packages = []
    for row in rows:
        row = mapping(row)
        source = row.get("source")
        dependencies = tuple(_string(d) for d in array(row.get("dependencies", [])))
        total += len(dependencies)
        packages.append((_string(row["name"]), _string(row["version"]),
                         _string(source) if source is not None else None, dependencies))
    _budget(len(packages), total)
    by_name, by_version, by_source = defaultdict(list), defaultdict(list), defaultdict(list)
    for item in packages:
        by_name[item[0]].append(item)
        by_version[item[:2]].append(item)
        if item[2] is not None:
            # Dependency strings name a git source without its #commit fragment.
            by_source[(*item[:2], item[2].split("#", 1)[0])].append(item)
    refs = {}
    for item in packages:
        name, version, source, _ = item
        ref = f"{name}@{version}"
        if len(by_version[(name, version)]) > 1:
            ref += f" ({source or 'path'})"
        refs[item] = _ref(ref)

    def pick(found):
        # Cargo never writes the source of a path package, so a string without one names the only path package
        # with that name and version, or else the only package.
        paths = [item for item in found if item[2] is None]
        found = paths or found
        return refs[found[0]] if len(found) == 1 else None

    # Lookups by "name" and "name version"; the name must have one version.
    by_spec = {(name,): pick(found) if len({item[1] for item in found}) == 1 else None
               for name, found in by_name.items()}
    by_spec.update({key: pick(found) for key, found in by_version.items()})

    def resolve(spec):
        # Cargo writes "name", "name version" or "name version (source)", whichever is unambiguous.
        parts = spec.split(" ", 2)
        if len(parts) < 3:
            return by_spec.get(tuple(parts))
        source = parts[2][1:-1] if parts[2][:1] == "(" and parts[2][-1:] == ")" else None
        found = by_source.get((parts[0], parts[1], source), ())
        return refs[found[0]] if len(found) == 1 else None

    components, edges, incoming = [], defaultdict(set), set()
    for item in packages:
        name, version, source, dependencies = item
        ref = refs[item]
        component = {"bom-ref": ref, "name": name, "version": version}
        purl = package_url("cargo", name, version)
        if purl:
            component["purl"] = purl
        components.append(component)
        for spec in dependencies:
            target = resolve(spec)
            if target and target != ref:
                edges[ref].add(target)
                incoming.add(target)
    # Cargo.lock names no root. Workspace members and path dependencies have no source; those that nothing
    # in the lockfile depends on are the top of the graph. Members that depend on each other in a cycle (a
    # dev-dependency on a test helper) are not, so each one the roots cannot reach becomes a root in turn.
    reached = set()

    def reach(ref):
        pending = [ref]
        reached.add(ref)
        while pending:
            for child in edges.get(pending.pop(), ()):
                if child not in reached:
                    reached.add(child)
                    pending.append(child)

    members = sorted(item for item in packages if item[2] is None)
    roots = [refs[item] for item in members if refs[item] not in incoming]
    for ref in roots:
        reach(ref)
    for item in members:
        if refs[item] not in reached:
            roots.append(refs[item])
            reach(refs[item])
    edges[ROOT_REF] = set(roots)
    return _document(PurePosixPath(manifest).name, None, components, edges)


# File name -> (converter, whether copies of one package key are merged).
CONVERTERS = {**{name: (npm_document, True) for name in NPM_LOCKFILES},
              **{name: (cargo_document, False) for name in CARGO_LOCKFILES}}


def derive(root, manifests, limit):
    """Graphs for the lockfiles that `manifests` name inside the checkout `root`.

    Returns (graphs, statuses): graphs maps manifest -> (DependencyGraph, sha256, "lockfile") for at most `limit`
    manifests in sorted order; statuses maps every other manifest to `unsupported_manifest`,
    `unreadable_manifest` or, beyond the limit, `truncated`.
    """
    graphs, statuses = {}, {}
    for manifest in sorted(manifests):
        try:
            canonical = flow_path(manifest) == manifest
        except ValueError:
            canonical = False
        if not canonical:
            # Never opened. Findings only record canonical paths, so this is a defensive check.
            statuses[manifest] = "unreadable_manifest"
            continue
        converter = CONVERTERS.get(PurePosixPath(manifest).name)
        if converter is None:
            statuses[manifest] = "unsupported_manifest"
            continue
        if len(graphs) >= limit:
            statuses[manifest] = "truncated"
            continue
        convert, merge = converter
        try:
            raw = ownership.read_checkout_file(root, manifest, MAX_GRAPH_BYTES)
            if raw is None or len(raw) > MAX_GRAPH_BYTES:
                raise ValueError("lockfile unavailable")
            graph = DependencyGraph(convert(raw, manifest), merge_duplicates=merge)
        except Unsupported:
            statuses[manifest] = "unsupported_manifest"
            continue
        except (*INVALID, UnicodeDecodeError, tomllib.TOMLDecodeError):
            statuses[manifest] = "unreadable_manifest"
            continue
        graphs[manifest] = (graph, hashlib.sha256(raw).hexdigest(), "lockfile")
    return graphs, statuses

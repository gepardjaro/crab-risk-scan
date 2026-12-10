"""Dependency graphs derived from lockfiles in the scanned checkout (scan --derive-dependency-paths).

Each supported lockfile becomes a CycloneDX-shaped document that `DependencyGraph` reads, so the node, edge,
depth, path and step limits and the walker are the ones used for supplied BOMs. Lockfiles are untrusted:
nothing is fetched, installed or executed, and failures are reported as fixed statuses without file content.

Supported: npm `package-lock.json` and `npm-shrinkwrap.json` with lockfileVersion 2 or 3, and `Cargo.lock`.
Copies of one npm name@version in several node_modules folders count as one package with several paths; one
Cargo name@version from two sources stays `ambiguous_component`.
"""
import hashlib
import json
import tomllib
from collections import defaultdict
from pathlib import PurePosixPath

from .. import ownership
from ..evidence import INVALID, array, flow_path, mapping, package_url, reject_constant
from .remediation_graph import MAX_EDGES, MAX_GRAPH_BYTES, MAX_NODES, DependencyGraph

ROOT_REF = "."
MAX_KEY = 4096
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


def _lookup(packages, key, name):
    """The lockfile key Node's module lookup reaches from the folder `key` for `name`, following one link."""
    parts = key.split("/") if key else []
    for index in range(len(parts), -1, -1):
        if index and parts[index - 1] == "node_modules":
            continue
        prefix = "/".join(parts[:index])
        candidate = (prefix + "/" if prefix else "") + "node_modules/" + name
        entry = packages.get(candidate)
        if entry is None:
            continue
        if entry.get("link") is True:
            target = entry.get("resolved")
            if not isinstance(target, str) or not target or target not in packages:
                return None
            if packages[target].get("link") is True:
                return None
            return target
        return candidate
    return None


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
        for field in fields:
            for name in entry.get(field, {}):
                target = _lookup(packages, key, _string(name))
                if target and target != key:
                    children.add(_ref(target))
    name = root.get("name") if isinstance(root.get("name"), str) and root["name"].strip() else None
    version = root.get("version") if name and isinstance(root.get("version"), str) else None
    return _document(name or PurePosixPath(manifest).name, version, components, edges)


# Cargo ----------------------------------------------------------------------------------------------------

def cargo_document(raw, manifest):
    doc = tomllib.loads(raw.decode("utf-8-sig"))
    rows = array(doc.get("package", []))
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
    by_name, by_version = defaultdict(list), defaultdict(list)
    for item in packages:
        by_name[item[0]].append(item)
        by_version[item[:2]].append(item)
    refs = {}
    for item in packages:
        name, version, source, _ = item
        ref = f"{name}@{version}" if len(by_version[(name, version)]) == 1 else f"{name}@{version} ({source})"
        refs[item] = _ref(ref)

    def resolve(spec):
        # Cargo writes "name", "name version" or "name version (source)", whichever is unambiguous.
        parts = spec.split(" ", 2)
        if len(parts) == 1:
            found = by_name.get(parts[0], [])
        else:
            found = by_version.get((parts[0], parts[1]), [])
            if len(parts) == 3:
                found = [p for p in found if parts[2] == f"({p[2]})"]
        return refs[found[0]] if len(found) == 1 else None

    components, edges, incoming = [], defaultdict(set), set()
    for item in packages:
        name, version, source, dependencies = item
        component = {"bom-ref": refs[item], "name": name, "version": version}
        purl = package_url("cargo", name, version)
        if purl:
            component["purl"] = purl
        components.append(component)
        for spec in dependencies:
            target = resolve(spec)
            if target and target != refs[item]:
                edges[refs[item]].add(target)
                incoming.add(target)
    # Cargo.lock names no root. Workspace members and path dependencies have no source; those that nothing
    # in the lockfile depends on are the top of the graph.
    edges[ROOT_REF] = {refs[item] for item in packages if item[2] is None and refs[item] not in incoming}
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

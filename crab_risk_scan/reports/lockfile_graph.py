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
import posixpath
import re
import tomllib
from collections import defaultdict
from itertools import accumulate
from pathlib import PurePosixPath
from urllib.parse import unquote_plus, urlsplit

from .. import ownership
from ..evidence import INVALID, array, flow_path, mapping, package_url, reject_constant
from .remediation_graph import MAX_EDGES, MAX_GRAPH_BYTES, MAX_NODES, DependencyGraph

ROOT_REF = "."
MAX_KEY = 4096
# Folders probed by npm module lookups in one lockfile; deep install locations make each lookup expensive.
MAX_LOOKUP_STEPS = 1 << 19
NPM_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")
CARGO_LOCKFILES = ("Cargo.lock",)
SUPPORTED = NPM_LOCKFILES + CARGO_LOCKFILES
# Dependency specs that npm-package-arg reads as local paths, and those of them that are absolute.
LOCAL_PATH = re.compile(r"[./\\]|~/|[a-zA-Z]:")
ABSOLUTE_PATH = re.compile(r"/|~/|[a-zA-Z]:")
# Beyond these, or when matching link targets against the root's workspace patterns would compare more
# characters, CRAB recognises workspaces from the links alone.
MAX_WORKSPACE_PATTERNS = 1024
MAX_WORKSPACE_PATTERN = 256
MAX_WORKSPACE_STEPS = 1 << 22
INNER_BRACES = re.compile(r"\{([^{}]*)\}")
# The query fields that name a git reference; as in Cargo, the last one wins and `ref` is a branch.
GIT_REFERENCE = re.compile(r"(?:^|&)(branch|ref|tag|rev)(?:=([^&]*))?(?=&|$)")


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


def _adopt(edges, roots, candidates):
    """Add to the set `roots`, in order, each of `candidates` that the roots cannot reach yet, so that packages
    that depend on each other in a cycle still have paths."""
    reached = set()

    def reach(ref):
        pending = [ref]
        while pending:
            ref = pending.pop()
            if ref not in reached:
                reached.add(ref)
                pending.extend(child for child in edges.get(ref, ()) if child not in reached)

    for ref in sorted(roots):
        reach(ref)
    for ref in candidates:
        if ref not in reached:
            roots.add(ref)
            reach(ref)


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


def _names_folder(key, spec, target):
    """True when a dependency spec of the package at `key` is a local folder that leads to the folder `target`.

    Local folders are `file:` and `link:` specs and, as in npm-package-arg, paths such as `../x`, `./x`, `/x`,
    `~/x` or `C:x`. CRAB does not know where the checkout is, so an absolute path leads to every folder that it
    ends with (`/src/app/libs/x` to `libs/x` and to `../app/libs/x`).
    """
    if not isinstance(spec, str):
        return False
    if spec.startswith(("file:", "link:")):
        spec = spec.partition(":")[2]
    elif not LOCAL_PATH.match(spec):
        return False
    path = spec.replace("\\", "/")
    if ABSOLUTE_PATH.match(path):
        return posixpath.normpath(path).endswith("/" + re.sub(r"^(?:\.\./)+", "", target))
    return posixpath.normpath(posixpath.join(key, path)) == target


def _globs(pattern, spend):
    """The brace expansions of a workspace pattern, each a tuple of folder name patterns, or None when the
    pattern uses syntax that CRAB does not evaluate: `[...]`, extglobs, backslashes and brace ranges.

    A name pattern is (text, pieces): pieces is None for a literal name and for `**`, else the parts between
    `*`s as (compiled pattern, length), in which `?` matches one character.
    """
    if len(pattern) > MAX_WORKSPACE_PATTERN or any(c in pattern for c in "[]()\\"):
        return None
    pending, expanded = [pattern], []
    while pending:
        item = pending.pop()
        group = INNER_BRACES.search(item)
        if group is None:
            if "{" in item or "}" in item:
                return None
            expanded.append(item)
        elif "," not in group[1]:
            return None
        else:
            choices = group[1].split(",")
            spend(len(choices) * len(item))
            pending += [item[:group.start()] + choice + item[group.end():] for choice in choices]
    globs = []
    for item in expanded:
        segments = []
        for part in item.split("/"):
            if part in ("", "."):
                continue
            pieces = None
            if part != "**" and any(c in part for c in "*?"):
                pieces = tuple((re.compile("".join("." if c == "?" else re.escape(c) for c in piece), re.S),
                                len(piece)) for piece in part.split("*"))
            segments.append((part, pieces))
        if segments:
            globs.append(tuple(segments))
    return globs


def _name_matches(segment, name, spend):
    """True when a folder name pattern from `_globs` matches the folder name `name`. Like minimatch without
    `dot`, a wildcard matches neither `.` nor `..`, nor a hidden name unless the pattern starts with `.`."""
    text, pieces = segment
    if pieces is None:
        return text == name
    if name in (".", "..") or (name.startswith(".") and not text.startswith(".")):
        return False
    spend(len(text) + len(name) * len(pieces))
    if len(pieces) == 1:
        return len(name) == pieces[0][1] and pieces[0][0].match(name) is not None
    # Each piece matches a fixed number of characters: the first starts the name, the last ends it and the
    # others are found leftmost in between.
    (first, size), (last, last_size) = pieces[0], pieces[-1]
    end = len(name) - last_size
    if end < size or first.match(name) is None or last.match(name, end) is None:
        return False
    position = size
    for piece, _ in pieces[1:-1]:
        found = piece.search(name, position, end)
        if found is None:
            return False
        position = found.end()
    return True


def _glob_matches(segments, parts, spend):
    """True when the folder `parts` matches the glob `segments`; `**` stands for any number of folders that are
    not hidden."""
    spend((len(segments) + 1) * (len(parts) + 1))
    reach = [True] + [False] * len(parts)  # reach[j]: the segments so far match the first j folders
    for segment in segments:
        if segment[0] == "**":
            for j in range(1, len(parts) + 1):
                reach[j] = reach[j] or (reach[j - 1] and not parts[j - 1].startswith("."))
        else:
            reach = [False] + [reach[j - 1] and _name_matches(segment, parts[j - 1], spend)
                               for j in range(1, len(parts) + 1)]
    return reach[-1]


def _matcher(globs, spend):
    """A function that tells whether one of `globs` matches a folder; globs without wildcards are looked up."""
    paths = {"/".join(text for text, _ in glob) for glob in globs
             if all(pieces is None and text != "**" for text, pieces in glob)}
    wild = [glob for glob in globs if "/".join(text for text, _ in glob) not in paths]
    return lambda folder: folder in paths or any(_glob_matches(glob, folder.split("/"), spend) for glob in wild)


def _pattern_workspaces(declared, folders):
    """The folders among `folders` that the root's `workspaces` patterns include, as @npmcli/map-workspaces reads
    them: a list, or `packages` in an object; a leading `./` or `/` is ignored; an odd number of leading `!`
    excludes. CRAB errs towards fewer workspaces: a pattern that it does not evaluate includes nothing, every
    exclusion applies wherever it appears, and when an exclusion cannot be evaluated or the patterns exceed a
    limit, no folder is included.
    """
    if isinstance(declared, dict):
        declared = declared.get("packages")
    if (not isinstance(declared, list) or len(declared) > MAX_WORKSPACE_PATTERNS
            or not all(isinstance(pattern, str) for pattern in declared)):
        return set()
    spend = _meter(MAX_WORKSPACE_STEPS, "lockfile workspace limit")
    try:
        included, excluded = [], []
        for pattern in declared:
            bangs = len(pattern) - len(pattern.lstrip("!"))
            pattern = re.sub(r"^\.?/+", "", pattern[bangs:])
            globs = _globs(pattern, spend)
            if bangs % 2 == 0:
                included.append((pattern, globs or []))
            elif globs is None:
                return set()
            else:
                excluded += globs
        # Like map-workspaces, drop an inclusion whose text an exclusion matches.
        included = [glob for text, globs in included
                    if not any(_glob_matches(e, text.split("/"), spend) for e in excluded) for glob in globs]
        includes, excludes = _matcher(included, spend), _matcher(excluded, spend)
        return {folder for folder in folders if not _installed(folder) and includes(folder) and not excludes(folder)}
    except ValueError:
        return set()


def _workspaces(packages, declared):
    """The folders that links in the root's node_modules lead to, in order, and those that are workspaces.

    npm records workspaces in the root's `workspaces` patterns and as links there, and links there the local
    folder dependencies of workspaces too. A link target is a workspace when the patterns include it or when no
    package other than the root declares a local folder dependency under the link's name that leads to it.
    """
    links = {}
    for key, entry in packages.items():
        if entry.get("link") is True and key.rfind("node_modules/") == 0:
            target = _link_target(packages, entry)
            if target:
                links[key[len("node_modules/"):]] = target
    explained = set()
    for key, entry in packages.items():
        if not key:
            continue
        for field in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
            for name, spec in entry.get(field, {}).items():
                if name in links and _names_folder(key, spec, links[name]):
                    explained.add(name)
    targets = sorted(set(links.values()))
    found = {target for name, target in links.items() if name not in explained}
    return targets, found | _pattern_workspaces(declared, targets)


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
    if isinstance(root.get("workspaces"), (list, dict)):
        targets, workspaces = _workspaces(packages, root["workspaces"])
        edges[ROOT_REF].update(_ref(target) for target in workspaces)
        # A link target that the root still cannot reach is a workspace that CRAB did not recognise.
        _adopt(edges, edges[ROOT_REF], [_ref(target) for target in targets])
    name = root.get("name") if isinstance(root.get("name"), str) and root["name"].strip() else None
    version = root.get("version") if name and isinstance(root.get("version"), str) else None
    return _document(name or PurePosixPath(manifest).name, version, components, edges)


# Cargo ----------------------------------------------------------------------------------------------------

def _canonical_url(url):
    """A URL as Cargo's CanonicalUrl compares it: without one trailing `/` or a `.git` suffix, and on github.com
    with the https scheme and a lower-case path."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return url
    scheme, path = parts.scheme.lower(), parts.path
    if path.endswith("/"):
        path = path[:-1]
    if host == "github.com":
        scheme, path = "https", path.lower()
    if path.endswith(".git"):
        path = path[:-4]
    return scheme, parts.netloc.lower(), path, parts.query


def _source_key(source, default):
    """A Cargo source as SourceId equality compares it: kind and canonical URL, and for git the branch, tag or
    revision, but not the commit. No reference is the reference `default`."""
    kind, plus, url = source.partition("+")
    if not plus:
        return source
    if kind != "git":
        return kind, _canonical_url(url)
    url, _, query = url.partition("?")
    found = GIT_REFERENCE.findall(query)
    key, value = found[-1] if found else default
    return kind, _canonical_url(url), ("branch" if key == "ref" else key, unquote_plus(value))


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
    # Version 1 and 2 lockfiles write `branch=master` in a package's source but not in dependency strings, and
    # hold one of the two at most; from version 3, Cargo keeps the default branch apart from `master`.
    lock_version = doc.get("version")
    default = ("default", "") if type(lock_version) is int and lock_version >= 3 else ("branch", "master")
    by_name, by_version, by_source = defaultdict(list), defaultdict(list), defaultdict(list)
    for item in packages:
        by_name[item[0]].append(item)
        by_version[item[:2]].append(item)
        if item[2] is not None:
            # Dependency strings name a git source without its #commit fragment. Lockfile versions 1 to 3 do not
            # encode a `#` in a branch name, so the commit follows the last one.
            source = item[2].rpartition("#")[0] if "#" in item[2] else item[2]
            by_source[(*item[:2], _source_key(source, default))].append(item)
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
        if parts[2][:1] != "(" or parts[2][-1:] != ")":
            return None
        found = by_source.get((parts[0], parts[1], _source_key(parts[2][1:-1], default)), ())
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
    members = sorted(item for item in packages if item[2] is None)
    roots = {refs[item] for item in members if refs[item] not in incoming}
    _adopt(edges, roots, [refs[item] for item in members])
    edges[ROOT_REF] = roots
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

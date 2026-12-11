"""Read paths only from a manifest-scoped, caller-supplied CycloneDX component graph."""
import copy
import hashlib
import json
import re
import stat
from collections import defaultdict
from pathlib import Path

from ..evidence import array, mapping, package_url, purl_identity, purl_key, reject_constant, text

MAX_NODES = 8192
MAX_EDGES = 32768
MAX_DEPTH = 32
MAX_PATHS = 8
MAX_STEPS = 65536
MAX_OUTPUT_NODES = 8192
MAX_GRAPH_BYTES = 16 * 1024 * 1024
# Graphs in one scan report, supplied with --dependency-graph or derived from lockfiles.
MAX_GRAPHS = 32
# Path evidence written into one scan report, counted once per finding that carries it.
MAX_REPORT_PATH_BYTES = 8 * 1024 * 1024


# Retain qualifiers and subpaths: two distributions with the same base PURL need not match.
_key = purl_identity


def _recorded_key(package):
    key = _key(package["purl"], package["version"])
    if key:
        expected = package_url(package["ecosystem"], package["name"], package["version"])
        if expected is None or key[0] == purl_key(expected):
            return key
    return None


def package_scope(package):
    key = _recorded_key(package)
    if key:
        return ("purl", package["version"], key)
    # Never invent a PURL for an opaque observation or let conflicting fields join a valid PURL.
    return ("opaque", package["ecosystem"], package["name"], package["version"],
            package["purl"] is not None, package["purl"] or "")


# Qualifiers that differ between images of one package release: the platform's architecture, and the
# distribution point release that producers spell differently (Trivy `debian-12.4`, Syft `debian-12`).
# `distro` is dropped whole, never normalized: the same name and version in two distribution releases
# (apk `distro=3.18.4` and `3.19.1`) is one scope on purpose. Each image row keeps its own package URL, and
# fixes that differ between the releases fall to manual review (conflicting_fixed_versions).
CROSS_IMAGE_QUALIFIERS = frozenset({"arch", "distro"})


def image_scope(package):
    """The scope that groups one package release across images and platforms.

    Like package_scope, but a valid package URL drops its `arch` and `distro` qualifiers, so the same deb,
    apk or rpm release in an amd64 and an arm64 image is one scope. Every other qualifier and the subpath
    still distinguish packages; an opaque package keeps its exact package_scope."""
    key = _recorded_key(package)
    if key:
        normalized, qualifiers, subpath = key
        return ("purl", package["version"], normalized,
                tuple(pair for pair in qualifiers if pair[0] not in CROSS_IMAGE_QUALIFIERS), subpath)
    return package_scope(package)


def _node(value, limit=256):
    """A string copied into path nodes. Lone surrogates cannot be encoded as UTF-8 by report consumers."""
    text(value, limit)
    if re.search(r"[\ud800-\udfff]", value):
        raise ValueError("invalid text")
    return value


def evidence(status, paths=()):
    return {"status": status, "paths": list(paths)}


class DependencyGraph:
    """Paths from the BOM's metadata component to a package.

    With `merge_duplicates`, components that share one package key are copies of the same installed version
    (an npm lockfile can place one name@version in several node_modules folders): paths to every copy are
    listed instead of reporting `ambiguous_component`. Only CRAB's own lockfile conversion sets it."""

    def __init__(self, doc, *, merge_duplicates=False):
        self.merge_duplicates = merge_duplicates
        if doc["bomFormat"] != "CycloneDX" or not isinstance(doc["specVersion"], str):
            raise ValueError("expected CycloneDX")
        root = mapping(mapping(doc.get("metadata", {})).get("component", {}))
        self.root = _node(root["bom-ref"]) if "bom-ref" in root else None
        self.components = {}
        self.matches = defaultdict(list)
        pending = list(array(doc.get("components", [])))
        pending.extend(array(root.get("components", [])))
        count = 0
        while pending:
            item = mapping(pending.pop())
            count += 1
            if count > MAX_NODES:
                raise ValueError("component limit")
            ref, version = item.get("bom-ref"), item.get("version")
            if version is not None:
                _node(version)
            if ref is not None:
                _node(ref)
                if ref in self.components or ref == self.root:
                    raise ValueError("duplicate component reference")
                self.components[ref] = {"ref": ref, "name": _node(item["name"], 1024), "version": version}
            purl = item.get("purl")
            key = _key(text(purl, 1100), version) if purl is not None else None
            if key:
                self.matches[key].append(ref)
            pending.extend(array(item.get("components", [])))
        if self.root is not None:
            version = root.get("version")
            self.components[self.root] = {"ref": self.root, "name": _node(root["name"], 1024),
                                          "version": _node(version) if version is not None else None}

        edges, parents = {}, defaultdict(list)
        total = 0
        for row in array(doc.get("dependencies", [])):
            ref = text(row["ref"])
            children = array(row.get("dependsOn", []))
            total += len(children)
            if ref in edges or len(edges) >= MAX_NODES + 1 or total > MAX_EDGES:
                raise ValueError("duplicate or oversized dependency graph")
            edges[ref] = {child for child in map(text, children) if child in self.components}
            if ref in self.components:
                for child in edges[ref]:
                    parents[child].append(ref)
        # Only the metadata component is evidence of a root. Disconnected subgraphs and
        # undeclared references cannot supply a path (even if their node has no incoming edge).
        reachable = set()
        pending = [self.root] if self.root is not None else []
        while pending:
            ref = pending.pop()
            if ref not in reachable:
                reachable.add(ref)
                pending.extend(edges.get(ref, ()))
        self.parents = {r: sorted(p for p in parents[r] if p in reachable) for r in reachable}
        self.reset()

    def reset(self):
        """Restore the traversal budgets, which every paths() call on this graph shares."""
        self.remaining = MAX_STEPS
        self.output_nodes = MAX_OUTPUT_NODES

    def paths(self, package):
        if self.root is None:
            return evidence("no_root")
        key = _recorded_key(package)
        refs = self.matches.get(key, ())
        if len(refs) > 1 and not self.merge_duplicates:
            return evidence("ambiguous_component")
        if not refs or None in refs:
            return evidence("unmatched_component")
        targets = sorted(ref for ref in set(refs) if ref in self.parents)
        if not targets:
            return evidence("no_path")
        paths = []
        truncated = False

        def walk():
            nonlocal truncated
            for parent in self.parents[path[-1]]:
                if self.remaining == 0 or self.output_nodes < 2:
                    truncated = True
                    return
                self.remaining -= 1
                if parent in visiting:
                    continue
                if len(path) >= MAX_DEPTH:
                    truncated = True
                elif parent == self.root:
                    if len(paths) == MAX_PATHS or len(path) + 1 > self.output_nodes:
                        truncated = True
                        return
                    self.output_nodes -= len(path) + 1
                    paths.append([self.components[parent], *(self.components[r] for r in reversed(path))])
                else:
                    path.append(parent)
                    visiting.add(parent)
                    walk()
                    visiting.remove(parent)
                    path.pop()
                if truncated and len(paths) == MAX_PATHS:
                    return

        for ref in targets:
            visiting = {ref}
            path = [ref]
            walk()
            if truncated and (len(paths) == MAX_PATHS or self.remaining == 0 or self.output_nodes < 2):
                break
        if not paths and not truncated:
            return evidence("no_path")
        return evidence("truncated" if truncated else "available", paths)


def load_graph(path):
    """A DependencyGraph from a local regular CycloneDX JSON file, and the SHA-256 of its bytes."""
    path = Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_GRAPH_BYTES + 1)
    if len(raw) > MAX_GRAPH_BYTES:
        raise ValueError("file size limit")
    digest = hashlib.sha256(raw).hexdigest()
    return DependencyGraph(json.loads(raw, parse_constant=reject_constant)), digest


def eligible(hit):
    """A manifest-scoped dependency advisory: the findings that dependency paths describe."""
    return (hit.get("category") == "sca" and hit.get("kind") == "vulnerability" and bool(hit.get("manifest"))
            and bool(hit.get("package")) and not hit.get("image_digest") and hit.get("risk_type") != "license")


def image_eligible(hit):
    """An image package advisory: a vulnerability finding of a package inside one identified image."""
    return (hit.get("category") == "container" and hit.get("kind") == "vulnerability" and bool(hit.get("package"))
            and bool(hit.get("image_digest")) and hit.get("risk_type") != "license")


def representative(hits):
    """The package record that stands for every finding of one (manifest, package scope)."""
    return min((h["package"] for h in hits), key=lambda p: (p["ecosystem"], p["name"], p["version"], p["purl"] or ""))


def scoped(findings):
    """Eligible findings keyed by (manifest, package_scope)."""
    scopes = defaultdict(list)
    for hit in findings:
        if eligible(hit):
            scopes[(hit["manifest"], package_scope(hit["package"]))].append(hit)
    return scopes


def _size(value):
    return len(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def attach_paths(findings, graphs, statuses=None):
    """Set dependency_paths on every eligible finding in place.

    `graphs` maps manifest -> (graph, sha256) for a supplied BOM or (graph, sha256, source) for a graph CRAB
    derived itself; `statuses` maps a manifest without a graph to the fixed path-free status its findings get
    (default `not_supplied`). Scopes are visited in the remediation worklist's order and each graph's budgets
    restart per call, so a finding receives the same evidence as `remediation --inventory` for the written
    report, unless the report-wide budget replaced it with an empty truncated list. Only evidence that carries
    paths spends that budget; fixed-size statuses without paths are always kept, so missing evidence stays
    explicit.
    """
    statuses = statuses or {}
    scopes = scoped(findings)
    counts = defaultdict(int)
    budget = MAX_REPORT_PATH_BYTES
    current = None
    for manifest, scope in sorted(scopes):
        hits = scopes[(manifest, scope)]
        graph = graphs.get(manifest)
        if graph is not None and manifest != current:
            graph[0].reset()
        current = manifest
        if graph is not None:
            found = graph[0].paths(representative(hits))
        else:
            found = evidence(statuses.get(manifest, "not_supplied"))
        if found["paths"]:
            cost = _size(found) * len(hits)
            if cost <= budget:
                budget -= cost
            else:
                found = evidence("truncated")
        if graph is not None:
            counts[manifest] += len(hits)
        for hit in hits:
            hit["dependency_paths"] = copy.deepcopy(found)
    listed = []
    for manifest in sorted(graphs):
        row = {"manifest": manifest, "sha256": graphs[manifest][1], "findings": counts[manifest]}
        if len(graphs[manifest]) > 2:
            row["source"] = graphs[manifest][2]
        listed.append(row)
    return listed

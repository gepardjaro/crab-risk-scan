"""Read paths only from a manifest-scoped, caller-supplied CycloneDX component graph."""
from collections import defaultdict
from urllib.parse import unquote_to_bytes

from ..evidence import array, mapping, package_url, purl_key, text

MAX_NODES = 8192
MAX_EDGES = 32768
MAX_DEPTH = 32
MAX_PATHS = 8
MAX_STEPS = 65536
MAX_OUTPUT_NODES = 8192


def _key(purl, version):
    if not purl:
        return None
    # Retain qualifiers and subpaths: two distributions with the same base PURL need not match.
    base, _, suffix = purl.partition("#")
    base, _, qualifiers = base.partition("?")
    normalized = purl_key(base, version)
    if not normalized or (version and not normalized.endswith("@" + version)):
        return None
    pairs = []
    seen = set()
    if qualifiers:
        for field in qualifiers.split("&"):
            name, sep, value = field.partition("=")
            name = name.lower()
            if not name or not sep or not value or name in seen:
                return None
            seen.add(name)
            pairs.append((name, unquote_to_bytes(value)))
    return normalized, tuple(sorted(pairs)), tuple(map(unquote_to_bytes, suffix.split("/")))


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


def evidence(status, paths=()):
    return {"status": status, "paths": list(paths)}


class DependencyGraph:
    def __init__(self, doc):
        if doc["bomFormat"] != "CycloneDX" or not isinstance(doc["specVersion"], str):
            raise ValueError("expected CycloneDX")
        root = mapping(mapping(doc.get("metadata", {})).get("component", {}))
        self.root = text(root["bom-ref"]) if "bom-ref" in root else None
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
                text(version)
            if ref is not None:
                text(ref)
                if ref in self.components or ref == self.root:
                    raise ValueError("duplicate component reference")
                self.components[ref] = {"ref": ref, "name": text(item["name"], 1024), "version": version}
            purl = item.get("purl")
            key = _key(text(purl, 1100), version) if purl is not None else None
            if key:
                self.matches[key].append(ref)
            pending.extend(array(item.get("components", [])))
        if self.root is not None:
            version = root.get("version")
            self.components[self.root] = {"ref": self.root, "name": text(root["name"], 1024),
                                          "version": text(version) if version is not None else None}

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
        self.remaining = MAX_STEPS
        self.output_nodes = MAX_OUTPUT_NODES

    def paths(self, package):
        if self.root is None:
            return evidence("no_root")
        key = _recorded_key(package)
        refs = self.matches.get(key, ())
        if len(refs) > 1:
            return evidence("ambiguous_component")
        if not refs or refs[0] is None:
            return evidence("unmatched_component")
        ref = refs[0]
        if ref not in self.parents:
            return evidence("no_path")
        paths = []
        truncated = False
        visiting = {ref}
        path = [ref]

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

        walk()
        return evidence("truncated" if truncated else "available", paths)

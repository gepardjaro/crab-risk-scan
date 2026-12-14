"""Conservative correlation and inventory joins."""
import re
from collections import defaultdict

from .evidence import LEVELS, array, fingerprint, purl_identity, purl_key, text

SOURCE_EQUIVALENTS = {("crab", "CRAB-PY-001"): "python-unverified-tls",
                      ("bandit", "B323"): "python-unverified-tls"}
COMPONENT_LIMIT = 200_000
# Image inventory rows in one report; every row belongs to an image_archives row, which are at most 16.
IMAGE_INVENTORY_LIMIT = 16
# Qualifiers that may separate two inventory components with the same base package URL and version.
# `distro`, `upstream` and `repository_url` are never compared: Trivy and Syft spell them differently
# (for example distro=debian-12.4 against distro=debian-12).
TIEBREAK_QUALIFIERS = frozenset({"arch", "type", "classifier"})
INVENTORY_STATUSES = ("complete", "failed", "skipped")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def groups(findings, revision):
    parents = list(range(len(findings)))
    by_key = {}

    def root(i):
        while parents[i] != i:
            parents[i] = parents[parents[i]]
            i = parents[i]
        return i

    for i, hit in enumerate(findings):
        pkg = hit.get("package", {})
        keys = []
        key = purl_key(pkg.get("purl"), pkg.get("version")) if hit.get("risk_type") != "license" else None
        if key:
            location = (hit.get("image_digest"), hit.get("manifest"))
            base = ("package", key, pkg["version"], location)
            keys = [base + (a,) for a in [hit["rule"], *hit.get("aliases", [])]]
        else:
            equivalence = SOURCE_EQUIVALENTS.get((hit["producer"], hit["rule"]))
            # Correlate only a complete location: a saved report may carry the offsets without end_line.
            if equivalence and hit.keys() >= {"byte_offset", "end_line", "end_byte_offset"}:
                keys = [(equivalence, hit["path"], hit["line"], hit["byte_offset"],
                         hit["end_line"], hit["end_byte_offset"])]
        for key in keys:
            previous = by_key.setdefault(key, i)
            parents[root(i)] = root(previous)
    members = defaultdict(list)
    for i, hit in enumerate(findings):
        members[root(i)].append(hit)
    output = []
    for hits in members.values():
        ids = sorted(h["fingerprint"] for h in hits)
        entry = {"id": fingerprint(["map-v1", revision, ids]), "observations": ids,
                 "revision": revision, "mapping_version": 1,
                 "severity": min((h["severity"] for h in hits), key=LEVELS.index)}
        digests = {h.get("image_digest") for h in hits}
        if len(digests) == 1 and None not in digests:
            entry["image_digest"] = digests.pop()
        output.append(entry)
    return output


def licenses_of(item):
    found = []
    for entry in array(item.get("licenses") or []):
        if not isinstance(entry, dict):
            raise ValueError("invalid license entry")
        values = []
        if "expression" in entry:
            values.append(entry["expression"])
        if "license" in entry:
            license_ = entry["license"]
            if not isinstance(license_, dict):
                raise ValueError("invalid license entry")
            values.append(license_["id"] if "id" in license_ else license_["name"])
        for value in values:
            value = text(value)
            if value not in found:
                found.append(value)
    return found


def inventory_components(doc, *, limit=None):
    """(spec_version, components) of a CycloneDX document: components, licenses and direct dependencies.

    Raises ValueError("component limit") above `limit` components (default COMPONENT_LIMIT, read at call
    time) and other INVALID errors for a malformed document."""
    limit = COMPONENT_LIMIT if limit is None else limit
    if doc["bomFormat"] != "CycloneDX" or not isinstance(doc["specVersion"], str) or len(doc["specVersion"]) > 32:
        raise ValueError("expected CycloneDX")
    metadata = doc.get("metadata") or {}
    root_ref = (metadata.get("component") or {}).get("bom-ref") if isinstance(metadata, dict) else None
    graph = doc.get("dependencies")
    direct_refs, reachable = set(), set()
    if isinstance(root_ref, str) and root_ref and graph is not None:
        edges = defaultdict(set)
        for node in array(graph):
            if not isinstance(node, dict) or not isinstance(node.get("ref"), str):
                raise ValueError("invalid dependency node")
            children = array(node.get("dependsOn") or [])
            edges[node["ref"]].update(ref for ref in children if isinstance(ref, str) and ref)
        # Disconnected subgraphs and component nesting do not establish a dependency.
        # Visit each reachable node once, even in cyclic inventories.
        direct_refs = edges.get(root_ref, set())
        pending = list(direct_refs)
        while pending:
            ref = pending.pop()
            if ref != root_ref and ref not in reachable:
                reachable.add(ref)
                pending.extend(edges.get(ref, ()))
    components = []
    pending = list(reversed(array(doc.get("components", []))))
    while pending:
        item = pending.pop()
        if not isinstance(item, dict):
            raise ValueError("invalid component")
        name = item["name"]
        version, purl, ref = item.get("version"), item.get("purl"), item.get("bom-ref")
        if (not isinstance(name, str) or len(name) > 1024
                or any(v is not None and not isinstance(v, str) for v in (version, purl, ref))
                or (version and len(version) > 256) or (purl and len(purl) > 1100)):
            raise ValueError("invalid component")
        direct = None
        if ref in reachable:
            direct = ref in direct_refs
        components.append({"name": name, "version": version, "purl": purl, "licenses": licenses_of(item),
                           "direct": direct, "observations": []})
        if len(components) > limit:
            raise ValueError("component limit")
        pending.extend(reversed(array(item.get("components", []))))
    return doc["specVersion"], components


def link_inventory(doc, findings, *, image_digest=None):
    """Summarize a CycloneDX document: components, licenses and direct dependencies."""
    spec_version, components = inventory_components(doc)
    inventory = {"format": "cyclonedx", "spec_version": spec_version, "components": components}
    if image_digest:
        inventory["image_digest"] = image_digest
    relink(inventory, findings)
    return inventory


def relink(inventory, findings):
    """Recompute finding-to-component links using canonical package URLs."""
    index = defaultdict(list)
    for position, component in enumerate(inventory["components"]):
        component["observations"] = []
        key = purl_key(component["purl"], component["version"])
        if key and component["version"]:
            index[key].append(position)
    for hit in findings:
        if "package" not in hit:
            continue
        if hit.get("risk_type") == "license":
            if hit.get("image_digest") != inventory.get("image_digest"):
                continue  # A license finding of another inventory keeps its own links.
            linked = hit.get("inventory_components", [])
        elif hit.get("image_digest") != inventory.get("image_digest"):
            linked = []
        else:
            pkg = hit["package"]
            linked = list(index.get(purl_key(pkg.get("purl"), pkg["version"]), []))
        hit["inventory_components"] = linked
        for position in linked:
            inventory["components"][position]["observations"].append(hit["fingerprint"])
    for component in inventory["components"]:
        component["observations"] = sorted(set(component["observations"]))


def _parsed(purl, version):
    """The package identity of a PURL. The join already matched on purl_key, which prefers the PURL's own
    version, so a recorded version that spells it differently (a Debian epoch) does not hide the qualifiers."""
    return purl_identity(purl, version) or purl_identity(purl, None)


def _identity(purl, version):
    return _parsed(purl, version) or ("raw", purl)


def _tiebreak(identities, finding):
    """The candidate identities whose allowlisted qualifiers agree with the finding's on every name both carry."""
    parsed = _parsed(finding.get("purl"), finding.get("version"))
    if parsed is None:
        return identities
    wanted = {name: value for name, value in parsed[1] if name in TIEBREAK_QUALIFIERS}
    kept = []
    for identity in identities:
        qualifiers = dict(identity[1]) if identity[0] != "raw" else {}
        if all(qualifiers[name] == value for name, value in wanted.items() if name in qualifiers):
            kept.append(identity)
    return kept


def image_join(components, candidates, package):
    """("matched" | "ambiguous" | "unmatched", linked positions) for a finding's package among the candidate
    components that share its base package URL key and version.

    When the candidates carry more than one package identity, only the TIEBREAK_QUALIFIERS can separate them. A
    tie that remains is ambiguous and links nothing; a tie-break that rules out every identity is unmatched."""
    by_identity = defaultdict(list)
    for position in candidates:
        by_identity[_identity(components[position]["purl"], components[position]["version"])].append(position)
    identities = list(by_identity)
    if len(identities) > 1:
        identities = _tiebreak(identities, package)
    if not identities:  # No candidate, or the tie-break ruled every candidate out.
        return "unmatched", []
    if len(identities) > 1:
        return "ambiguous", []
    return "matched", sorted(by_identity[identities[0]])


def relink_image(row, findings):
    """Link the findings of one image to the components of that image's inventory row.

    Only findings whose `image_digest` equals the row's are touched. A finding joins components on the base
    package URL key and version. When the candidates carry more than one package identity, only the
    TIEBREAK_QUALIFIERS can separate them; a tie that remains is recorded as ambiguous and never linked, and a
    tie-break that rules out every identity leaves the finding unmatched. A single identity is linked without
    comparing qualifiers, as for the checkout inventory."""
    components = row["components"]
    index = defaultdict(list)
    for position, component in enumerate(components):
        component["observations"] = []
        component["ambiguous_observations"] = []
        key = purl_key(component["purl"], component["version"])
        if key and component["version"]:
            index[key].append(position)
    counts = {"matched": 0, "ambiguous": 0, "unmatched": 0}
    ambiguous = set()
    for hit in findings:
        if "package" not in hit or hit.get("image_digest") != row["image_digest"]:
            continue
        if hit.get("risk_type") == "license":
            linked = [p for p in hit.get("inventory_components", []) if type(p) is int and 0 <= p < len(components)]
            hit["inventory_components"] = linked
            for position in linked:
                components[position]["observations"].append(hit["fingerprint"])
            continue
        pkg = hit["package"]
        candidates = index.get(purl_key(pkg.get("purl"), pkg.get("version")), []) if pkg.get("version") else []
        status, hit["inventory_components"] = image_join(components, candidates, pkg)
        counts[status] += 1
        if status == "matched":
            for position in hit["inventory_components"]:
                components[position]["observations"].append(hit["fingerprint"])
        elif status == "ambiguous":
            ambiguous.add(hit["fingerprint"])
            for position in candidates:
                components[position]["ambiguous_observations"].append(hit["fingerprint"])
    for component in components:
        component["observations"] = sorted(set(component["observations"]))
        component["ambiguous_observations"] = sorted(set(component["ambiguous_observations"]))
    row["correlation"] = counts
    row["ambiguous_findings"] = sorted(ambiguous)


def _text_or_none(value):
    return value is None or isinstance(value, str)


def validate_image_inventories(report):
    """Reject a saved report whose `image_inventories` re-evaluation could not read.

    Raises ValueError("invalid image inventory"), a fixed message that never copies input."""
    rows = report.get("image_inventories")
    if rows is None:
        return
    if not isinstance(rows, list) or len(rows) > IMAGE_INVENTORY_LIMIT:
        raise ValueError("invalid image inventory")
    digests = set()
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("image_digest"), str)
                or not IMAGE_DIGEST.fullmatch(row["image_digest"]) or row.get("status") not in INVENTORY_STATUSES
                or row["image_digest"] in digests):
            raise ValueError("invalid image inventory")
        digests.add(row["image_digest"])
        if row["status"] != "complete":
            continue
        components = row.get("components")
        if not isinstance(components, list):
            raise ValueError("invalid image inventory")
        for component in components:
            if (not isinstance(component, dict) or "version" not in component or "purl" not in component
                    or not isinstance(component.get("name"), str)
                    or not _text_or_none(component.get("version")) or not _text_or_none(component.get("purl"))
                    or not isinstance(component.get("licenses"), list)
                    or not all(isinstance(value, str) for value in component["licenses"])
                    or not isinstance(component.get("observations"), list)):
                raise ValueError("invalid image inventory")

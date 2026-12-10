"""Offline dependency worklist. This is a projection, never a scan result or policy input."""
from collections import defaultdict
from itertools import groupby

from ..adapters import semver_key
from ..evidence import load_json, relative_path
from ..reporting import OSV_FIX_EVIDENCE_SUFFIX
from ..triage import image_join
from .markdown import esc, table
from .remediation_graph import DependencyGraph, evidence, image_eligible, image_scope, representative, scoped
from .summary import coverage_complete


REASONS = {
    "missing_fixed_version": "No fixed version recorded",
    "conflicting_fixed_versions": "No common exact fix evidenced for the package",
    "trivy_release_line_unknown": "Trivy may have recorded only the first of several release lines",
    "unconfirmed_upgrade": "The report does not establish a newer applicable release",
    "merged_inputs": "The finding merges inputs without retaining each input's fix constraint",
    "malicious_package": "Review removal or replacement of this malicious package",
}


def _identities(hits):
    """Connected advisory IDs within one exact package scope (including packages without PURLs)."""
    parent = {}

    def root(name):
        parent.setdefault(name, name)
        while name != parent[name]:
            parent[name] = parent[parent[name]]
            name = parent[name]
        return name

    for hit in hits:
        primary = root(hit["rule"])
        for alias in hit.get("aliases", ()):
            parent[root(alias)] = primary
    by_id = defaultdict(list)
    for hit in hits:
        by_id[root(hit["rule"])].append(hit)
    return by_id.values()


def _changes(hits, group_ids, osv_fix_evidence):
    reported = {h["fixed_version"] for h in hits if h.get("fixed_version")}
    buckets = defaultdict(list)
    for identity in _identities(hits):
        reasons, ids, findings, versions = set(), set(), [], set()
        for hit in sorted(identity, key=lambda h: h["fingerprint"]):
            fixed = hit.get("fixed_version")
            if not fixed:
                reasons.add("missing_fixed_version")
            else:
                versions.add(fixed)
                if hit["producer"] == "trivy":
                    reasons.add("trivy_release_line_unknown")
                elif hit["producer"] != "osv" or not osv_fix_evidence:
                    # A legacy fixed_version can sort above installed yet belong to a different
                    # branch or be just the first of several conflicting duplicate observations.
                    reasons.add("unconfirmed_upgrade")
                else:
                    old, new = semver_key(hit["package"]["version"]), semver_key(fixed)
                    if new is None or old is None or new <= old:
                        reasons.add("unconfirmed_upgrade")
            if len(hit.get("inputs", ())) > 1 and not (hit["producer"] == "osv" and osv_fix_evidence):
                reasons.add("merged_inputs")
            if hit.get("risk_type") == "malicious":
                reasons.add("malicious_package")
            ids.update([hit["rule"], *hit.get("aliases", ())])
            row = {k: hit[k] for k in ("fingerprint", "producer", "rule", "severity", "original_severity",
                                       "suppressed", "path", "fixed_version", "new", "package", "image_digest")
                   if k in hit}
            row.update(group_id=group_ids.get(hit["fingerprint"]), aliases=sorted(hit.get("aliases", ())),
                       inputs=sorted(hit.get("inputs", ())))
            findings.append(row)
        if versions and len(reported) > 1:
            reasons.add("conflicting_fixed_versions")
        # Never split an alias identity into competing recommended actions. Keep disagreeing
        # observations (and their individual fix strings) together for manual review.
        candidate = next(iter(versions)) if len(versions) == 1 else None
        buckets[(candidate or "", tuple(sorted(reasons)))].append({"ids": sorted(ids), "findings": findings})
    return [{"status": "manual_review" if reasons else "known_fixed_package_version",
             "reported_version": version or None, "reasons": list(reasons),
             "advisories": sorted(advisories, key=lambda a: a["ids"])}
            for (version, reasons), advisories in sorted(buckets.items())]


def worklist(report, inventories, *, images=False):
    osv_fix_evidence = report["tool"]["version"].endswith(OSV_FIX_EVIDENCE_SUFFIX)
    known_manifests = {hit["manifest"] for hit in report["findings"] if hit.get("manifest")}
    scopes = scoped(report["findings"])
    group_ids = {}
    for group in report["groups"]:
        for fp in group["observations"]:
            if group_ids.setdefault(fp, group["id"]) != group["id"]:
                raise ValueError("ambiguous finding group")
    supplied = {}
    for manifest, path in inventories:
        if relative_path(manifest) != manifest or manifest in supplied:
            raise ValueError("expected one inventory per canonical manifest path")
        if manifest not in known_manifests:
            raise ValueError("inventory manifest is not recorded in the report")
        supplied[manifest] = path

    packages = []
    by_manifest = {manifest: list(keys) for manifest, keys in groupby(sorted(scopes), key=lambda k: k[0])}
    for manifest in sorted(by_manifest.keys() | supplied.keys()):
        graph = DependencyGraph(load_json(supplied[manifest])) if manifest in supplied else None
        for key in by_manifest.get(manifest, ()):
            hits = scopes[key]
            pkg = representative(hits)
            packages.append({"manifest": manifest, "package": pkg,
                             "dependency_paths": graph.paths(pkg) if graph else evidence("not_supplied"),
                             "parent_upgrade": "not_verified", "changes": _changes(hits, group_ids, osv_fix_evidence)})
    doc = {"remediation_version": 1, "target": report["target"], "revision": report["revision"],
           "policy": report["policy"], "incomplete": not coverage_complete(report), "packages": packages}
    if images:
        doc["image_packages"] = image_packages(report, group_ids, osv_fix_evidence)
    return doc


# When findings of one image and package URL disagree, the least certain join is reported.
_INVENTORY_PRECEDENCE = ("ambiguous_component", "unmatched_component", "matched")


def _image_places(report):
    """image digest -> the image_inventories row, else the first image_archives row, of that image."""
    places = {}
    for row in report.get("image_archives", ()):
        if "image_digest" in row:
            places.setdefault(row["image_digest"], row)
    for row in report.get("image_inventories", ()):
        places[row["image_digest"]] = row
    return places


def _per_image_join(ambiguous):
    def status(hit):
        if hit["fingerprint"] in ambiguous:
            return "ambiguous_component"
        return "matched" if hit.get("inventory_components") else "unmatched_component"
    return status


def _single_image_join(components):
    """The single-image SBOM links every component with the finding's base package URL and version. Judge
    those links as a per-image inventory would (triage.image_join), so arch variants are not reported matched."""
    def status(hit):
        linked = hit.get("inventory_components", ())
        candidates = sorted({p for p in linked if type(p) is int and 0 <= p < len(components)})
        return _JOIN_STATUS[image_join(components, candidates, hit["package"])[0]]
    return status


_JOIN_STATUS = {"matched": "matched", "ambiguous": "ambiguous_component", "unmatched": "unmatched_component"}


def _supplied_inventories(report):
    """image digest -> a finding's inventory join status, for every image with an inventory."""
    supplied = {row["image_digest"]: _per_image_join(set(row["ambiguous_findings"]))
                for row in report.get("image_inventories", ()) if row["status"] == "complete"}
    legacy = report.get("inventory") or {}
    if legacy.get("image_digest"):
        supplied.setdefault(legacy["image_digest"], _single_image_join(legacy.get("components", [])))
    return supplied


def image_packages(report, group_ids, osv_fix_evidence):
    """Image package advisories grouped by package release across images and platforms.

    `arch` and `distro` qualifiers do not split a group (remediation_graph.image_scope); each image entry
    keeps the package URL that image's findings record and how they joined that image's inventory."""
    scopes = defaultdict(list)
    for hit in report["findings"]:
        if image_eligible(hit):
            scopes[image_scope(hit["package"])].append(hit)
    places, supplied = _image_places(report), _supplied_inventories(report)
    work = []
    for scope in sorted(scopes):
        hits = scopes[scope]
        statuses = defaultdict(set)
        for hit in hits:
            digest = hit["image_digest"]
            status = supplied[digest](hit) if digest in supplied else "not_supplied"
            statuses[(digest, hit["package"]["purl"])].add(status)
        images = []
        for (digest, purl), found in sorted(statuses.items(), key=lambda item: (item[0][0], item[0][1] or "")):
            place = places.get(digest, {})
            entry = {"image_digest": digest, "platform": place.get("platform")}
            if place.get("index_digest"):
                entry["index_digest"] = place["index_digest"]
            entry.update(purl=purl, inventory=next((s for s in _INVENTORY_PRECEDENCE if s in found), "not_supplied"))
            images.append(entry)
        work.append({"package": representative(hits), "images": images,
                     "changes": _changes(hits, group_ids, osv_fix_evidence)})
    return work


def markdown(doc):
    policy = doc["policy"]
    lines = ["# Dependency remediation", "", f"Target: {esc(doc['target'])}. "
             f"Stored policy: **{'passed' if policy['passed'] else 'failed'}**. "
             f"Scan incomplete: {'yes' if doc['incomplete'] else 'no'}. "
             f"Actionable findings: {esc(policy['actionable'])}; suppressed: {esc(policy['suppressed'])}.", ""]
    for v in policy["violations"]:
        lines.append(f"- Policy violation: {esc(v['gate'])} ({esc(v['count'])})")
    if not doc["packages"]:
        lines.append("No manifest-scoped dependency advisories in the report.")
    for entry in doc["packages"]:
        pkg = entry["package"]
        lines.extend(["", f"## {esc(entry['manifest'])}: {esc(pkg['name'])} {esc(pkg['version'])} "
                      f"({esc(pkg['ecosystem'])})", "", f"Package URL: {esc(pkg['purl']) or 'not recorded'}.", "",
                      "Parent upgrade: **not verified**. Paths describe installed components only."])
        graph = entry["dependency_paths"]
        lines.append(f"Dependency paths: {esc(graph['status'].replace('_', ' '))}.")
        for path in graph["paths"]:
            labels = (" ".join(filter(None, (esc(n["name"]), esc(n["version"])))) + f" ({esc(n['ref'])})"
                      for n in path)
            lines.append("- " + " → ".join(labels))
        for change in entry["changes"]:
            lines.extend(_change_lines(change, "###"))
    if "image_packages" in doc:
        lines.extend(["", "## Container image packages", "",
                      "Each package release is grouped across images and platforms; `arch` and `distro` qualifiers "
                      "do not split it. Containment in an image is not a dependency path."])
        if not doc["image_packages"]:
            lines.extend(["", "No container image package advisories in the report."])
        for entry in doc["image_packages"]:
            pkg = entry["package"]
            lines.extend(["", f"### {esc(pkg['name'])} {esc(pkg['version'])} ({esc(pkg['ecosystem'])})", ""])
            rows = ((esc(image["image_digest"]), esc(image["platform"]) or "not recorded",
                     esc(image.get("index_digest")) or "—", esc(image["purl"]) or "not recorded",
                     esc(image["inventory"].replace("_", " ")))
                    for image in entry["images"])
            lines.extend(table(["Image", "Platform", "Image index", "Package URL", "Image inventory"], rows)[:-1])
            for change in entry["changes"]:
                lines.extend(_change_lines(change, "####", image=True))
    return "\n".join(lines).rstrip() + "\n"


def _change_lines(change, heading, *, image=False):
    label = "Manual review" if change["reasons"] else "Known fixed package version"
    lines = ["", f"{heading} {label}: {esc(change['reported_version']) or 'no single recorded version'}", ""]
    for reason in change["reasons"]:
        lines.append("- " + REASONS[reason] + ".")
    for advisory in change["advisories"]:
        lines.extend(["", "Advisory: " + ", ".join(map(esc, advisory["ids"])), ""])
        rows = ((esc(f["producer"] + "/" + f["rule"]), esc(f["severity"]) + " / " + esc(f["original_severity"]),
                 "yes" if f["suppressed"] else "no", esc(f.get("fixed_version")) or "—",
                 esc(f.get("image_digest")) if image else esc(f["path"]),
                 esc(f["fingerprint"]), esc(f["group_id"]), ", ".join(map(esc, f["inputs"])))
                for f in advisory["findings"])
        lines.extend(table(["Finding", "Severity / producer", "Suppressed", "Recorded fix",
                            "Image" if image else "Location", "Fingerprint", "Correlation group", "Report inputs"],
                           rows))
    return lines

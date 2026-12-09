"""Offline dependency worklist. This is a projection, never a scan result or policy input."""
from collections import defaultdict
from itertools import groupby

from ..adapters import semver_key
from ..evidence import load_json, relative_path
from ..reporting import OSV_FIX_EVIDENCE_SUFFIX
from .markdown import esc, table
from .remediation_graph import DependencyGraph, evidence, package_scope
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
                                       "suppressed", "path", "fixed_version", "new", "package") if k in hit}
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


def worklist(report, inventories):
    scopes = defaultdict(list)
    known_manifests = set()
    osv_fix_evidence = report["tool"]["version"].endswith(OSV_FIX_EVIDENCE_SUFFIX)
    for hit in report["findings"]:
        if hit.get("manifest"):
            known_manifests.add(hit["manifest"])
        if (hit.get("category") != "sca" or hit.get("kind") != "vulnerability" or not hit.get("manifest")
                or not hit.get("package") or hit.get("image_digest") or hit.get("risk_type") == "license"):
            continue
        scopes[(hit["manifest"], package_scope(hit["package"]))].append(hit)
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
            pkg = min((h["package"] for h in hits), key=lambda p: (
                p["ecosystem"], p["name"], p["version"], p["purl"] or ""))
            packages.append({"manifest": manifest, "package": pkg,
                             "dependency_paths": graph.paths(pkg) if graph else evidence("not_supplied"),
                             "parent_upgrade": "not_verified", "changes": _changes(hits, group_ids, osv_fix_evidence)})
    return {"remediation_version": 1, "target": report["target"], "revision": report["revision"],
            "policy": report["policy"], "incomplete": not coverage_complete(report), "packages": packages}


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
            label = "Manual review" if change["reasons"] else "Known fixed package version"
            lines.extend(["", f"### {label}: {esc(change['reported_version']) or 'no single recorded version'}", ""])
            for reason in change["reasons"]:
                lines.append("- " + REASONS[reason] + ".")
            for advisory in change["advisories"]:
                lines.extend(["", "Advisory: " + ", ".join(map(esc, advisory["ids"])), ""])
                rows = ((esc(f["producer"] + "/" + f["rule"]), esc(f["severity"]) + " / " + esc(f["original_severity"]),
                         "yes" if f["suppressed"] else "no", esc(f.get("fixed_version")) or "—", esc(f["path"]),
                         esc(f["fingerprint"]), esc(f["group_id"]), ", ".join(map(esc, f["inputs"])))
                        for f in advisory["findings"])
                lines.extend(table(["Finding", "Severity / producer", "Suppressed", "Recorded fix", "Location",
                                    "Fingerprint", "Correlation group", "Report inputs"], rows))
    return "\n".join(lines).rstrip() + "\n"

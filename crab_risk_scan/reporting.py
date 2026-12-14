"""Collect one snapshot, retain provenance, and account for incomplete inputs."""
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import __version__, dockerfile_build
from .adapters import ADAPTERS, gitleaks, trivy
from .jinja import MESSAGES as JINJA_CONTEXTS
from .image_provenance import classify, merge_evidence
from .evidence import (CATEGORIES, INVALID, LEVELS, SourceLines, array, assign_fingerprints,
                       credential_identity_summary, credential_key_id, error_reason, http_uri,
                       load_json, fingerprint, mapping, relative_path, token)
from .policy import evaluate
from .triage import link_inventory

INVENTORY_LIMIT = 32 * 1024 * 1024
# Report-local build metadata, not a deployment or OSV-Scanner version. It identifies
# range-aware OSV fixes checked for agreement across *all* copies of each fingerprint.
OSV_FIX_EVIDENCE_SUFFIX = "+osvfix.1"
# CWE for each built-in rule.
BUILTIN_CWE = {"CRAB-PY-001": ["CWE-295"], "CRAB-CTR-001": ["CWE-250"], "CRAB-HTML-001": ["CWE-319"],
               "CRAB-SQL-001": ["CWE-732"], "CRAB-IMG-001": ["CWE-250"],
               "CRAB-COMPOSE-001": ["CWE-250"], "CRAB-COMPOSE-002": ["CWE-668"],
               "CRAB-COMPOSE-003": ["CWE-668"], "CRAB-COMPOSE-004": ["CWE-250"]}
BUILTIN_CWE.update({"CRAB-JINJA-" + context.upper(): ["CWE-79"] for context in JINJA_CONTEXTS})
BUILTIN_CWE.update({"CRAB-COMPOSE-" + rule: [cwe] for rule, cwe in (
    ("005", "CWE-668"), ("006", "CWE-668"), ("007", "CWE-668"), ("008", "CWE-732"), ("009", "CWE-693"),
    ("010", "CWE-250"), ("011", "CWE-1327"), ("012", "CWE-250"), ("013", "CWE-693"), ("014", "CWE-770"),
    ("015", "CWE-770"))})
BUILTIN_CWE.update(dockerfile_build.CWE)
# Missing or unsigned-only trust evidence (insufficient verification of authenticity), and evidence that failed
# verification, names an unallowed signer or a denied builder (improper verification of a signature).
BUILTIN_CWE.update({"CRAB-IMGTRUST-001": ["CWE-345"], "CRAB-IMGTRUST-002": ["CWE-347"],
                    "CRAB-IMGTRUST-003": ["CWE-345"], "CRAB-IMGTRUST-004": ["CWE-347"]})
STATUSES = {"complete", "partial", "failed", "skipped"}


def manifest(path):
    data = mapping(load_json(path))
    if data["version"] != 1 or set(data) - {"version", "revision", "reports"}:
        raise ValueError("unsupported manifest")
    inputs = []
    for entry in array(data["reports"]):
        name, status = entry["producer"], entry["status"]
        if (name not in ADAPTERS or status not in STATUSES
                or set(entry) - {"producer", "version", "rule_pack", "status", "file", "reason"}):
            raise ValueError("invalid producer metadata")
        meta = {"status": status}
        for key in ("version", "rule_pack"):
            # Every completed input declares its provenance; skipped engines may lack a version.
            meta[key] = None if entry.get(key) is None and status == "skipped" else token(entry[key])
        if "reason" in entry:
            meta["reason"] = token(entry["reason"])
        file = None
        if "file" in entry:
            file = path.parent / relative_path(entry["file"])
            if not file.resolve().is_relative_to(path.parent.resolve()):
                raise ValueError("report outside manifest folder")
        elif status in {"complete", "partial"}:
            raise ValueError("report file required")
        inputs.append((name, None if status == "skipped" else file, meta))
    return token(data["revision"]), inputs


def builtin(local, root, sources):
    findings = []
    for hit in local:
        if "image_secret" in hit:
            module = "Sniffer"
        elif "image_digest" in hit or "runtime_assessment" in hit:
            module = "Exoskeleton"
        elif hit["rule"] == "CRAB-CTR-001" or hit["rule"].startswith(("CRAB-COMPOSE-", "CRAB-IMGREF-", "CRAB-BUILD-")):
            module = "Burrow"
        else:
            module = "Claws"
        entry = {"producer": "crab", "producer_version": __version__, "rule_pack": "pinch-v1", "module": module,
                 "category": CATEGORIES[module], "kind": "review", "rule": hit["rule"],
                 "severity": hit["severity"], "original_severity": hit["severity"], "message": hit["message"],
                 "path": hit["path"], "line": hit["line"]}
        for key in ("end_line", "byte_offset", "end_byte_offset"):
            if hit.get(key) is not None:
                entry[key] = hit[key]
        if "runtime_assessment" in hit:
            meta = hit["runtime_assessment"]
            entry.update(producer="docker-bench-security", producer_version=meta["version"],
                         rule_pack="docker-bench-security@" + meta["version"],
                         runtime_assessment=meta, resource=meta["target"], fingerprint=hit["fingerprint"])
        elif "image_secret" in hit:
            entry.update(image_digest=hit["image_digest"], image_secret=hit["image_secret"],
                         fingerprint=hit["fingerprint"], cwe=["CWE-798"])
        elif "image_digest" in hit:
            entry["image_digest"] = hit["image_digest"]
            entry["fingerprint"] = fingerprint(["crab", hit["rule"], hit["image_digest"]])
            if "image_trust" in hit:
                entry["image_trust"] = hit["image_trust"]
        elif "rendered_compose" in hit:
            entry.update(framework="compose-rendered", resource=hit["resource"], rendered_compose=hit["rendered_compose"],
                         fingerprint=hit["fingerprint"])
        elif "image_reference" in hit:
            entry.update(image_reference=hit["image_reference"],
                         _identity=[hit["reference_context"], hit["image_reference"]["reason"],
                                    hit["resolved_reference"]])
        elif "dockerfile_build" in hit:
            entry.update(dockerfile_build=hit["dockerfile_build"], _identity=list(hit["identity"]))
        elif "resource" in hit:
            entry.update(framework="compose", resource=hit["resource"], _identity=hit["resource"])
        if hit["rule"] in BUILTIN_CWE:
            entry["cwe"] = list(BUILTIN_CWE[hit["rule"]])
        findings.append(entry)
    return assign_fingerprints(findings, root, sources)


def clean_repository(value):
    """Keep scheme, host and path of an http(s) repository URL; drop credentials, query and fragment."""
    if http_uri(value) is None:
        raise ValueError("invalid repository URL")
    parts = urlsplit(value)
    host = parts.hostname or ""
    if not host:
        raise ValueError("invalid repository URL")
    netloc = ("[" + host + "]" if ":" in host else host) + (f":{parts.port}" if parts.port else "")
    # Lowercasing the host can lengthen it ("İ" becomes two characters): keep only a URL the schema accepts.
    cleaned = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    if http_uri(cleaned) is None:
        raise ValueError("invalid repository URL")
    return cleaned


def snapshot(revision, branch, repository, errors):
    checks = (("revision", revision, token),
              ("branch", branch, lambda v: v if isinstance(v, str) and 0 < len(v) <= 256
               and not any(ord(c) < 32 or ord(c) == 0x7f for c in v) else token(None)),
              ("repository", repository, clean_repository))
    values = []
    for name, value, check in checks:
        try:
            values.append(None if value is None else check(value))
        except INVALID:
            errors.append({"reason": "invalid_" + name})
            values.append(None)
    return values


def _checkov_coverage(entry, meta, batch=None, reason=None):
    """Combine the runner's selection with evidence, never inferring evaluation from selection."""
    selected = meta.get("selected_frameworks", ())
    evidence = batch.frameworks if batch is not None else {}
    rows = []
    for name in sorted(set(selected) | evidence.keys()):
        row = evidence[name].row(name) if name in evidence else {
            "framework": name, "status": "skipped", "reason": "not_reported"}
        if batch is None or meta.get("status") == "partial":
            row.update(status=entry["status"], reason=reason or entry["reason"])
        elif batch.partial and not evidence:
            row.update(status="partial", reason="parsing_errors")
        rows.append(row)
    if meta.get("offline_helm"):
        rows.append({"framework": "helm", "status": "skipped", "reason": "offline"})
    if rows or batch is not None:
        entry["frameworks"] = rows


def collect(local, *, root, inputs=(), run_manifest=None, revision=None, branch=None, repository=None,
            inventory=None, policy=None, exceptions=None, fail_on=None, new_since=None,
            epss=None, kev=None, today=None, ownership=None, dependency_graphs=None, advisory_symbols=None,
            derive_dependency_paths=False, profiles=()):
    """Build a complete schema-3 report from built-in hits, producer reports and policy inputs.

    `dependency_graphs` maps a manifest to a loaded (DependencyGraph, sha256) pair, and `advisory_symbols` is
    loaded reachability.Metadata. `derive_dependency_paths` derives graphs from supported lockfiles under `root`
    for the other manifests that dependency advisories record. Paths and reachability evidence are attached after policy evaluation, so they
    never influence identity, groups, suppression or gates."""
    root = Path(root)
    errors = [dict(e) for e in local["errors"]]
    revision, branch, repository = snapshot(revision, branch, repository, errors)
    sources = SourceLines(root)
    findings = builtin(local["findings"], root, sources)
    inputs = list(inputs)
    if run_manifest:
        try:
            declared, listed = manifest(Path(run_manifest))
            if revision and revision != declared:
                raise ValueError("snapshot mismatch")
            revision = declared
            inputs.extend((name, file, dict(meta, origin="manifest")) for name, file, meta in listed)
        except INVALID as exc:
            errors.append({"reason": error_reason("invalid_run_manifest", exc)})
    imports = []
    report_version = __version__
    for index, (name, path, meta) in enumerate(inputs, 1):
        meta = meta or {}
        version, rule_pack = (identifier(meta.get(k)) for k in ("version", "rule_pack"))
        status = meta.get("status")
        entry = {"input": index, "producer": name, "origin": meta.get("origin", "report"), "status": "failed",
                 "producer_version": version, "rule_pack": rule_pack, "targets": None}
        imports.append(entry)
        if entry["origin"] not in {"engine", "report", "manifest"} or name not in ADAPTERS:
            entry.update(producer=identifier(name) or "unknown", origin="report", reason="invalid_report")
            errors.append({"input": index, "reason": "invalid_report"})
            continue
        if status == "skipped":
            entry.update(status="skipped", reason=identifier(meta.get("reason")) or "not_applicable")
            if name == "checkov":
                _checkov_coverage(entry, meta)
            continue
        if status == "failed" or path is None:
            entry["reason"] = identifier(meta.get("reason")) or "producer_failed"
            errors.append({"input": index, "producer": name,
                           "reason": "inventory_truncated" if entry["reason"] == "inventory_truncated" else "producer_failed"})
            if name == "checkov":
                _checkov_coverage(entry, meta)
            continue
        try:
            doc = load_json(path)
            if name == "trivy-image" and entry["origin"] == "engine" and "archive" in meta:
                batch = trivy(doc, root, image=True, archive=meta["archive"])
            elif name == "gitleaks":
                batch = gitleaks(doc, root, version=version)
            else:
                batch = ADAPTERS[name](doc, root)
            missing = []
            if meta.get("expected_lockfiles") and name in {"trivy", "osv"}:
                missing = missing_lockfiles(name, doc, root, meta["expected_lockfiles"])
                if missing:
                    batch.partial = True
                    batch.partial_reason = "lockfile_not_reported"
            if batch.version and version and batch.version != version:
                raise ValueError("version mismatch")
            if (name == "checkov" and "selected_frameworks" in meta
                    and not batch.frameworks.keys() <= set(meta["selected_frameworks"])):
                raise ValueError("unexpected Checkov framework")
            version = batch.version or version
            entry.update(producer_version=version, targets=batch.targets,
                         status=status if status in {"complete", "partial"} else "imported")
            if batch.unevaluated_manifests:
                entry["unevaluated_manifests"] = batch.unevaluated_manifests
            if batch.partial or status == "partial":
                reason = meta.get("reason")
                if reason != "inventory_truncated" and not (
                        status == "partial" and name in {"trivy", "osv"} and reason == "lockfile_not_reported"):
                    reason = batch.partial_reason or "producer_partial"
                entry.update(status="partial", reason=reason)
                if missing:
                    # --keep-raw serializes this engine metadata after collection. Manifest v1
                    # carries the coverage outcome without storing the checkout inventory.
                    if meta.get("raw_files"):
                        meta.update(status="partial", reason=reason)
                    errors.extend({"input": index, "producer": name, "path": path, "reason": reason}
                                  for path in missing)
                else:
                    errors.append({"input": index, "producer": name, "reason": reason})
            for hit in batch.findings:
                hit.setdefault("producer_version", version)
                hit.update(rule_pack=rule_pack, inputs=[index])
            findings.extend(assign_fingerprints(batch.findings, root, sources))
            if name == "osv":
                report_version = __version__ + OSV_FIX_EVIDENCE_SUFFIX
            if name == "checkov":
                _checkov_coverage(entry, meta, batch)
        except INVALID as exc:
            # The detail names why the import failed; frameworks it never reported keep the bare reason.
            entry.update(status="failed", reason=error_reason("invalid_report", exc))
            if name == "checkov":
                _checkov_coverage(entry, meta, reason="invalid_report")
            errors.append({"input": index, "producer": name, "reason": entry["reason"]})
    findings.sort(key=lambda f: (LEVELS.index(f["severity"]), f["path"] or "", f.get("line") or 0,
                                 f["rule"], f["fingerprint"], f.get("inputs", [0])))
    unique = {}
    for hit in findings:
        kept = unique.setdefault(hit["fingerprint"], hit)
        if kept is not hit and "inputs" in hit:
            kept.setdefault("inputs", []).extend(hit["inputs"])
            # Absence counts as disagreement too; once dropped, a later fix cannot restore it.
            if kept["producer"] == "osv" and kept.get("fixed_version") != hit.get("fixed_version"):
                kept.pop("fixed_version", None)
            if "image_layer" in kept or "image_layer" in hit:
                kept["image_layer"] = merge_evidence(kept.get("image_layer"), hit.get("image_layer"))
            if "data_flow" not in kept and "data_flow" in hit:
                kept["data_flow"] = hit["data_flow"]
            if "aliases" in hit:
                kept["aliases"] = sorted(set(kept.get("aliases", []) + hit["aliases"]))
    observations = list(unique.values())
    # Correlate only an exact source-line overlap; retain both independent producers and fingerprints.
    checkov = {}
    for hit in observations:
        if hit["producer"] == "checkov" and hit["rule"] == "CKV_DOCKER_7" and hit.get("line"):
            checkov.setdefault((hit["path"], hit["line"]), []).append(hit["fingerprint"])
    for hit in observations:
        if hit.get("image_reference") and hit["rule"] == "CRAB-IMGREF-001" and (related := checkov.get((hit["path"], hit["line"]))):
            hit["image_reference"]["related_checkov"] = sorted(set(related))
    dockerfile_build.relate(observations)
    for hit in observations:
        if "inputs" in hit:
            hit["inputs"] = sorted(set(hit["inputs"]))
    target = root.resolve().name[:256] or "target"
    report = {"schema_version": 3, "tool": {"name": "crab-risk-scan", "version": report_version},
              "target": target, "revision": revision, "branch": branch, "repository": repository,
              "files_scanned": local["files_scanned"], "imports": imports, "findings": observations,
              "groups": [], "errors": errors}
    for key in ("container_coverage", "parser_coverage"):
        if key in local:
            report[key] = local[key]
    for key in ("image_targets", "image_archives", "image_platforms", "image_inventories", "rendered_compose",
                "runtime_assessments"):
        if key in local:
            report[key] = local[key]
    if any(hit.get("credential_identity") for hit in observations) and (marker := credential_key_id()):
        report["credential_key_id"] = marker
    if note := credential_identity_summary(observations):
        report["credential_identity"] = note
    for row in report.get("image_archives", []):
        if "package_input" in row:
            row["packages"] = imports[row["package_input"] - 1]["status"]
    for hit in observations:
        if hit.get("image_layer"):
            matches = [row for row in report.get("image_archives", [])
                       if row.get("image_digest") == hit.get("image_digest")
                       and row.get("package_input") in hit.get("inputs", [])]
            base = matches[0].get("base") if len(matches) == 1 and len(hit.get("inputs", [])) == 1 else None
            hit["image_origin"] = classify(hit["image_layer"], base)
    if inventory is not None:
        try:
            doc = inventory if isinstance(inventory, dict) else load_json(Path(inventory), INVENTORY_LIMIT)
            report["inventory"] = link_inventory(doc, observations, image_digest=local.get("sbom_digest"))
        except INVALID:
            if local.get("sbom_digest"):
                report["image_archives"][0]["sbom"] = "failed"
            errors.append({"reason": "invalid_inventory"})
    report = evaluate(report, policy=policy, exceptions=exceptions, fail_on=fail_on, new_since=new_since,
                      epss=epss, kev=kev, today=today, ownership=ownership, profiles=profiles)
    if dependency_graphs or derive_dependency_paths:
        from .reports.remediation_graph import MAX_GRAPHS, attach_paths, eligible
        graphs, statuses = dict(dependency_graphs or {}), {}
        if derive_dependency_paths:
            from .reports.lockfile_graph import derive
            manifests = {hit["manifest"] for hit in report["findings"] if eligible(hit)} - graphs.keys()
            derived, statuses = derive(root, manifests, MAX_GRAPHS - len(graphs))
            graphs.update(derived)
        report["dependency_graphs"] = attach_paths(report["findings"], graphs, statuses)
    if advisory_symbols is not None:
        from .reachability import assess
        report["reachability"] = assess(report["findings"], root, advisory_symbols)
    return report


def missing_lockfiles(name, doc, root, expected):
    from .evidence import relative_path
    if name == "trivy":
        paths = (item["Target"] for item in doc.get("Results", []))
    else:
        paths = (item["source"]["path"] for item in doc["results"] if item["source"]["type"] == "lockfile")
    return sorted(set(expected) - {relative_path(path, root) for path in paths})


def identifier(value):
    if value is None:
        return None
    return value if isinstance(value, str) and re.fullmatch(r"[\w@.+:/~^!-]{1,256}", value, re.ASCII) else None

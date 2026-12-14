"""Opt-in control profiles: bundled mappings from CRAB evidence to versioned control identifiers.

A profile result is a pure function of one schema-3 report. Findings match a control only by an exact
`producer/rule` ID. A control is `no_findings_in_scope` only when one of its evidence sets is fully
established by the report; aggregate coverage, Checkov framework rows, a partial scan or a clean result never
stand in for that. Results are never a compliance determination, and a profile never has an overall pass."""
import hashlib
import json
from functools import cache
from importlib.resources import files
from typing import NamedTuple

from . import runtime_bench

STATUSES = ("findings", "no_findings_in_scope", "insufficient_evidence", "manual_review", "unsupported")
STATEMENT = "Profile results are not a compliance determination."
# image_platforms statuses that leave no requested platform unread.
PLATFORMS_READ = ("scanned", "skipped")

class Bundled(NamedTuple):
    data: dict
    sha256: str


@cache
def registry():
    """Bundled profiles by ID with the SHA-256 of their data file. Package data, trusted and immutable per
    revision: a changed mapping ships with a new revision, so a pinned policy threshold fails explicitly."""
    result = {}
    for entry in sorted(files(__package__).joinpath("profile_data").iterdir(), key=lambda item: item.name):
        if entry.name.endswith(".json"):
            raw = entry.read_bytes()
            data = json.loads(raw)
            result[data["id"]] = Bundled(data, hashlib.sha256(raw).hexdigest())
    return result


def unknown(ids):
    """The requested IDs that name no bundled profile."""
    return sorted(set(ids) - registry().keys())


def _assessments(report):
    """Saved Docker Bench assessments as (row, {check: result}). A malformed row keeps its place with no
    results, so it still counts as another assessment."""
    rows = report.get("runtime_assessments")
    result = []
    for row in rows if isinstance(rows, list) else ():
        row = row if isinstance(row, dict) else {}
        checks = row.get("checks") if isinstance(row.get("checks"), list) else ()
        result.append((row, {c["id"]: c.get("result") for c in checks
                             if isinstance(c, dict) and isinstance(c.get("id"), str)}))
    return result


def _hardening(scope):
    """Enabled Compose hardening checks recorded in a coverage scope; None when the record is malformed."""
    if "settings" not in scope:
        return frozenset()
    settings = scope["settings"]
    names = settings.get("hardening") if isinstance(settings, dict) else None
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        return None
    return frozenset(names)


def _scope(requirement, coverage):
    key = requirement["scope"]
    scope = coverage.get(key)
    if not isinstance(scope, dict) or scope.get("status") not in ("complete", "partial", "skipped"):
        return None, ["scope_missing:" + key]
    if scope["status"] != "complete":
        return None, [f"scope_{scope['status']}:{key}"]
    targets = scope.get("targets")
    if type(targets) is not int or targets < 1:
        return None, ["scope_no_targets:" + key]
    wanted = requirement.get("settings", {}).get("hardening", ())
    if wanted:
        enabled = _hardening(scope)
        if enabled is None:
            return None, ["settings_unreadable:" + key]
        if missing := sorted(set(wanted) - enabled):
            return None, ["setting_not_enabled:" + name for name in missing]
    return {"scope": key, "targets": targets}, []


def _runtime(check, assessments):
    """Exactly one complete assessment, the check expected and observed as PASS; several saved assessments
    are never reconciled."""
    covering = [(row, results) for row, results in assessments if check in results]
    if not covering:
        return None, ["runtime_missing:" + check]
    if len(assessments) > 1:
        return None, ["runtime_multiple:" + check]
    (row, results), = covering
    result = results[check]
    if result in ("INFO", "NOTE"):
        return None, ["runtime_manual:" + check]
    if result != "PASS":
        return None, [("runtime_warn:" if result == "WARN" else "runtime_missing:") + check]
    if (row.get("status") != "complete" or row.get("reasons") != [] or row.get("producer") != runtime_bench.PRODUCER
            or row.get("version") != runtime_bench.VERSION or not isinstance(row.get("target"), str)
            or not runtime_bench.TARGET.fullmatch(row["target"])):
        return None, ["runtime_incomplete:" + check]
    expected = row.get("expected")
    if not isinstance(expected, list) or check not in expected:
        return None, ["runtime_not_expected:" + check]
    return {"runtime": check, "target": row.get("target")}, []


def _images(report, coverage):
    """Every requested image and platform read completely; one clean platform never covers another."""
    archives = report.get("image_archives")
    if not isinstance(archives, list) or not archives:
        return None, ["image_missing"]
    platforms = report.get("image_platforms") or []
    scope = coverage.get("image-config")
    if (any(not isinstance(row, dict) or "error" in row or row.get("configuration") != "complete"
            for row in archives)
            or not isinstance(platforms, list)
            or any(not isinstance(row, dict) or row.get("status") not in PLATFORMS_READ for row in platforms)
            or not isinstance(scope, dict) or scope.get("status") != "complete"):
        return None, ["image_incomplete"]
    return {"image": "all", "targets": len(archives)}, []


def _requirement(requirement, report, coverage, assessments):
    """(proof, gaps) for one requirement object. Checkov framework rows hold no per-check result: never proof."""
    if "scope" in requirement:
        return _scope(requirement, coverage)
    if "runtime" in requirement:
        return _runtime(requirement["runtime"], assessments)
    if "image" in requirement:
        return _images(report, coverage)
    return None, ["checkov_inconclusive:" + requirement["checkov"]]


def _control(control, by_rule, disabled, report, coverage, assessments):
    matched = {f["fingerprint"]: f for rule in control["rules"] for f in by_rule.get(rule, ())}
    open_ = sorted(fp for fp, f in matched.items() if not f["suppressed"])
    gaps = {"rule_disabled"} if disabled.intersection(control["rules"]) else set()
    basis = None
    if control["assessment"] in ("automated", "partial"):
        failed = set()
        for requirements in control["evidence"]:
            proofs, missing = [], []
            for requirement in requirements:
                proof, reasons = _requirement(requirement, report, coverage, assessments)
                missing += reasons
                if proof:
                    proofs.append(proof)
            if not missing:
                basis = proofs
                break
            failed.update(missing)
        if basis is None:
            gaps |= failed
    if "rule_disabled" in gaps:
        basis = None
    if open_:
        status = "findings"
    elif control["assessment"] in ("unsupported", "manual"):
        status = "unsupported" if control["assessment"] == "unsupported" else "manual_review"
    elif "rule_disabled" in gaps:
        status = "insufficient_evidence"
    elif control["assessment"] == "partial":
        status = "manual_review"
    elif basis is not None:
        status = "no_findings_in_scope"
    elif any(gap.startswith("runtime_manual:") for gap in gaps):
        status = "manual_review"
    else:
        status = "insufficient_evidence"
    return {"id": control["id"], "topic": control["topic"], "assessment": control["assessment"], "status": status,
            "findings": open_, "suppressed": len(matched) - len(open_), "evidence": basis or [],
            "evidence_gaps": sorted(gaps), "remediation": control["remediation"]}


def evaluate(report, ids, findings, disabled):
    """`profiles[]` for the bundled profiles `ids` (sorted) from the report's evidence. `findings` carry
    effective severity and suppression; `disabled` is the set of disabled `producer/rule` keys."""
    by_rule = {}
    for hit in findings:
        by_rule.setdefault(f"{hit['producer']}/{hit['rule']}", []).append(hit)
    coverage = report.get("container_coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    assessments = _assessments(report)
    results = []
    for name in sorted(ids):
        data, digest = registry()[name]
        controls = [_control(control, by_rule, disabled, report, coverage, assessments)
                    for control in data["controls"]]
        summary = {"controls": len(controls)} | {status: sum(c["status"] == status for c in controls)
                                                 for status in STATUSES}
        summary["matched_findings"] = len({fp for c in controls for fp in c["findings"]})
        summary["statement"] = STATEMENT
        results.append({"id": name, "revision": data["revision"], "sha256": digest, "title": data["title"],
                        "source": dict(data["source"]), "notice": data["notice"], "summary": summary,
                        "controls": controls})
    return results


def summary_line(profile):
    """One plain line per evaluated profile for consoles; values are CRAB tokens and counts."""
    counts = profile["summary"]
    return (f"Profile {profile['id']} (revision {profile['revision']}): "
            + ", ".join(f"{status} {counts[status]}" for status in STATUSES) + f". {STATEMENT}")


def describe(requirement):
    """Documentation text for one evidence requirement."""
    if "scope" in requirement:
        hardening = requirement.get("settings", {}).get("hardening", ())
        return f"`{requirement['scope']}` scope complete" + (
            f" with Compose hardening {', '.join(f'`{name}`' for name in hardening)}" if hardening else "")
    if "runtime" in requirement:
        return f"Docker Bench {requirement['runtime']} PASS"
    if "image" in requirement:
        return "every requested image and platform read"
    return f"Checkov `{requirement['checkov']}` row (never clears)"


def _limit(control):
    if control["assessment"] != "automated":
        return {"manual": "Manual review only.", "unsupported": "No CRAB evidence.",
                "partial": "Never cleared by CRAB evidence; review manually."}[control["assessment"]]
    sets = [s for s in control["evidence"] if not any("checkov" in r for r in s)]
    if all(any("runtime" in r for r in requirements) for requirements in sets):
        return "Needs a saved Docker Bench assessment."
    if any(r.get("settings") for requirements in sets for r in requirements):
        return "Compose evidence needs the listed `--compose-hardening` checks."
    return "Insufficient evidence when no set is established or a mapped rule is disabled."


def control_table(profile_id):
    """The generated Markdown control table of docs/profiles.md for one bundled profile."""
    lines = ["| Control | Topic | Assessment | Rules | Evidence that can clear it | Limits |",
             "|---|---|---|---|---|---|"]
    for control in registry()[profile_id].data["controls"]:
        sets = "; or ".join(" and ".join(describe(r) for r in requirements) for requirements in control["evidence"])
        rules = ", ".join(f"`{rule}`" for rule in control["rules"]) or "none"
        lines.append(f"| {control['id']} | {control['topic']} | {control['assessment']} | {rules} | "
                     f"{sets or 'none'} | {_limit(control)} |")
    return lines

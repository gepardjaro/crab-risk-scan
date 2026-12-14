"""Policy v1, exceptions v2, comparison with a base report and gate evaluation."""
import copy
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import __version__, enrich, image_comparison, ownership as owners
from . import dockerfile_build, image_secrets, profiles as control_profiles, rendered_compose, runtime_bench
from .compose import unevaluated_rules
from .image_provenance import ORIGINS
from .evidence import CATEGORIES, INVALID, LEVELS, credential, exception_eligible, fingerprint, load_json, purl_key, text, token
from .triage import groups, relink, relink_image

POLICY_LIMIT = 1024 * 1024
EXCEPTIONS_LIMIT = 16 * 1024 * 1024
BASE_LIMIT = 64 * 1024 * 1024
STATUSES = ("accepted", "false_positive", "not_affected")
JUSTIFICATIONS = ("code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
                  "requires_environment", "protected_by_compiler", "protected_at_runtime",
                  "protected_at_perimeter", "protected_by_mitigating_control")
GATES = ("secrets", "malicious", "kev", "epss", "licenses", "max", "image_origin", "image_eol", "image_secrets",
         "image_trust")
RULE_KEY = re.compile(r"[\w@.+:~^!-]{1,256}/[\w@.+:/~^!-]{1,256}", re.ASCII)
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
LICENSE_RULE = "CRAB-LIC-001"
DENIED_MESSAGE = "This dependency's license is denied by the project policy."
NOT_ALLOWED_MESSAGE = "This dependency's license is not on the project allow list."
FINDING_ORDER = ("fingerprint", "producer", "producer_version", "rule_pack", "module", "category", "kind", "rule",
                 "severity", "original_severity", "message", "path", "line", "end_line", "column", "end_column",
                 "cwe", "help_uri", "confidence", "resource", "framework", "byte_offset", "end_byte_offset",
                 "package", "manifest", "image_digest", "aliases", "risk_type", "fixed_version", "cvss", "epss",
                 "kev", "license", "inputs", "inventory_components", "new", "credential_identity", "ownership",
                 "suppressed", "exception")
REPORT_ORDER = ("schema_version", "tool", "target", "revision", "branch", "repository", "files_scanned",
                "imports", "findings", "groups", "inventory", "comparison", "ownership", "policy", "profiles",
                "errors")
V1_MESSAGE = ("exceptions file version 1 (the 0.2 baseline) is not supported: fingerprints changed with "
              "report schema 3. Regenerate the reviewed entries as an exceptions version 2 file.")


class PolicyError(ValueError):
    """A rejected policy-related input. The message is a fixed string without file content."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


@dataclass
class Policy:
    source: str = "default"
    fail_on: str = "unknown"
    new_only: bool = False
    include_review: bool = True
    gates: dict = field(default_factory=lambda: {"secrets": True, "malicious": True, "kev": True, "epss": None,
                                                 "licenses": True, "max": {}, "image_origin": {}, "image_eol": False, "image_secrets": None,
                                                 "image_trust": False})
    disabled: frozenset = frozenset()
    severity: dict = field(default_factory=dict)
    deny: frozenset = frozenset()
    allow: frozenset = frozenset()
    license_severity: str = "high"
    # Profile ID -> {"findings": {"severity", "max"}?, "insufficient_evidence": {"max"}?, "controls": set | None}.
    profiles: dict = field(default_factory=dict)


def require(condition, reason, message):
    if not condition:
        raise PolicyError(reason, message)


def only_keys(value, allowed, reason, where):
    require(isinstance(value, dict), reason, f"{where} must be a JSON object")
    unknown = sorted(set(value) - set(allowed))
    require(not unknown, reason, f"{where} has unsupported keys: {', '.join(k[:64] for k in unknown)}"
            if all(isinstance(k, str) and re.fullmatch(r"[\w.-]{1,64}", k) for k in unknown)
            else f"{where} has unsupported keys")


def boolean(value, reason, where):
    require(type(value) is bool, reason, f"{where} must be true or false")
    return value


def string_list(value, reason, where):
    require(isinstance(value, list), reason, f"{where} must be an array of strings")
    for item in value:
        require(isinstance(item, str) and 0 < len(item) <= 256 and item.strip() == item
                and not any(ord(c) < 32 for c in item), reason, f"{where} must contain short strings")
    return value


def read_document(value, limit):
    if isinstance(value, dict):
        return value
    return load_json(Path(value), limit)


def parse_policy(doc):
    reason = "invalid_policy"
    only_keys(doc, ("version", "fail_on", "new_only", "include_review", "gates", "rules", "licenses", "profiles"),
              reason, "policy")
    require(type(doc.get("version")) is int and doc["version"] == 1, reason, "policy version must be 1")
    result = Policy(source="policy-file")
    if "fail_on" in doc:
        require(doc["fail_on"] in (*LEVELS, "none"), reason, "fail_on must be a severity or none")
        result.fail_on = doc["fail_on"]
    if "new_only" in doc:
        result.new_only = boolean(doc["new_only"], reason, "new_only")
    if "include_review" in doc:
        result.include_review = boolean(doc["include_review"], reason, "include_review")
    gates = doc.get("gates", {})
    only_keys(gates, GATES, reason, "gates")
    for name in ("secrets", "malicious", "kev", "licenses", "image_eol", "image_secrets", "image_trust"):
        if name in gates:
            result.gates[name] = boolean(gates[name], reason, "gates." + name)
    if "epss" in gates:
        value = gates["epss"]
        require(value is None or value is False or (type(value) in (int, float) and 0 <= value <= 1),
                reason, "gates.epss must be a probability between 0 and 1, false or null")
        result.gates["epss"] = None if value is None or value is False else float(value)
    if "max" in gates:
        only_keys(gates["max"], LEVELS, reason, "gates.max")
        for level, limit in gates["max"].items():
            require(type(limit) is int and limit >= 0, reason, "gates.max limits must be non-negative integers")
        result.gates["max"] = dict(gates["max"])
    if "image_origin" in gates:
        only_keys(gates["image_origin"], ORIGINS, reason, "gates.image_origin")
        for origin, level in gates["image_origin"].items():
            require(level in LEVELS, reason, "gates.image_origin values must be severities")
            result.gates["image_origin"][origin] = level
    rules = doc.get("rules", {})
    only_keys(rules, ("disabled", "severity"), reason, "rules")
    disabled = string_list(rules.get("disabled", []), reason, "rules.disabled")
    require(all(RULE_KEY.fullmatch(k) for k in disabled), reason, "rules.disabled entries use producer/rule")
    result.disabled = frozenset(disabled)
    overrides = rules.get("severity", {})
    require(isinstance(overrides, dict), reason, "rules.severity must be an object")
    for key, level in overrides.items():
        require(RULE_KEY.fullmatch(key), reason, "rules.severity keys use producer/rule")
        require(level in LEVELS, reason, "rules.severity values must be severities")
    result.severity = dict(overrides)
    licenses = doc.get("licenses", {})
    only_keys(licenses, ("deny", "allow", "severity"), reason, "licenses")
    result.deny = frozenset(v.lower() for v in string_list(licenses.get("deny", []), reason, "licenses.deny"))
    result.allow = frozenset(v.lower() for v in string_list(licenses.get("allow", []), reason, "licenses.allow"))
    if "severity" in licenses:
        require(licenses["severity"] in LEVELS, reason, "licenses.severity must be a severity")
        result.license_severity = licenses["severity"]
    thresholds = doc.get("profiles", {})
    require(isinstance(thresholds, dict), reason, "profiles must be an object")
    for name, entry in thresholds.items():
        result.profiles[name] = profile_threshold(name, entry, reason)
    return result


def profile_threshold(name, entry, reason):
    """One `profiles` entry. The revision pins the mapping: a different shipped revision is invalid."""
    shipped = control_profiles.registry().get(name)
    require(shipped is not None, reason, "profiles names an unknown profile")
    only_keys(entry, ("revision", "findings", "insufficient_evidence", "controls"), reason, "profiles entry")
    require(type(entry.get("revision")) is int, reason, "profiles entries require an integer revision")
    require(entry["revision"] == shipped.data["revision"], reason,
            "profiles revision differs from the installed profile mapping")
    result = {"controls": None}
    if "findings" in entry:
        limits = entry["findings"]
        only_keys(limits, ("severity", "max"), reason, "profiles findings")
        require(limits.get("severity", "unknown") in LEVELS, reason, "profiles findings severity must be a severity")
        require(type(limits.get("max")) is int and limits["max"] >= 0, reason,
                "profiles limits must be non-negative integers")
        result["findings"] = {"severity": limits.get("severity", "unknown"), "max": limits["max"]}
    if "insufficient_evidence" in entry:
        limits = entry["insufficient_evidence"]
        only_keys(limits, ("max",), reason, "profiles insufficient_evidence")
        require(type(limits.get("max")) is int and limits["max"] >= 0, reason,
                "profiles limits must be non-negative integers")
        result["insufficient_evidence"] = {"max": limits["max"]}
    if "controls" in entry:
        controls = string_list(entry["controls"], reason, "profiles controls")
        known = {control["id"] for control in shipped.data["controls"]}
        require(controls and len(set(controls)) == len(controls), reason,
                "profiles controls must list distinct control IDs")
        require(set(controls) <= known, reason, "profiles controls names an unknown control")
        result["controls"] = frozenset(controls)
    return result


def load_policy(value):
    try:
        return parse_policy(read_document(value, POLICY_LIMIT))
    except PolicyError:
        raise
    except INVALID:
        raise PolicyError("invalid_policy", "the policy file could not be read as JSON") from None


def valid_date(value):
    if not isinstance(value, str) or not DATE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def parse_exceptions(doc):
    reason = "invalid_exceptions"
    require(isinstance(doc, dict), reason, "exceptions file must be a JSON object")
    require(not (doc.get("version") == 1 or "suppressions" in doc), reason, V1_MESSAGE)
    only_keys(doc, ("version", "exceptions"), reason, "exceptions file")
    require(type(doc.get("version")) is int and doc["version"] == 2, reason, "exceptions version must be 2")
    entries = doc.get("exceptions")
    require(isinstance(entries, list), reason, "exceptions must be an array")
    result = {}
    for entry in entries:
        only_keys(entry, ("fingerprint", "status", "reason", "reviewer", "expires", "ticket", "justification"),
                  reason, "exception")
        key = entry.get("fingerprint")
        require(isinstance(key, str) and FINGERPRINT.fullmatch(key), reason,
                "exception fingerprints are 64 lowercase hexadecimal characters")
        require(key not in result, reason, "exception fingerprints must be unique")
        require(entry.get("status") in STATUSES, reason, "exception status must be accepted, false_positive "
                "or not_affected")
        for name, limit in (("reason", 2000), ("reviewer", 256)):
            value = entry.get(name)
            require(isinstance(value, str) and value.strip() and len(value) <= limit, reason,
                    f"exception {name} is required")
        item = {"status": entry["status"], "reason": entry["reason"], "reviewer": entry["reviewer"]}
        if entry.get("expires") is not None:
            require(valid_date(entry["expires"]), reason, "exception expires must be a YYYY-MM-DD date")
            item["expires"] = entry["expires"]
        if entry.get("ticket") is not None:
            ticket = entry["ticket"]
            require(isinstance(ticket, str) and ticket.strip() and len(ticket) <= 256, reason,
                    "exception ticket must be a short string")
            item["ticket"] = ticket
        justification = entry.get("justification")
        if entry["status"] == "not_affected":
            require(justification in JUSTIFICATIONS, reason, "not_affected exceptions require a VEX justification")
            item["justification"] = justification
        else:
            require(justification is None, reason, "justification applies only to not_affected exceptions")
        result[key] = item
    return result


def load_exceptions(value):
    try:
        return parse_exceptions(read_document(value, EXCEPTIONS_LIMIT))
    except PolicyError:
        raise
    except INVALID:
        raise PolicyError("invalid_exceptions", "the exceptions file could not be read as JSON") from None


def nullable(value, check):
    return None if value is None else check(value)


def fixed_entry(hit):
    entry = {"fingerprint": hit["fingerprint"], "producer": token(hit["producer"]), "rule": token(hit["rule"]),
             "severity": hit["severity"], "category": hit["category"],
             "path": nullable(hit.get("path"), lambda p: text(p, 4096)), "line": hit.get("line")}
    if (not FINGERPRINT.fullmatch(entry["fingerprint"]) or entry["severity"] not in LEVELS
            or entry["category"] not in CATEGORIES.values()
            or not (entry["line"] is None or (type(entry["line"]) is int and entry["line"] >= 1))):
        raise ValueError("invalid base finding")
    if hit["producer"] == "crab" and hit.get("framework") == "compose-rendered":
        entry["framework"] = "compose-rendered"
    if hit["producer"] == "checkov" and "framework" in hit:
        entry["framework"] = token(hit["framework"])
    if hit.get("package") is not None:
        pkg = hit["package"]
        purl = pkg.get("purl")
        if purl is not None and (not isinstance(purl, str) or len(purl) > 1100):
            raise ValueError("invalid base package")
        entry["package"] = {"ecosystem": token(pkg["ecosystem"]), "name": token(pkg["name"]),
                            "version": token(pkg["version"]), "purl": purl}
    return entry


def same_target(base, head):
    return bool(head.get("target") and base.get("target") == head["target"]
                and base.get("repository") == head.get("repository"))


def builtin_unevaluated(head):
    """True when a built-in family was skipped for a missing parser or partly unparsed (SQL in
    another dialect): the scan holds no evidence for that family's findings."""
    return (any(scope["status"] == "partial"
                or (scope["status"] == "skipped" and scope["reasons"] != ["not_applicable"])
                for scope in head.get("parser_coverage", {}).values())
            or "parser_not_installed" in head.get("container_coverage", {}).get("compose", {})
            .get("reasons", []))


def dockerfile_unevaluated_rules(head):
    """CRAB-CTR-001 when the head's native Dockerfile scope is partial, for example because a final stage now
    inherits its base image's user: the finding's absence does not show a fix. A report from before
    `container_coverage` keeps its result."""
    coverage = head.get("container_coverage") if isinstance(head, dict) else None
    scope = coverage.get("dockerfile") if isinstance(coverage, dict) else None
    return {"crab/CRAB-CTR-001"} if isinstance(scope, dict) and scope.get("status") == "partial" else set()


def credential_producers(report):
    """Whether every credential from each producer has a keyed identity."""
    result = {}
    for hit in report.get("findings", ()):
        if credential(hit):
            producer = hit["producer"]
            result[producer] = result.get(producer, True) and exception_eligible(hit)
    return result


def comparable_scopes(base, head):
    """Producer/framework scopes plus an independent credential identity scope per producer."""
    if (not same_target(base, head)
            or (head.get("policy", {}).get("disabled_findings") and "disabled_rules" not in head["policy"])
            or any(not e.get("producer") and not e.get("path") for e in head["errors"])):
        return set()
    blocked = {e.get("producer", "crab") for e in head["errors"]}
    covered = set()
    if base.get("tool") == head.get("tool") and "crab" not in blocked and not builtin_unevaluated(head):
        covered.add(("crab", None))
    for producer in {entry["producer"] for entry in head["imports"]} - blocked:
        old = [e for e in base.get("imports", []) if e["producer"] == producer]
        new = [e for e in head["imports"] if e["producer"] == producer]
        # Saved reports, image names and multi-input imports lack a comparable target manifest.
        if producer == "trivy-image" or len(old) != 1 or len(new) != 1:
            continue
        a, b = old[0], new[0]
        if (a["origin"] == b["origin"] == "engine" and a["status"] == b["status"] == "complete"
                and a.get("rule_pack") == b.get("rule_pack") and a.get("producer_version") == b.get("producer_version")
                and (a.get("targets") is None or (b.get("targets") or 0) >= a["targets"])):
            if producer == "checkov":
                # The engine may have completed without evaluating the base finding's framework.
                covered.update((producer, row["framework"]) for row in b.get("frameworks", [])
                               if row["status"] == "complete")
            else:
                covered.add((producer, None))
    # Absence can still be established when the producer found no credentials at all.
    marker = base.get("credential_key_id")
    same_key = bool(marker and marker == head.get("credential_key_id"))
    producers = credential_producers(head) if "findings" in head else head.get("credential_producers")
    # Older stored history subsets do not record whether credentials were present.
    if producers is not None:
        comparable_credentials = {producer for producer, _ in covered
                                  if producer not in producers or (same_key and producers[producer])}
        covered.update((producer, "credential_identity") for producer in comparable_credentials)
    return covered


def stable_ids(findings):
    return {f["fingerprint"] for f in findings if exception_eligible(f)}


def verified_absence(finding, covered, stable, disabled):
    producer = finding["producer"]
    scope = (producer, finding.get("framework") if producer == "checkov" else None)
    if credential(finding) and (producer, "credential_identity") not in covered:
        return False
    return (finding["fingerprint"] in stable and scope in covered and finding["rule"] != LICENSE_RULE
            and finding["category"] != "container" and finding.get("framework") != "compose-rendered"
            and not (producer == "crab" and finding["rule"].startswith("CRAB-IMGREF-"))
            and f"{finding['producer']}/{finding['rule']}" not in disabled)


def load_base(value):
    """Return (base_revision, {fingerprint: fixed entry}) from a schema-3 base report."""
    try:
        doc = read_document(value, BASE_LIMIT)
        if doc["schema_version"] != 3 or not isinstance(doc["findings"], list):
            raise ValueError("expected schema 3")
        imports = doc.get("imports", [])
        if not isinstance(imports, list) or any(not isinstance(i, dict) or not isinstance(i.get("producer"), str)
                or i.get("origin") not in {"engine", "report", "manifest"}
                or i.get("status") not in {"complete", "imported", "failed", "partial", "skipped"}
                or not (i.get("targets") is None or type(i["targets"]) is int) for i in imports):
            raise ValueError("invalid base coverage")
        revision = nullable(doc.get("revision"), token)
        entries = {}
        for hit in doc["findings"]:
            entry = fixed_entry(hit)
            entries.setdefault(entry["fingerprint"], entry)
        return revision, entries, doc
    except INVALID:
        raise PolicyError("invalid_comparison_base",
                          "the --new-since base must be a schema 3 CRAB JSON report") from None


# SPDX license expressions: OR offers a choice, AND requires every operand.

def license_acceptable(value, deny, allow):
    def atomic(identifier):
        lowered = identifier.lower()
        base = lowered.split(" with ", 1)[0]
        if lowered in deny or base in deny:
            return False
        return not allow or lowered in allow or base in allow

    if not re.search(r"[()]|\s(AND|OR|WITH)\s", value):
        return atomic(value.strip())
    tokens = re.findall(r"\(|\)|[^\s()]+", value)
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def expression():
        result = term()
        while peek() == "OR":
            take()
            result = term() or result
        return result

    def term():
        result = factor()
        while peek() == "AND":
            take()
            result = factor() and result
        return result

    def factor():
        current = peek()
        if current == "(":
            take()
            result = expression()
            if take() != ")":
                raise ValueError("unbalanced expression")
            return result
        if current in (None, ")", "AND", "OR", "WITH"):
            raise ValueError("invalid expression")
        identifier = take()
        if peek() == "WITH":
            take()
            if peek() in (None, "(", ")", "AND", "OR", "WITH"):
                raise ValueError("invalid expression")
            identifier += " with " + take()
        return atomic(identifier)

    try:
        result = expression()
        if position != len(tokens):
            raise ValueError("trailing tokens")
        return result
    except (ValueError, IndexError):
        return atomic(value.strip())


def license_findings(inventory, rules):
    if not inventory or not (rules.deny or rules.allow):
        return []
    found = {}
    for position, component in enumerate(inventory["components"]):
        for license_ in component["licenses"]:
            if license_acceptable(license_, rules.deny, rules.allow):
                continue
            denied = not license_acceptable(license_, rules.deny, frozenset())
            purl, name, version = component["purl"], component["name"], component["version"]
            identity = ["crab-license", purl or f"{name}@{version}", license_]
            if inventory.get("image_digest"):
                identity.append(inventory["image_digest"])
            key = fingerprint(identity)
            if key in found:
                found[key]["inventory_components"].append(position)
                continue
            hit = {"fingerprint": key, "producer": "crab", "producer_version": __version__, "rule_pack": "policy",
                   "module": "Shell", "category": "sca", "kind": "vulnerability", "rule": LICENSE_RULE,
                   "severity": rules.license_severity, "original_severity": rules.license_severity,
                   "message": DENIED_MESSAGE if denied else NOT_ALLOWED_MESSAGE, "path": None, "line": None}
            if inventory.get("image_digest"):
                hit["image_digest"] = inventory["image_digest"]
            package = license_package(component)
            if package:
                hit["package"] = package
            hit.update(manifest=None, risk_type="license", license=license_[:256],
                       inventory_components=[position])
            found[key] = hit
    return list(found.values())


def image_inventories(report):
    """Complete `image_inventories` rows, one per image digest, other than the image of `report["inventory"]`.

    The digest filter keeps a crafted report that carries both from producing the same license findings twice."""
    legacy = (report.get("inventory") or {}).get("image_digest")
    rows, seen = [], {legacy}
    for row in report.get("image_inventories") or ():
        if row.get("status") == "complete" and row.get("image_digest") not in seen:
            seen.add(row["image_digest"])
            rows.append(row)
    return rows


def license_package(component):
    purl, name, version = component["purl"], component["name"], component["version"]
    ecosystem = None
    key = purl_key(purl)
    if key:
        ecosystem = key[4:].split("/", 1)[0]
    try:
        return {"ecosystem": token(ecosystem or "generic"), "name": token(name), "version": token(version),
                "purl": purl}
    except ValueError:
        return None


def sort_key(hit):
    return (LEVELS.index(hit["severity"]), hit["path"] or "", hit.get("line") or 0, hit["rule"],
            hit["fingerprint"])


def ordered(item, order):
    return {k: item[k] for k in order if k in item} | {k: v for k, v in item.items() if k not in order}


def warn(exc):
    print(f"crab-risk-scan: {exc}", file=sys.stderr)


def evaluate(report, *, policy=None, exceptions=None, fail_on=None, new_since=None, epss=None, kev=None,
             today=None, ownership=None, profiles=()):
    """Apply enrichment, rule profile, license findings, ownership, exceptions, comparison, gates and control
    profiles in place.

    `ownership` is an ownership.Settings. Without it, a report that already has ownership keeps the
    per-finding values and only its summary is recomputed; a report without ownership stays without it.
    `profiles` lists bundled profile IDs to evaluate besides those the policy thresholds reference and those
    the report already carries."""
    errors = report["errors"]
    # Comparison gate errors are not scan evidence. Recompute them below.
    errors[:] = [error for error in errors if error not in (
        {"reason": "image_baseline_unverified"}, {"reason": "rendered_compose_baseline_unverified"},
        {"reason": "runtime_bench_baseline_unverified"}, {"reason": "image_secret_coverage_missing"},
        {"reason": "image_trust_coverage_missing"})]
    today = today or date.today()
    previous = report.get("policy") or {}
    rules = Policy()
    loaded = {}
    for name, value, loader in (("policy", policy, load_policy), ("exceptions", exceptions, load_exceptions),
                                ("base", new_since, load_base)):
        if value is None:
            continue
        try:
            loaded[name] = loader(value)
        except PolicyError as exc:
            warn(exc)
            errors.append({"reason": exc.reason})
    for name, value, loader in (("epss", epss, enrich.load_epss), ("kev", kev, enrich.load_kev)):
        if value is None:
            continue
        try:
            loaded[name] = loader(value)
        except INVALID:
            warn(f"the {name.upper()} file could not be read")
            errors.append({"reason": "invalid_" + name})
    model = None
    if ownership is not None:
        model, failures = owners.load(ownership)
        for exc in failures:
            warn(exc)
            errors.append({"reason": exc.reason})
    rules = loaded.get("policy", rules)
    if fail_on is not None:
        if fail_on in (*LEVELS, "none"):
            rules.fail_on = fail_on
        else:
            errors.append({"reason": "invalid_policy"})
    findings = report["findings"]
    enrich.apply(findings, epss=loaded.get("epss"), kev=loaded.get("kev"))

    # 1. Rule profile.
    kept = [f for f in findings if f"{f['producer']}/{f['rule']}" not in rules.disabled]
    disabled = len(findings) - len(kept) + previous.get("disabled_findings", 0)
    disabled_rules = set(previous.get("disabled_rules", [])) | rules.disabled
    for hit in kept:
        override = rules.severity.get(f"{hit['producer']}/{hit['rule']}")
        if override:
            hit["severity"] = override

    # 2. License findings from the inventory and from each complete image inventory.
    earlier = {f["fingerprint"]: f.get("new") for f in kept if f.get("risk_type") == "license"}
    kept = [f for f in kept if f.get("risk_type") != "license"]
    rows = image_inventories(report)
    licensed = license_findings(report.get("inventory"), rules)
    for row in rows:
        licensed += license_findings(row, rules)
    for hit in licensed:
        if earlier.get(hit["fingerprint"]) is not None and "base" not in loaded:
            hit["new"] = earlier[hit["fingerprint"]]
        elif "comparison" in report and "base" not in loaded:
            hit["new"] = True
        kept.append(hit)
    kept.sort(key=sort_key)
    if report.get("inventory"):
        relink(report["inventory"], kept)
    # After relink, which clears links to other images: each row links only the findings of its own image.
    for row in rows:
        relink_image(row, kept)

    # 2b. Ownership: reporting metadata only, assigned before exceptions so suppression keeps working.
    if model is not None:
        for hit in kept:
            hit["ownership"] = model.assign(hit)
        report["ownership"] = model.block()
    elif "ownership" in report:
        for hit in kept:
            hit.setdefault("ownership", owners.no_path())

    # 3. Exceptions. Without a new file, keep the exceptions already attached to the report.
    if "exceptions" in loaded:
        entries, carried_expired, carried_stale = loaded["exceptions"], [], []
    elif exceptions is not None:
        entries, carried_expired, carried_stale = {}, [], []
    else:
        entries = {f["fingerprint"]: f["exception"] for f in kept if "exception" in f}
        carried_expired = list(previous.get("expired_exceptions", []))
        carried_stale = list(previous.get("stale_exceptions", []))
    expired = {e["fingerprint"]: e["expires"] for e in carried_expired}
    for key, entry in entries.items():
        if entry.get("expires") and date.fromisoformat(entry["expires"]) <= today:
            expired[key] = entry["expires"]
    matched = set()
    for hit in kept:
        hit.pop("exception", None)
        entry = entries.get(hit["fingerprint"]) if exception_eligible(hit) else None
        hit["suppressed"] = bool(entry) and hit["fingerprint"] not in expired
        if entry:
            matched.add(hit["fingerprint"])
            if hit["suppressed"]:
                hit["exception"] = dict(entry)
    stale = sorted(set(carried_stale) | (set(entries) - matched))

    # 4. Comparison with a base report.
    if "base" in loaded:
        base_revision, base, base_report = loaded["base"]
        # A baseline file carries no project scope. Without the same repository URL and target on both
        # reports, nothing is unchanged and no absence is a verified fix: findings stay actionable.
        identified = bool(report.get("repository")) and same_target(base_report, report)
        covered = comparable_scopes(base_report, report) if identified else set()
        stable = stable_ids(base_report["findings"])
        same = stable & stable_ids(kept) if identified else set()
        old_same, new_same, image_fixed, comparison_images = set(same), set(same), set(), None
        if base_report.get("image_archives") or report.get("image_archives"):
            old_same -= {f["fingerprint"] for f in base_report["findings"] if f.get("image_digest")}
            new_same -= {f["fingerprint"] for f in kept if f.get("image_digest")}
            comparison_images, matched_old, matched_new, image_fixed = image_comparison.compare(
                base_report, report, kept, identified)
            old_same.update(matched_old)
            new_same.update(matched_new)
        rendered_requested = "rendered_compose" in base_report or "rendered_compose" in report
        rendered_ok = identified and rendered_requested and rendered_compose.comparable(base_report, report)
        if rendered_requested and not rendered_ok:
            old_same -= {f["fingerprint"] for f in base_report["findings"] if f.get("framework") == "compose-rendered"}
            new_same -= {f["fingerprint"] for f in kept if f.get("framework") == "compose-rendered"}
        runtime_requested = "runtime_assessments" in base_report or "runtime_assessments" in report
        runtime_ok = identified and runtime_requested and runtime_bench.comparable(base_report, report)
        if runtime_requested and not runtime_ok:
            old_same -= {f["fingerprint"] for f in base_report["findings"] if f.get("producer") == runtime_bench.PRODUCER}
            new_same -= {f["fingerprint"] for f in kept if f.get("producer") == runtime_bench.PRODUCER}
        for hit in kept:
            hit["new"] = hit["fingerprint"] not in new_same
        missing = sorted((e for k, e in base.items() if k not in old_same), key=sort_key)
        fixed, unverified = [], []
        # A configurable Compose rule or an opt-in check that the head did not run cannot show a fix.
        skipped = (disabled_rules | unevaluated_rules(base_report, report)
                   | dockerfile_build.unevaluated_rules(report) | dockerfile_unevaluated_rules(report))
        for entry in missing:
            image = entry["fingerprint"] in image_fixed and f"{entry['producer']}/{entry['rule']}" not in skipped
            if entry["producer"] == runtime_bench.PRODUCER:
                verified = False
            elif entry.get("framework") == "compose-rendered":
                verified = rendered_ok and f"{entry['producer']}/{entry['rule']}" not in disabled_rules
            else:
                verified = image or verified_absence(entry, covered, stable, skipped)
            bucket = fixed if verified else unverified
            bucket.append(entry)
        report["comparison"] = {"base_revision": base_revision, "new": sum(f["new"] for f in kept),
                                "unchanged": sum(not f["new"] for f in kept), "fixed": fixed, "unverified": unverified}
        if comparison_images is not None:
            report["comparison"]["images"] = comparison_images
        if rendered_requested:
            report["comparison"]["rendered_compose"] = "comparable" if rendered_ok else "unverified"
        if runtime_requested:
            report["comparison"]["runtime_bench"] = "comparable" if runtime_ok else "unverified"
    elif "comparison" in report:
        report["comparison"]["new"] = sum(bool(f.get("new")) for f in kept)
        report["comparison"]["unchanged"] = sum(not f.get("new") for f in kept)

    # New-only image gates require both comparable scopes, even when the candidate reports zero findings.
    image_evidence = report.get("comparison", {}).get("images")
    if rules.new_only and image_evidence is not None and any(
            image_evidence.get(scope) != "comparable" for scope in ("configuration", "packages")):
        if not any(e.get("reason") == "image_baseline_unverified" for e in errors):
            errors.append({"reason": "image_baseline_unverified"})

    if rules.new_only and report.get("comparison", {}).get("rendered_compose") == "unverified":
        errors.append({"reason": "rendered_compose_baseline_unverified"})

    if rules.new_only and report.get("comparison", {}).get("runtime_bench") == "unverified":
        errors.append({"reason": "runtime_bench_baseline_unverified"})

    # 5. Gates.
    considered = [f for f in kept if not f["suppressed"]
                  and (rules.include_review or f["kind"] != "review")
                  and not (rules.new_only and "comparison" in report and not f.get("new"))]
    threshold = None if rules.fail_on == "none" else LEVELS.index(rules.fail_on)
    actionable = sum(threshold is not None and LEVELS.index(f["severity"]) <= threshold for f in considered)
    violations = []
    if actionable:
        violations.append({"gate": "severity", "count": actionable})
    gates = rules.gates
    checks = (("secrets", gates["secrets"], lambda f: f["category"] == "secrets" and not f.get("image_secret")),
              ("image_secrets", gates["image_secrets"] is not False, lambda f: bool(f.get("image_secret"))),
              ("malicious", gates["malicious"], lambda f: f.get("risk_type") == "malicious"),
              ("kev", gates["kev"], lambda f: f.get("kev") is True),
              ("epss", gates["epss"] is not None,
               lambda f: "epss" in f and f["epss"]["score"] >= gates["epss"]),
              ("licenses", gates["licenses"], lambda f: f.get("risk_type") == "license"))
    for name, enabled, matches in checks:
        count = sum(1 for f in considered if matches(f)) if enabled else 0
        if count:
            violations.append({"gate": name, "count": count})
    if gates["image_secrets"] is True:
        rows = report.get("image_archives")
        if not isinstance(rows, list) or not rows or not all(image_secrets.complete_coverage(row) for row in rows):
            errors.append({"reason": "image_secret_coverage_missing"})
    # Independent of CVE counts, suppressions, severity thresholds and new-only comparisons.
    if gates["image_eol"]:
        rows = report.get("image_archives", [])
        statuses = [row.get("os_lifecycle", {}).get("status") for row in rows]
        if not statuses or any(status not in ("supported", "eol") for status in statuses):
            errors.append({"reason": "image_eol_coverage_missing"})
        if count := statuses.count("eol"):
            violations.append({"gate": "image_eol", "count": count})
    # Counts images whose trust verdict is not_satisfied, whatever fail_on, exceptions or disabled rules do to
    # the CRAB-IMGTRUST findings. An image without a determinate verdict is missing coverage.
    if gates["image_trust"]:
        verdicts = [row.get("trust", {}).get("verdict") for row in report.get("image_archives", [])]
        if not verdicts or any(verdict not in ("satisfied", "not_satisfied") for verdict in verdicts):
            errors.append({"reason": "image_trust_coverage_missing"})
        if count := verdicts.count("not_satisfied"):
            violations.append({"gate": "image_trust", "count": count})
    for origin in ORIGINS:
        if origin in gates["image_origin"]:
            limit = LEVELS.index(gates["image_origin"][origin])
            count = sum(bool(f.get("image_digest")) and f.get("risk_type") == "vulnerability"
                        and f.get("image_origin", {}).get("status", "unknown") == origin
                        and LEVELS.index(f["severity"]) <= limit for f in considered)
            if count:
                violations.append({"gate": "image_origin:" + origin, "count": count})
    for level in LEVELS:
        if level in gates["max"]:
            count = sum(f["severity"] == level for f in considered)
            if count > gates["max"][level]:
                violations.append({"gate": "max:" + level, "count": count, "limit": gates["max"][level]})
    # 6. Control profiles: after the gates, from the retained evidence only. Thresholds ignore fail_on,
    # new_only and include_review; suppressed findings never count and disabled rules leave evidence gaps.
    carried = report.get("profiles")
    carried = [row["id"] for row in carried if isinstance(row, dict) and isinstance(row.get("id"), str)] \
        if isinstance(carried, list) else []
    results = []
    if profiles or carried or rules.profiles:
        shipped = control_profiles.registry()
        if any(name not in shipped for name in profiles):
            errors.append({"reason": "invalid_profile"})
        selected = {name for name in (*profiles, *carried) if name in shipped} | rules.profiles.keys()
        results = control_profiles.evaluate(report, selected, kept, disabled_rules)
    severity = {f["fingerprint"]: LEVELS.index(f["severity"]) for f in kept} if rules.profiles else {}
    for result in results:
        limits = rules.profiles.get(result["id"])
        if limits is None:
            continue
        rows = [c for c in result["controls"] if limits["controls"] is None or c["id"] in limits["controls"]]
        if "findings" in limits:
            level = LEVELS.index(limits["findings"]["severity"])
            count = sum(any(severity[fp] <= level for fp in c["findings"]) for c in rows)
            if count > limits["findings"]["max"]:
                violations.append({"gate": f"profile:{result['id']}:findings", "count": count,
                                   "limit": limits["findings"]["max"]})
        if "insufficient_evidence" in limits:
            count = sum(c["status"] == "insufficient_evidence" for c in rows)
            if count > limits["insufficient_evidence"]["max"]:
                violations.append({"gate": f"profile:{result['id']}:insufficient_evidence", "count": count,
                                   "limit": limits["insufficient_evidence"]["max"]})
    if results:
        report["profiles"] = results
    else:
        report.pop("profiles", None)
    report["findings"] = [ordered(f, FINDING_ORDER) for f in kept]
    report["groups"] = groups(report["findings"], report["revision"])
    if "ownership" in report:
        owners.summarize(report)
    report["policy"] = {"passed": not violations, "source": rules.source, "minimum_severity": rules.fail_on,
                        "new_only": rules.new_only, "include_review": rules.include_review,
                        "actionable": actionable, "suppressed": sum(f["suppressed"] for f in kept),
                        "disabled_findings": disabled, "violations": violations,
                        "expired_exceptions": [{"fingerprint": k, "expires": v} for k, v in sorted(expired.items())],
                        "stale_exceptions": stale}
    if threshold is not None and rules.fail_on != "unknown":
        unscored = sum(f["severity"] == "unknown" for f in considered)
        if unscored:
            report["policy"]["unknown_below_threshold"] = unscored
    if disabled_rules:
        report["policy"]["disabled_rules"] = sorted(disabled_rules)
    reordered = ordered(report, REPORT_ORDER)
    report.clear()
    report.update(reordered)
    return report


def reevaluate(report, *, policy=None, exceptions=None, fail_on=None, new_since=None, epss=None, kev=None,
               today=None, ownership=None, profiles=()):
    """Return a copy of a schema-3 report with enrichment, suppression, comparison and policy recomputed."""
    if not isinstance(report, dict) or report.get("schema_version") != 3:
        raise ValueError("expected a schema 3 CRAB report")
    result = copy.deepcopy(report)
    return evaluate(result, policy=policy, exceptions=exceptions, fail_on=fail_on, new_since=new_since,
                    epss=epss, kev=kev, today=today, ownership=ownership, profiles=profiles)


def exit_status(report):
    if report["errors"]:
        return 2
    return 0 if report["policy"]["passed"] else 1

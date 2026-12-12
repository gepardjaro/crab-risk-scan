"""Opt-in, offline policy for discovered image references."""
import ipaddress
import re
from pathlib import Path

from .evidence import load_json, network_path
from .image_targets import reference
from .rules import USER_INHERITED, USER_UNKNOWN

_ALIASES = {"index.docker.io": "docker.io", "registry-1.docker.io": "docker.io"}
_COMPONENT = re.compile(r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")


def registry(value):
    host, sep, port = value.rpartition(":")
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ValueError("invalid registry")
        host, suffix = value[:end + 1], value[end + 1:]
        ipaddress.IPv6Address(host[1:-1])
        if suffix and not suffix.startswith(":"):
            raise ValueError("invalid registry")
        sep, port = (":", suffix[1:]) if suffix else ("", "")
    else:
        if not sep:
            host = value
        if not _HOST.fullmatch(host) or ".." in host:
            raise ValueError("invalid registry")
    if sep and (not port.isascii() or not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535):
        raise ValueError("invalid registry")
    return _ALIASES.get(host, host) + (":" + str(int(port)) if sep else "")


def classify(value):
    if reference(value) is None:
        return None
    name, at, digest = value.partition("@")
    parts = name.split("/")
    last, colon, tag = parts[-1].partition(":")
    parts[-1] = last
    try:
        if len(parts) > 1 and (parts[0] == "localhost" or any(c in parts[0] for c in ".:")):
            host = registry(parts.pop(0))
        else:
            host = "docker.io"
        if host == "docker.io" and len(parts) == 1:
            parts.insert(0, "library")
        if not all(_COMPONENT.fullmatch(part) for part in parts):
            return None
    except ValueError:
        return None
    form = ("tag-digest" if colon else "digest") if at else (
        "implicit-latest" if not colon else "explicit-latest" if tag == "latest" else "tag")
    return host, "/".join([host, *parts]), form


def parse(doc):
    allowed = {"version", "require_digest", "registries", "namespaces", "images"}
    if not isinstance(doc, dict) or set(doc) - allowed or type(doc.get("version")) is not int or doc["version"] != 1:
        raise ValueError("invalid image reference policy")
    pinned = doc.get("require_digest", True)
    if type(pinned) is not bool:
        raise ValueError("invalid image reference policy")
    result = {"require_digest": pinned}
    for key in ("registries", "namespaces", "images"):
        values = doc.get(key)
        if values is None and key not in doc:
            result[key] = None
            continue
        if not isinstance(values, list) or len(values) > 256 or not all(isinstance(v, str) and 0 < len(v) <= 512 for v in values):
            raise ValueError("invalid image reference policy")
        normalized = set()
        for value in values:
            if key == "registries":
                normalized.add(registry(value))
            elif key == "namespaces":
                host, sep, name = value.partition("/")
                if not sep or not all(_COMPONENT.fullmatch(part) for part in name.split("/")):
                    raise ValueError("invalid image reference policy")
                normalized.add(registry(host) + "/" + name)
            else:
                row = classify(value)
                if not row or row[2] != "implicit-latest":
                    raise ValueError("invalid image reference policy")
                normalized.add(row[1])
        result[key] = normalized
    return result


def load(path, root):
    try:
        if network_path(str(path)) or Path(path).resolve().is_relative_to(root.resolve()):
            raise ValueError()
        return parse(load_json(path, 256 * 1024))
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        raise ValueError("invalid image reference policy (use a trusted file outside the checkout)") from None


def assess(targets, settings, local):
    findings, reasons = [], set()
    for target in targets:
        row = classify(target["reference"])
        for source in target["sources"]:
            def hit(rule, reason, message):
                findings.append({"rule": rule, "severity": "medium", "message": message,
                                 "path": source["path"], "line": source["line"],
                                 "image_reference": {"form": row[2] if row else "unknown", "reason": reason},
                                 "reference_context": source.get("service", source.get("stage")),
                                 "resolved_reference": target["reference"]})
            if row is None:
                reasons.add("image_reference_unresolved")
                hit("CRAB-IMGREF-003", "unresolved", "Resolve the image reference in a trusted build configuration.")
                continue
            host, name, form = row
            if settings["require_digest"] and form not in ("digest", "tag-digest"):
                hit("CRAB-IMGREF-001", "unpinned", "Pin the image reference to a verified immutable digest.")
            for key, allowed in ((key, settings[key]) for key in ("registries", "namespaces", "images")):
                if allowed is None:
                    continue
                permitted = (host in allowed if key == "registries" else name in allowed if key == "images"
                             else any(name.startswith(prefix + "/") for prefix in allowed))
                if not permitted:
                    hit("CRAB-IMGREF-002", "unapproved_" + key, "Use an image reference approved by the operator's source policy.")
    for scope in ("dockerfile", "compose"):
        coverage = local["container_coverage"].get(scope, {})
        source_reasons = set(coverage.get("reasons", []))
        # The final USER is independent of reference discovery; heredocs are already represented by an
        # unresolved reference in Inventory.dockerfile.
        if scope == "dockerfile":
            source_reasons -= {USER_UNKNOWN, USER_INHERITED}
        if (coverage.get("status") == "partial" and source_reasons) or "parser_not_installed" in source_reasons:
            reasons.add("image_reference_source_incomplete")
    if any(error.get("reason") == "image_discovery_limit" for error in local["errors"]):
        reasons.add("image_discovery_limit")
    local["findings"].extend(findings)
    local["container_coverage"]["image-references"] = {"status": "partial" if reasons else "complete",
        "targets": sum(len(t["sources"]) for t in targets), "findings": len(findings), "reasons": sorted(reasons)}
    local["errors"].extend({"producer": "crab", "reason": reason} for reason in sorted(reasons))

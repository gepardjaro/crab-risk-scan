"""Inspect an explicitly supplied effective Compose file without resolving host inputs."""
import os
import re
import stat
from collections import Counter
from pathlib import Path

from .compose import inspect_compose
from .evidence import fingerprint, network_path

LIMIT = 1024 * 1024
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)


def label(value):
    if not isinstance(value, str) or not _LABEL.fullmatch(value):
        raise ValueError("Compose deployment, profile and provenance labels must be short identifiers")
    return value


def settings(path, deployment, profiles, provenance):
    if path is None:
        if deployment is not None or profiles or provenance is not None:
            raise ValueError("rendered Compose metadata requires --compose-rendered")
        return None
    profiles = list(profiles or [])
    if len(profiles) > 64:
        raise ValueError("at most 64 Compose profiles may be recorded")
    return {"deployment": label(deployment or "default"), "profiles": sorted(set(map(label, profiles))) if profiles else None,
            "provenance": label(provenance) if provenance is not None else None}


def _read(path, root):
    if network_path(os.fspath(path)):
        raise ValueError("rendered_compose_unreadable")
    path = Path(path)
    if path.resolve().is_relative_to(Path(root).resolve()):
        raise ValueError("rendered_compose_inside_target")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("rendered_compose_unreadable")
    if info.st_size > LIMIT:
        raise ValueError("rendered_compose_size_limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("rendered_compose_unreadable")
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("rendered_compose_size_limit")
    return raw.decode("utf-8-sig")


def analyze(path, root, metadata, compose_settings, local):
    local["rendered_compose"] = dict(metadata)
    hits, reasons = [], []
    try:
        source = _read(path, root)
    except UnicodeError:
        reasons = ["rendered_compose_encoding"]
    except OSError:
        reasons = ["rendered_compose_unreadable"]
    except (ValueError, RuntimeError) as exc:
        known = ("rendered_compose_unreadable", "rendered_compose_inside_target", "rendered_compose_size_limit")
        reasons = [str(exc) if str(exc) in known else "rendered_compose_unreadable"]
    else:
        hits, reasons = inspect_compose(source, "rendered-compose.yaml", compose_settings)
    scope = {"status": "partial" if reasons else "complete", "targets": 1, "findings": len(hits), "reasons": reasons}
    recorded = compose_settings.recorded()
    if recorded:
        scope["settings"] = recorded
    local["container_coverage"]["compose-rendered"] = scope
    local["errors"].extend({"producer": "crab", "reason": "rendered." + reason} for reason in reasons)
    counts = Counter()
    for hit in sorted(hits, key=lambda h: (h.resource, h.rule, h.line)):
        key = (hit.resource, hit.rule)
        ordinal = counts[key]
        counts[key] += 1
        local["findings"].append({
            "rule": hit.rule, "severity": hit.severity, "message": hit.message,
            "resource": hit.resource, "path": None, "line": None,
            "rendered_compose": {"deployment": metadata["deployment"], "line": hit.line},
            "fingerprint": fingerprint(["crab", "rendered-compose", metadata["deployment"],
                                        metadata["profiles"], hit.rule, hit.resource, ordinal]),
        })


def comparable(base, head):
    a, b = base.get("rendered_compose"), head.get("rendered_compose")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    if not a.get("deployment") or a.get("deployment") != b.get("deployment") or a.get("profiles") != b.get("profiles"):
        return False
    x = base.get("container_coverage", {}).get("compose-rendered", {})
    y = head.get("container_coverage", {}).get("compose-rendered", {})
    return (x.get("status") == y.get("status") == "complete" and x.get("settings") == y.get("settings")
            and not base.get("errors") and not head.get("errors") and base.get("tool") == head.get("tool")
            and not base.get("policy", {}).get("disabled_findings"))


def description(metadata):
    profiles = metadata.get("profiles")
    return (f"{metadata['deployment']}; profiles: " + (", ".join(profiles) if profiles is not None else "not recorded")
            + "; provenance: " + (metadata.get("provenance") or "not recorded"))

"""Conservative comparison of two explicitly supplied, verified single-image archive reports."""
import hashlib
import os
import re
import stat
from collections import Counter
from pathlib import Path

from .evidence import network_path
from .image_targets import reference, _tag_key

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_PLATFORM = re.compile(r"linux/[a-z0-9_.-]{1,32}(?:/[a-z0-9_.-]{1,32})?")
_DB_LIMIT = 4 * 1024**3


def names(tags):
    """Repository names, not mutable tags or digests. Ambiguous or oversized sets stay unknown."""
    result = set()
    for tag in tags:
        if reference(tag):
            result.add(_tag_key(tag.split("@", 1)[0]).rsplit(":", 1)[0])
        if len(result) > 64:
            return []
    return sorted(result)


def database_identity(cache, target):
    """Hash the offline Trivy advisory and optional Java DB. Never read a checkout cache.
    Operator-controlled cache, bounded regular-file reads; missing/changed evidence stays unknown."""
    try:
        if network_path(os.fspath(cache)):
            return None
        root = Path(cache).resolve()
        target = Path(target).resolve()
        if root.is_relative_to(target):
            return None
        digest = hashlib.sha256(b"crab-trivy-db-v1\0")
        remaining = _DB_LIMIT
        for relative in ("db/trivy.db", "java-db/trivy-java.db"):
            path = root / "trivy" / relative
            digest.update(relative.encode() + b"\0")
            try:
                info = path.lstat()
            except FileNotFoundError:
                if relative == "db/trivy.db":
                    return None
                digest.update(b"absent\0")
                continue
            if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
                    or not path.resolve().is_relative_to(root) or info.st_size > remaining):
                return None
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(path, flags), "rb") as stream:
                opened = os.fstat(stream.fileno())
                def identity(st):
                    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns
                if not stat.S_ISREG(opened.st_mode) or identity(opened) != identity(info):
                    return None
                digest.update(str(info.st_size).encode() + b"\0")
                left = info.st_size
                remaining -= left
                while left:
                    block = stream.read(min(left, 1024 * 1024))
                    if not block:
                        return None
                    left -= len(block)
                    digest.update(block)
                if stream.read(1) or identity(os.fstat(stream.fileno())) != identity(opened):
                    return None
        return "sha256:" + digest.hexdigest()
    except (OSError, ValueError, RuntimeError):
        return None


def _archive(report):
    rows = report.get("image_archives")
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return None
    row = rows[0]
    if ("error" in row or not isinstance(row.get("image_digest"), str)
            or not _DIGEST.fullmatch(row["image_digest"]) or row.get("identity") not in ("config", "manifest")
            or not isinstance(row.get("platform"), str) or not _PLATFORM.fullmatch(row["platform"])):
        return None
    return row


def _names(report, row):
    recorded = row.get("repository_names", [])
    if not isinstance(recorded, list) or len(recorded) > 64 or not all(isinstance(n, str) and reference(n) for n in recorded):
        return set()
    result = set(names(recorded))
    targets = report.get("image_targets", [])
    if not isinstance(targets, list):
        return set()
    for target in targets:
        if (isinstance(target, dict) and target.get("status") == "matched"
                and target.get("image_digest") == row["image_digest"]
                and target.get("platform") == row["platform"] and reference(target.get("reference"))):
            result.update(names([target["reference"]]))
    return result


def _input(report, row):
    index = row.get("package_input")
    if type(index) is not int or row.get("packages") != "complete":
        return None
    items = [i for i in report.get("imports", []) if isinstance(i, dict) and i.get("input") == index]
    if len(items) != 1:
        return None
    entry = items[0]
    if (entry.get("producer") != "trivy-image" or entry.get("origin") != "engine"
            or entry.get("status") != "complete" or not entry.get("producer_version")):
        return None
    return entry


def _key(hit, row, config, packages):
    if hit.get("image_digest") != row["image_digest"]:
        return None
    if config and hit.get("producer") == "crab" and hit.get("rule") == "CRAB-IMG-001":
        return ("config", "CRAB-IMG-001")
    if (not packages or hit.get("producer") != "trivy" or hit.get("risk_type") != "vulnerability"
            or hit.get("inputs") != [row["package_input"]]):
        return None
    pkg = hit.get("package")
    if not isinstance(pkg, dict):
        return None
    fields = (hit.get("rule"), pkg.get("ecosystem"), pkg.get("name"), pkg.get("version"), pkg.get("purl"))
    if not all(isinstance(v, str) and v for v in fields[:4]) or not (fields[4] is None or isinstance(fields[4], str)):
        return None
    return ("package", *fields)


def compare(base, head, kept, identified):
    """Return image comparison metadata, old/new fingerprints that match, and verified absences.
    No cross-image matching without a same-repository, same-platform, unambiguous lineage."""
    old, new = _archive(base), _archive(head)
    def info(row):
        return {k: row[k] for k in ("image_digest", "identity", "platform")} if row else None
    result = {"base": info(old), "candidate": info(new),
              "configuration": "unverified", "packages": "unverified"}
    empty = (result, set(), set(), set())
    if not identified or not old or not new or old["platform"] != new["platform"]:
        return empty
    same_digest = old["identity"] == new["identity"] and old["image_digest"] == new["image_digest"]
    old_names, new_names = _names(base, old), _names(head, new)
    if not same_digest and not (len(old_names) == 1 and old_names == new_names):
        return empty
    # A failed/incomplete scan or a filtered base cannot establish safe absence or suppress new risks.
    if (any(error not in ({"reason": "image_baseline_unverified"}, {"reason": "rendered_compose_baseline_unverified"},
                          {"reason": "runtime_bench_baseline_unverified"})
            for error in base.get("errors", []))
            or head.get("errors") or base.get("policy", {}).get("disabled_findings")):
        return empty
    config = (old.get("configuration") == new.get("configuration") == "complete"
              and base.get("tool") == head.get("tool"))
    a, b = _input(base, old), _input(head, new)
    db = old.get("advisory_db")
    packages = bool(a and b and isinstance(db, str) and _DIGEST.fullmatch(db)
                    and db == new.get("advisory_db") and a["producer_version"] == b["producer_version"])
    # A missing/ambiguous per-finding key cannot demonstrate that an old package vanished.
    # Reject the whole package comparison rather than let one unkeyed result masquerade as absence.
    def complete_keys(findings, row):
        keys = [_key(hit, row, False, True) for hit in findings
                if hit.get("image_digest") == row["image_digest"] and hit.get("producer") == "trivy"]
        return None not in keys and len(keys) == len(set(keys))
    packages = packages and complete_keys(base["findings"], old) and complete_keys(kept, new)
    if config:
        result["configuration"] = "comparable"
    if packages:
        result["packages"] = "comparable"
    old_keys = [(f, _key(f, old, config, packages)) for f in base["findings"]]
    new_keys = [(f, _key(f, new, config, packages)) for f in kept]
    old_counts = Counter(k for _, k in old_keys if k is not None)
    new_counts = Counter(k for _, k in new_keys if k is not None)
    matched = {k for k, count in old_counts.items() if count == 1 and new_counts[k] == 1}
    unchanged_old = {f["fingerprint"] for f, k in old_keys if k in matched}
    unchanged_new = {f["fingerprint"] for f, k in new_keys if k in matched}
    # A version change may still carry the same advisory. Keep the candidate
    # actionable but never claim the old risk was fixed in that case.
    current_advisories = {k[:4] for _, k in new_keys if k and k[0] == "package"}
    fixed = {f["fingerprint"] for f, k in old_keys if k is not None and old_counts[k] == 1
             and not new_counts[k] and (k[0] != "package" or k[:4] not in current_advisories)}
    return result, unchanged_old, unchanged_new, fixed

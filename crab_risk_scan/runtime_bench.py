"""Import sanitized Docker Bench for Security 1.6.0 JSON evidence, never run it."""
import json
import os
import re
import stat
import time
from pathlib import Path

from .evidence import fingerprint, network_path

VERSION = "1.6.0"
PRODUCER = "docker-bench-security"
LIMIT = 4 * 1024 * 1024
MAX_CHECKS = 1024
CHECK = re.compile(r"(?:[1-8]|c)(?:\.[0-9]{1,3}){1,4}")
SECTION = re.compile(r"[1-8]|c")
TARGET = re.compile(r"(?:host|workload):[a-z0-9][a-z0-9._-]{0,63}")
RESULTS = {"PASS", "WARN", "INFO", "NOTE"}


class BenchError(ValueError):
    pass


def target(value):
    if not isinstance(value, str) or not TARGET.fullmatch(value):
        raise ValueError("Docker Bench identity must be host:ID or workload:ID (nonsecret lowercase label)")
    return value


def expected(value):
    values = value.split(",")
    if len(values) > MAX_CHECKS or not all(CHECK.fullmatch(v) for v in values):
        raise ValueError("Docker Bench expected checks must be comma-separated check IDs")
    return tuple(sorted(set(values)))


def settings(paths, identity, checks, age, root):
    if not paths:
        if identity or checks or age != 30:
            raise ValueError("Docker Bench options require --docker-bench")
        return None
    if len(paths) > 16:
        raise ValueError("at most 16 Docker Bench reports are supported")
    identity = target(identity)
    if type(age) is not int or not 1 <= age <= 365:
        raise ValueError("Docker Bench maximum age must be 1–365 days")
    # Refuse evidence inside the checkout before repository scanning can read it.
    for path in paths:
        if network_path(os.fspath(path)):
            raise ValueError("Docker Bench report must be a local path")
        try:
            if path.resolve().is_relative_to(root.resolve()):
                raise ValueError("Docker Bench report must be outside the scanned checkout")
        except (OSError, RuntimeError):
            raise ValueError("Docker Bench report path could not be resolved") from None
    return (paths, identity, tuple(checks or ()), age)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BenchError("runtime_bench_malformed")
        result[key] = value
    return result


def _constant(_):
    raise BenchError("runtime_bench_malformed")


def read(path):
    try:
        # lstat + nonblocking open; reject devices, FIFOs, symlink files and replacement races.
        if network_path(os.fspath(path)):
            raise BenchError("runtime_bench_not_regular")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise BenchError("runtime_bench_not_regular")
        if info.st_size > LIMIT:
            raise BenchError("runtime_bench_size_limit")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or (info.st_dev, info.st_ino) != (opened.st_dev, opened.st_ino):
                raise BenchError("runtime_bench_not_regular")
            raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise BenchError("runtime_bench_size_limit")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    except BenchError:
        raise
    except OSError:
        raise BenchError("runtime_bench_unreadable") from None
    except (ValueError, RecursionError):
        raise BenchError("runtime_bench_malformed") from None


def parse(doc, identity, checks=(), max_age=30, *, now=None):
    now = int(time.time()) if now is None else now
    if not isinstance(doc, dict):
        raise BenchError("runtime_bench_malformed")
    if doc.get("dockerbenchsecurity") != VERSION:
        raise BenchError("runtime_bench_unsupported")
    start, end = doc.get("start"), doc.get("end")
    count, score = doc.get("checks"), doc.get("score")
    if (type(start) is not int or type(end) is not int or not 0 < start <= end <= 253402300799
            or type(count) is not int or not 0 <= count <= MAX_CHECKS
            or type(score) is not int or not -MAX_CHECKS <= score <= MAX_CHECKS):
        raise BenchError("runtime_bench_malformed")
    sections = doc.get("tests")
    if not isinstance(sections, list) or len(sections) > 9:
        raise BenchError("runtime_bench_malformed")
    seen, results = set(), {}
    for section in sections:
        if not isinstance(section, dict):
            raise BenchError("runtime_bench_malformed")
        sid, rows = section.get("id"), section.get("results")
        if (not isinstance(sid, str) or not SECTION.fullmatch(sid) or sid in seen
                or not isinstance(rows, list) or len(rows) > MAX_CHECKS):
            raise BenchError("runtime_bench_malformed")
        seen.add(sid)
        for row in rows:
            if not isinstance(row, dict):
                raise BenchError("runtime_bench_malformed")
            cid, result = row.get("id"), row.get("result")
            if (not isinstance(cid, str) or not CHECK.fullmatch(cid) or not cid.startswith(sid + ".")
                    or cid in results or not isinstance(result, str) or result not in RESULTS
                    or len(results) >= MAX_CHECKS):
                raise BenchError("runtime_bench_malformed")
            # Deliberately discard desc, details, items, remediation, score and all extra fields.
            results[cid] = result
    reasons = []
    if end > now + 300:
        reasons.append("runtime_bench_future")
    elif now - end > max_age * 86400:
        reasons.append("runtime_bench_stale")
    if not checks:
        reasons.append("runtime_bench_expected_checks_missing")
    elif not set(checks) <= results.keys():
        reasons.append("runtime_bench_missing_checks")
    if any(results.get(c) in {"INFO", "NOTE"} for c in checks):
        reasons.append("runtime_bench_manual_checks")
    return {"target": identity, "producer": PRODUCER, "version": VERSION, "start": start, "end": end,
            "status": "partial" if reasons else "complete", "expected": list(checks),
            "checks": [{"id": c, "result": results[c]} for c in sorted(results)], "reasons": sorted(reasons)}


def collect(config, local, *, now=None):
    paths, identity, checks, age = config
    records, reasons, findings = [], set(), {}
    for path in paths:
        try:
            record = parse(read(Path(path)), identity, checks, age, now=now)
        except BenchError as exc:
            reasons.add(str(exc))
            continue
        if record in records:
            continue
        records.append(record)
        reasons.update(record["reasons"])
        for check in record["checks"]:
            if check["result"] != "WARN":
                continue
            cid = check["id"]
            scope = "runtime" if cid.startswith(("4.", "5.")) else "host"
            fp = fingerprint([PRODUCER, VERSION, identity, cid])
            findings[fp] = {
                "rule": "DBS-" + cid, "severity": "medium", "message": "Docker Bench reported a warning; review the saved assessment privately.",
                "path": None, "line": None, "fingerprint": fp,
                "runtime_assessment": {"target": identity, "check": cid, "scope": scope, "version": VERSION},
            }
    if len(records) > 1:
        reasons.add("runtime_bench_multiple_assessments")
    local["runtime_assessments"] = records
    local["findings"].extend(findings.values())
    local["container_coverage"]["runtime-bench"] = {
        "status": "partial" if reasons else "complete", "targets": len(paths), "findings": len(findings),
        "reasons": sorted(reasons),
    }
    local["errors"].extend({"producer": PRODUCER, "reason": reason} for reason in sorted(reasons))


def comparable(base, head):
    """Only explicit, complete same-target and same-check-set assessments are comparable."""
    def record(report):
        records = report.get("runtime_assessments")
        if not isinstance(records, list) or len(records) != 1 or not isinstance(records[0], dict):
            return None
        row = records[0]
        if (row.get("status") != "complete" or row.get("producer") != PRODUCER or row.get("version") != VERSION
                or not isinstance(row.get("target"), str) or not TARGET.fullmatch(row["target"])
                or not isinstance(row.get("expected"), list) or not row["expected"]
                or not isinstance(row.get("checks"), list)):
            return None
        expected_ids = row["expected"]
        if not all(isinstance(c, str) and CHECK.fullmatch(c) for c in expected_ids):
            return None
        checked = {}
        for c in row["checks"]:
            if (not isinstance(c, dict) or not isinstance(c.get("id"), str) or not CHECK.fullmatch(c["id"])
                    or c["id"] in checked or c.get("result") not in ("PASS", "WARN", "INFO", "NOTE")):
                return None
            checked[c["id"]] = c["result"]
        if len(set(expected_ids)) != len(expected_ids) or not all(checked.get(c) in ("PASS", "WARN") for c in expected_ids):
            return None
        if row.get("reasons") != []:
            return None
        return row["target"], tuple(sorted(expected_ids)), tuple(sorted(checked))
    old, new = record(base), record(head)
    gate_errors = ({"reason": "image_baseline_unverified"}, {"reason": "rendered_compose_baseline_unverified"},
                   {"reason": "runtime_bench_baseline_unverified"})
    return (old is not None and old == new
            and not any(error not in gate_errors for error in base.get("errors", []))
            and not head.get("errors"))

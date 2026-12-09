"""Bounded, offline secret review of verified image content. Never retain matched values."""
import re
import tarfile

from .evidence import fingerprint

_MAX_FILE = 1024 * 1024
_MAX_BYTES = 128 * 1024 * 1024
_MAX_FINDINGS = 4096
_REGULAR = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE)
_SCOPES = ("filesystem", "configuration", "history", "deleted_layers")
_PATTERNS = {
    "private-key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    "github-token": re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{20,255})"),
    "aws-access-key": re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    "credential-assignment": re.compile(
        rb"(?i)(?<![A-Za-z0-9_])[A-Za-z0-9_]{0,40}(?:password|passwd|secret|token|api[_-]?key)"
        rb"['\"]?\s{0,8}[:=]\s{0,8}['\"]?[A-Za-z0-9_./+!@#$%&*=-]{8,128}"),
}
# Value-shaped detectors that are precise enough to mask source excerpts (Report Analysis).
# credential-assignment also matches ordinary code such as `password=form.password.data`.
TOKEN_PATTERNS = {name: _PATTERNS[name] for name in ("private-key", "github-token", "aws-access-key")}
_SAFE_SEGMENTS = frozenset({"app", "etc", "usr", "lib", "local", "opt", "var", "home", "root",
                            "config", "bin", "sbin", "tmp", "run", "data", "secrets", ".env",
                            "credentials", "credentials.json", "config.json", "settings.json",
                            "settings.yaml", "id_rsa", "id_ed25519", "password", "token"})


def detectors(raw):
    return [name for name, pattern in _PATTERNS.items() if pattern.search(raw)]


def normal(name):
    return "/".join(part for part in name.split("/") if part != ".")


def safe_path(name):
    # Unknown path components can themselves be credentials. Never retain them or hash them.
    parts = name.split("/")
    return "/".join(part if part in _SAFE_SEGMENTS else "[redacted]" for part in parts[:16])


def ancestors(name):
    parts = name.split("/")
    for index in range(1, len(parts)):
        yield "/".join(parts[:index])


class Observers:
    """Multiplex a bounded capture from the already-verified layer parser."""
    def __init__(self, *observers):
        self.items = tuple(observer for observer in observers if observer is not None)

    def configure(self, config):
        for observer in self.items:
            if hasattr(observer, "configure"):
                observer.configure(config)

    def start_layer(self, index):
        for observer in self.items:
            observer.start_layer(index)

    def capture(self, name, kind, size):
        return any(observer.capture(name, kind, size) for observer in self.items)

    def member(self, name, kind, link, size, data):
        for observer in self.items:
            observer.member(name, kind, link, size, data if observer.capture(name, kind, size) else None)

    def end_layer(self):
        for observer in self.items:
            observer.end_layer()


class SecretProbe:
    def __init__(self):
        self.records = []
        self.active = {}
        self.remaining = _MAX_BYTES
        self.reasons = {scope: set() for scope in _SCOPES}

    def gap(self, reason):
        self.reasons["filesystem"].add(reason)
        self.reasons["deleted_layers"].add(reason)

    def add(self, meta, scope):
        if len(self.records) >= _MAX_FINDINGS:
            self.reasons[scope].add("image_secret_finding_limit")
            if scope in ("filesystem", "deleted_layers"):
                self.gap("image_secret_finding_limit")
            return None
        self.records.append(meta)
        return meta

    def metadata_detectors(self, value):
        # The complete verified configuration JSON is already bounded by the archive reader.
        # Serialize only in memory. Individual strings/assignments also handle ENV and JSON keys.
        found, pending = set(), [value]
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                found.update(detectors(item.encode("utf-8", "surrogatepass")))
            elif isinstance(item, dict):
                for key, val in item.items():
                    found.update(detectors(key.encode("utf-8", "surrogatepass")))
                    if isinstance(val, str):
                        found.update(detectors((key + "=" + val).encode("utf-8", "surrogatepass")))
                    pending.append(val)
            elif isinstance(item, list):
                pending.extend(item)
        return sorted(found)

    def configure(self, config):
        value = config.get("config")
        if not isinstance(value, dict):
            self.reasons["configuration"].add("image_secret_configuration_unknown")
        else:
            for detector in self.metadata_detectors(value):
                self.add({"source": "configuration", "detector": detector}, "configuration")
        if "container_config" in config:
            legacy = config["container_config"]
            if not isinstance(legacy, dict):
                self.reasons["configuration"].add("image_secret_configuration_unknown")
            else:
                existing = {r["detector"] for r in self.records if r["source"] == "configuration"}
                for detector in self.metadata_detectors(legacy):
                    if detector not in existing:
                        self.add({"source": "configuration", "detector": detector}, "configuration")
        history = config.get("history")
        if not isinstance(history, list) or len(history) > 4096 or not all(isinstance(row, dict) for row in history):
            self.reasons["history"].add("image_secret_history_unknown")
            return
        for index, row in enumerate(history):
            for detector in self.metadata_detectors(row):
                self.add({"source": "history", "detector": detector, "history_index": index}, "history")

    def start_layer(self, index):
        self.layer, self.member_index = index, 0
        self.changes, self.retired = {}, {}
        # Index only live secret-bearing paths, never the entire filesystem.
        self.descendants = {}
        for path in self.active:
            for parent in ancestors(path):
                self.descendants.setdefault(parent, set()).add(path)

    def capture(self, name, kind, size):
        return kind in _REGULAR and 0 <= size <= _MAX_FILE and size <= self.remaining

    def retire(self, path, source, descendants=False):
        def mark(name):
            # Whiteouts remove lower-layer entries even if the same layer adds a replacement.
            if source == "deleted" or self.retired.get(name) != "deleted":
                self.retired[name] = source
        if path in self.active:
            mark(path)
        if descendants:
            for child in self.descendants.get(path, ()):
                mark(child)

    def member(self, name, kind, link, size, data):
        self.member_index += 1
        path = normal(name)
        if path != name and name != ".":
            self.gap("image_secret_path_alias")
        parent, _, base = path.rpartition("/")
        if base.startswith(".wh."):
            if base == ".wh..wh..opq":
                for old in self.active:
                    if not parent or old.startswith(parent + "/"):
                        self.retired[old] = "deleted"
            else:
                self.retire((parent + "/" if parent else "") + base[4:], "deleted", True)
            # Whiteout records have no payload; an unusual nonempty marker is not a clean verdict.
            if size:
                self.gap("image_secret_whiteout_invalid")
            return
        if not path:
            return
        self.retire(path, "overwritten", kind != tarfile.DIRTYPE)
        for ancestor in ancestors(path):
            self.retire(ancestor, "overwritten")
        found = []
        if kind in _REGULAR:
            if data is None:
                self.gap("image_secret_content_limit")
            else:
                self.remaining -= len(data)
                found = detectors(data)
        elif kind == tarfile.LNKTYPE:
            # The verified parser permits only earlier same-layer file targets.
            # Propagate detector IDs rather than copying or hashing any secret material.
            target = normal(link.lstrip("/"))
            found = [record["detector"] for record in self.changes.get(target, [])]
        if path in self.changes:
            self.gap("image_secret_path_alias")
            for old in self.changes[path]:
                old["source"] = "overwritten"
            del self.changes[path]
        for detector in sorted(set(found)):
            row = self.add({"source": "filesystem", "detector": detector, "layer": self.layer,
                            "member": self.member_index, "safe_path": safe_path(path)}, "filesystem")
            if row:
                self.changes.setdefault(path, []).append(row)

    def end_layer(self):
        for path, source in self.retired.items():
            for record in self.active.pop(path, []):
                record["source"] = source
        self.active.update(self.changes)
        self.changes.clear()
        self.retired.clear()
        self.descendants.clear()

    def finish(self, image):
        if not image.platform.startswith("linux/"):
            self.gap("image_secret_platform_unknown")
        coverage = {}
        for scope, reasons in self.reasons.items():
            unknown = ("image_secret_configuration_unknown" in reasons or "image_secret_history_unknown" in reasons
                       or "image_secret_platform_unknown" in reasons)
            coverage[scope] = {"status": "unknown" if unknown else "partial" if reasons else "complete",
                               "reasons": sorted(reasons)}
        findings = []
        for record in self.records:
            # Only immutable image identity and evidence coordinates, never matched text or its hash.
            rule = "CRAB-IMGSEC-" + record["detector"]
            findings.append({"rule": rule, "severity": "high", "image_digest": image.digest,
                             "path": None, "line": None, "image_secret": dict(record),
                             "message": "Possible credential in image content. Inspect privately and rotate if confirmed.",
                             "fingerprint": fingerprint(["crab", rule, image.digest, record["source"],
                                 record.get("layer"), record.get("member"), record.get("history_index")])})
        return coverage, findings


def unavailable(reason):
    return {scope: {"status": "unknown", "reasons": [reason]} for scope in _SCOPES}


def complete_coverage(row):
    """Require affirmative evidence for every scope, including on saved reports."""
    if (not isinstance(row, dict) or row.get("secrets") != "complete"
            or "error" in row or not isinstance(row.get("image_digest"), str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", row["image_digest"])):
        return False
    coverage = row.get("secret_coverage")
    return (isinstance(coverage, dict) and set(coverage) == set(_SCOPES)
            and all(isinstance(scope, dict) and scope == {"status": "complete", "reasons": []}
                    for scope in coverage.values()))

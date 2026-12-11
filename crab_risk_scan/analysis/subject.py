"""Identity of the analysed report, and whether current source may stand as evidence for a finding.

Report fields are untrusted. A finding is submitted only when the fingerprint stored in the report
can be recomputed from the flagged lines of the checkout as it is now.
"""
import hashlib
import json
import os
from pathlib import PurePosixPath

from .. import dockerfile_build
from ..evidence import SourceLines, credential, fingerprint, relative_path

# Findings whose fingerprint is not derived from flagged source lines.
NOT_SOURCE = ("package", "image_digest", "image_secret", "image_reference", "rendered_compose", "runtime_assessment")
SOURCE_REASONS = {"changed": "source_changed", "missing": "source_missing", "not_verifiable": "source_not_verifiable",
                  "no_location": "no_source_location"}
SCOPE_REASONS = ("unsupported_category", "credential_finding")
EVIDENCE_REASONS = ("revision_unknown", "stale_report", *SOURCE_REASONS.values(), "payload_limit")
# Version control metadata, which no engine inventory or built-in walk scans (engines.EXCLUDE, pipeline.EXCLUDE).
UNSCANNED_DIRS = frozenset({".git", ".hg", ".svn"})
MAX_PATH = 4096


def canonical_digest(obj):
    """SHA-256 of the canonical JSON form (as server.service.report_digest)."""
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def finding_ref(hit):
    """The original identity of a finding, as analysis-v1 records it."""
    ref = {key: hit.get(key) for key in ("fingerprint", "producer", "rule", "path", "line")}
    if hit.get("end_line") is not None:
        ref["end_line"] = hit["end_line"]
    return ref


def findings_digest(report):
    """Bind an analysis to the findings and snapshot of one report.

    Suppression, exceptions and ownership are left out, so re-evaluating the same scan still binds.
    """
    rows = sorted(json.dumps([hit["fingerprint"], hit["producer"], hit["rule"], hit.get("path"), hit.get("line"),
                              hit.get("end_line")]) for hit in report["findings"])
    return canonical_digest({"target": report["target"], "revision": report.get("revision"),
                             "findings": [json.loads(row) for row in rows]})


def local_path(value):
    """A report path that names a file in the checkout, or None. Lexical only; never opened here.

    The path must already be in the form the analysis-v1 location schema accepts: forward slashes,
    no dot segments and valid UTF-8 (a file name decoded with surrogateescape is refused).
    """
    try:
        if not isinstance(value, str) or len(value) > MAX_PATH or relative_path(value) != value:
            return None
        value.encode("utf-8")
    except (ValueError, UnicodeEncodeError):
        return None
    return value


def excerpt_path(value, hidden=True):
    """local_path outside version control metadata; hidden=False also refuses any dot-prefixed component."""
    path = local_path(value)
    if path is None:
        return None
    parts = PurePosixPath(path).parts
    # Case-insensitive file systems open `.GIT`, and Windows drops trailing dots and spaces (`.git.`).
    if any(part.casefold().rstrip(". ") in UNSCANNED_DIRS or (not hidden and part.startswith("."))
           for part in parts):
        return None
    return path


class CheckoutLines(SourceLines):
    """SourceLines for report-supplied paths.

    Refuses a path that reaches its file through a symlink or junction, through another spelling of a
    directory (case, short name) or through version control metadata: no scanner walk follows those,
    so no genuine finding names such a path. A symlink loop, which Python < 3.13 raises as
    RuntimeError, reads as missing.
    """

    def __init__(self, root):
        super().__init__(root)
        self._vcs = None

    def _vcs_dirs(self):
        if self._vcs is None:
            self._vcs = []
            for name in UNSCANNED_DIRS:
                try:
                    info = os.stat(self.root / name)
                except (OSError, ValueError):
                    continue
                self._vcs.append((info.st_dev, info.st_ino))
        return self._vcs

    def read(self, path):
        if self.root is None or excerpt_path(path) is None:
            return None
        try:
            parts = PurePosixPath(path).parts
            file = self.root.joinpath(*parts)
            if os.path.realpath(file) != str(file):
                return None
            vcs = self._vcs_dirs()
            for parent in list(file.parents)[:len(parts) - 1]:
                info = os.stat(parent)
                if (info.st_dev, info.st_ino) in vcs:
                    return None
            return super().read(path)
        except (OSError, ValueError, RuntimeError):
            return None


class Peers:
    """Occurrence fingerprints of one report, computed once per (producer, rule, path, span hash, identity).

    assign_fingerprints numbers the findings that share producer, rule, path and span hash, so the
    occurrence index is bounded by the peers whose span hashes the same today. A finding whose identical
    earlier peer has since changed may therefore read as changed: inconclusive, never submitted.
    """

    def __init__(self, findings, sources):
        self.sources, self.groups, self.counts, self.tables = sources, {}, {}, {}
        for other in findings:
            self.groups.setdefault((other.get("producer"), other.get("rule"), other.get("path")), []).append(other)

    def count(self, anchor, digest):
        if anchor not in self.counts:
            counts = self.counts[anchor] = {}
            for other in self.groups.get(anchor, ()):
                line = other.get("line")
                end = other.get("end_line") or line
                key = self.sources.content_hash(anchor[2], line, end) if isinstance(line, int) else None
                counts[key] = counts.get(key, 0) + 1
        return self.counts[anchor].get(digest, 0)

    def match(self, anchor, digest, identity, value):
        key = (anchor, digest, identity)
        if key not in self.tables:
            self.tables[key] = {fingerprint([*anchor, digest, occurrence, identity])
                                for occurrence in range(max(self.count(anchor, digest), 1))}
        return value in self.tables[key]


def source_check(hit, sources, findings, peers=None):
    """fingerprint_verified, not_verifiable, changed, missing or no_location.

    `sources` is a CheckoutLines of the checkout; `findings` are all findings of the report, which bound
    the occurrence index assign_fingerprints may have used. Pass one Peers of the report when checking
    many findings, so the occurrence tables are built once. Only hashes are compared.
    """
    path, start = hit.get("path"), hit.get("line")
    if path is None or start is None:
        return "no_location"
    if credential(hit) or hit.get("category") == "sca" or any(key in hit for key in NOT_SOURCE):
        # Credential fingerprints are keyed HMACs; the others identify packages or images.
        return "not_verifiable"
    build = dockerfile_build.identity(hit["dockerfile_build"]) if "dockerfile_build" in hit else None
    if "dockerfile_build" in hit and build is None:
        return "not_verifiable"  # The hashed declaration name is not in the report.
    if excerpt_path(path) is None:
        return "missing"
    if sources.lines(path) is None:
        return "missing"
    # None for a span outside the file: the scan hashed such a span as None too, so only a None-digest
    # fingerprint can match it, and then the lines were never readable (not_verifiable), not changed.
    digest = sources.content_hash(path, start, hit.get("end_line") or start)
    peers = peers or Peers(findings, sources)
    anchor = (hit["producer"], hit["rule"], path)
    identities = [None] + ([hit["resource"]] if isinstance(hit.get("resource"), str) else []) + (
        [build] if build is not None else [])
    # The two hash inputs differ in the digest field, so one fingerprint cannot match both checks.
    if digest is not None and any(peers.match(anchor, digest, identity, hit["fingerprint"]) for identity in identities):
        return "fingerprint_verified"
    if any(peers.match(anchor, None, identity, hit["fingerprint"]) for identity in identities):
        return "not_verifiable"  # the scan could not read these lines either
    return "changed"


def decide(scope_reason, revision_check, accept_unknown, source_state):
    """None when a finding may be submitted, else the (verdict, reason) of its not_submitted result.

    Scope reasons carry no verdict. Every evidence reason is inconclusive, never a false positive.
    """
    if scope_reason:
        return None, scope_reason
    if revision_check == "mismatch":
        return "inconclusive", "stale_report"
    if revision_check == "unknown" and not accept_unknown:
        return "inconclusive", "revision_unknown"
    if source_state != "fingerprint_verified":
        return "inconclusive", SOURCE_REASONS[source_state]
    return None


def not_submitted(hit, verdict, reason, source_state):
    return {"finding": finding_ref(hit), "status": "not_submitted", "verdict": verdict, "reason": reason,
            "evidence": {"source_check": source_state, "excerpts": []}}

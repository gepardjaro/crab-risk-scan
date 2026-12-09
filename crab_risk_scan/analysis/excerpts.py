"""Finding selection and bounded source excerpts for Report Analysis.

Excerpt text leaves this module only after redact.redact_lines, and only into the payload the operator
previews and consents to. Never print, log or raise it; summaries carry locations and detector names.
"""
from dataclasses import dataclass

from ..evidence import LEVELS, credential
from . import redact
from .references import callers, family
from .subject import CheckoutLines, excerpt_path

CONTEXT = 20
NEAR = 5
MAX_FINDINGS = 25
MAX_LINES = 200
MAX_FINDING_BYTES = 16 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024


@dataclass
class Selection:
    items: list  # (finding, scope reason or None) in report order, before the max_findings cap
    total: int
    include_suppressed: bool
    max_findings: int
    severities: list | None

    def summary(self):
        return {"total": self.total, "selected": len(self.items), "include_suppressed": self.include_suppressed,
                "max_findings": self.max_findings, "severities": self.severities}


def scope_reason(hit):
    """Why a finding is out of scope for model review, or None.

    Credential findings are never sent: their flagged lines are the secret. Dependency reachability
    needs call-graph evidence that the payload does not carry.
    """
    if credential(hit):
        return "credential_finding"
    if hit.get("category") == "sca":
        return "unsupported_category"
    return None


def select(report, fingerprints=(), severities=None, include_suppressed=False, max_findings=MAX_FINDINGS):
    """Findings to analyse, in report order. Filters combine; findings left out stay unreviewed.

    `max_findings` caps the findings plan.prepare() submits: only findings that pass the revision,
    source and payload checks count, and in-scope findings past the cap stay unreviewed.
    """
    findings = report["findings"]
    wanted = set(fingerprints)
    if wanted - {hit["fingerprint"] for hit in findings}:
        raise ValueError("unknown finding")
    levels = [level for level in LEVELS if level in set(severities)] if severities else None
    items = []
    for hit in findings:
        if (wanted and hit["fingerprint"] not in wanted) or (levels and hit["severity"] not in levels):
            continue
        if hit.get("suppressed") and not include_suppressed:
            continue
        items.append((hit, scope_reason(hit)))
    return Selection(items, len(findings), include_suppressed, max_findings, levels)


def credential_spans(report):
    """{path: [(start, end)]} of every credential finding, suppressed or not; end None is the whole rest."""
    spans = {}
    for hit in report["findings"]:
        if credential(hit) and isinstance(hit.get("path"), str):
            start = hit.get("line")
            span = (start, hit.get("end_line") or start) if start else (1, None)
            spans.setdefault(hit["path"], []).append(span)
    return spans


def public(excerpt):
    """An excerpt as analysis-v1 and the preview summary record it: location and redactions, no text."""
    return {key: value for key, value in excerpt.items() if key != "text"}


class ExcerptReader:
    """Redacted line ranges around findings, with per-finding and per-payload caps."""

    def __init__(self, root, report, sources=None, budget=MAX_PAYLOAD_BYTES):
        self.sources = sources or CheckoutLines(root)
        self.symbols = {}  # per path: Python definitions for the caller lookup, parsed once
        self.remaining = budget
        self.cache = {}
        self.blocks = {}
        self.ids = {}
        # Keyed by file identity, so a symlinked, hard-linked or case-folded spelling is masked too.
        self.spans = {}
        for path, spans in credential_spans(report).items():
            self.spans.setdefault(self._identity(path), []).extend(spans)

    def _identity(self, path):
        """(st_dev, st_ino) of the file a report path names in the checkout, else the path itself."""
        if path not in self.ids:
            self.ids[path] = ("path", path)
            root = self.sources.root
            if root is not None and excerpt_path(path):
                try:
                    info = (root / path).stat()
                    self.ids[path] = ("file", info.st_dev, info.st_ino)
                except (OSError, ValueError):
                    pass
        return self.ids[path]

    def line(self, path, number):
        """(redacted text, detectors) of one line."""
        key = (path, number)
        if key not in self.cache:
            lines = self.sources.lines(path)
            if path not in self.blocks:
                self.blocks[path] = redact.private_key_blocks(lines)
            inside = any(begin < number and (end is None or number <= end) for begin, end in self.blocks[path])
            spans = {path: self.spans.get(self._identity(path), ())}
            text, records = redact.redact_lines([lines[number - 1]], path, spans, first_line=number,
                                                in_private_key=inside)
            self.cache[key] = (text[0], [row["detector"] for row in records])
        return self.cache[key]

    def _ranges(self, hit, with_callers):
        """Candidate ranges by priority; each entry lists radii to try, widest first."""
        start = hit["line"]
        end = hit.get("end_line") or start
        yield hit["path"], start, end, "finding", (0,)
        yield hit["path"], start, end, "context", (CONTEXT, NEAR)
        steps = hit.get("data_flow") or []
        group = family(hit["path"])
        for index, step in enumerate(steps):
            role = "source" if index == 0 else "sink" if index == len(steps) - 1 else "flow"
            # Steps come from the untrusted report: besides the finding's own file, keep only non-hidden
            # files of its language family, so a step cannot name .git/config, .env or another config file.
            if step["path"] != hit["path"] and (group is None or family(step["path"]) != group
                                                or excerpt_path(step["path"], hidden=False) is None):
                continue
            yield step["path"], step["line"], step["line"], role, (NEAR, 0)
        if with_callers:
            for path, line in callers(self.sources, hit["path"], start, self.symbols):
                yield path, line, line, "caller", (NEAR,)

    def read(self, hit, integrity, with_callers=True):
        """Excerpts for a fingerprint-verified finding, or None when its flagged span does not fit.

        `integrity` labels lines outside the flagged span ("revision" or "none").
        """
        chosen, cost = {}, 0
        for path, start, end, role, radii in self._ranges(hit, with_callers):
            lines = self.sources.lines(path) if excerpt_path(path) else None
            if lines is None:
                if role == "finding":
                    return None
                continue
            # A final newline leaves an empty last element; it is not a line of the file.
            limit = len(lines) if role == "finding" or lines[-1] else len(lines) - 1
            for radius in radii:
                numbers = [n for n in range(max(start - radius, 1), min(end + radius, limit) + 1)
                           if (path, n) not in chosen]
                if (role == "finding" and not numbers) or any(len(lines[n - 1]) > MAX_FINDING_BYTES for n in numbers):
                    continue  # never redact (or send) a line that cannot fit anyway
                extra = sum(len(self.line(path, n)[0].encode("utf-8")) + 1 for n in numbers)
                if (len(chosen) + len(numbers) <= MAX_LINES and cost + extra <= MAX_FINDING_BYTES
                        and cost + extra <= self.remaining):
                    chosen.update(((path, n), role) for n in numbers)
                    cost += extra
                    break
            else:
                if role == "finding":
                    return None
        self.remaining -= cost
        return self._segments(hit["path"], chosen, integrity)

    def _segments(self, finding_path, chosen, integrity):
        excerpts = []
        for (path, number), role in sorted(chosen.items(), key=lambda item: (item[0][0] != finding_path, item[0])):
            text, detectors = self.line(path, number)
            last = excerpts[-1] if excerpts else None
            if not last or last["path"] != path or last["role"] != role or last["end_line"] != number - 1:
                last = {"path": path, "start_line": number, "end_line": number, "role": role,
                        "integrity": "fingerprint" if role == "finding" else integrity, "redactions": [], "text": []}
                excerpts.append(last)
            last["end_line"] = number
            last["text"].append(text)
            last["redactions"].extend({"line": number, "detector": name} for name in detectors)
        return excerpts

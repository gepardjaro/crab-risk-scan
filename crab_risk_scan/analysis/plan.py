"""Decide, per selected finding, what a provider would receive. Nothing here opens a connection.

prepare() gates every finding on the revision check and a fresh fingerprint recheck, pre-decides the
not_submitted results and builds the evidence of the rest, up to the selection's max_findings requests.
payload_sha256 is the digest the operator consents to: it covers the provider identity and request settings,
the prompt version, the instructions, the fields sent and every request, so a change to any of them needs a
new consent.
"""
from dataclasses import dataclass, field
import hashlib

from . import checkout, prompt
from .excerpts import ExcerptReader, public
from .ruletext import rule_reference
from .subject import (CheckoutLines, Peers, canonical_digest, decide, finding_ref, findings_digest,
                      not_submitted, source_check)


@dataclass
class Plan:
    subject: dict
    provider: dict
    selection: dict
    items: list  # per selected finding, report order: {"finding", "result"} or {"finding", "request", "evidence"}
    payload_sha256: str
    over_limit: list = field(default_factory=list)  # refs of submittable findings left unreviewed by max_findings
    settings: dict = field(default_factory=dict)  # provider.settings(), bound into payload_sha256 when present

    @property
    def submitted(self):
        return [item for item in self.items if "request" in item]

    @property
    def results(self):
        """The pre-decided not_submitted results."""
        return [item["result"] for item in self.items if "result" in item]

    def payload(self):
        """The full preview document. Each request shows the system text and the evidence object exactly as
        a provider would receive them; only the per-request nonce delimiters around the evidence are added
        at run time. `finding` and `source_check` are local bookkeeping and are not sent."""
        document = {"preview_version": 1, "prompt_version": prompt.PROMPT_VERSION, "provider": self.provider}
        if self.settings:
            document["provider_settings"] = self.settings
        return {**document, "subject": self.subject, "selection": self.selection, "fields": list(prompt.FIELDS),
                "payload_sha256": self.payload_sha256,
                "requests": [{"finding": item["finding"], **item["evidence"],
                              "system": prompt.system(item["request"]["rule_reference"]),
                              "evidence": item["request"]["evidence"]} for item in self.submitted],
                "not_submitted": self.results}


def bind(report, root, asserted=None, accept_unknown=False):
    """The analysis-v1 subject. Raises checkout.RevisionConflict."""
    head = checkout.read_head(root)
    state = checkout.revision_check(report.get("revision"), head, asserted)
    return {"target": report["target"], "report_revision": report.get("revision"), "checkout_revision": head,
            "asserted_revision": asserted, "revision_check": state,
            "unknown_revision_accepted": bool(accept_unknown) and state == "unknown",
            "report_sha256": canonical_digest(report), "findings_sha256": findings_digest(report)}


def digest(provider, requests, settings=None):
    """payload_sha256: provider.describe(), the provider's request settings when it has any, prompt version,
    instructions, FIELDS and the requests in order."""
    document = {"provider": provider, "prompt_version": prompt.PROMPT_VERSION,
                "instructions_sha256": hashlib.sha256(prompt.INSTRUCTIONS.encode("utf-8")).hexdigest(),
                "fields": list(prompt.FIELDS), "requests": requests}
    if settings:
        document["provider_settings"] = settings
    return canonical_digest(document)


def prepare(report, root, subject, provider, selection, *, sources=None):
    """A Plan for the selected findings (an excerpts.Selection) of `report` against checkout `root`."""
    sources = sources or CheckoutLines(root)
    peers = Peers(report["findings"], sources)
    reader = ExcerptReader(root, report, sources)
    integrity = checkout.context_integrity(subject["revision_check"])
    accept = subject["unknown_revision_accepted"]
    described = provider.describe()
    items, over_limit, sent = [], [], 0
    for hit, scope in selection.items:
        ref = finding_ref(hit)
        state = source_check(hit, sources, report["findings"], peers)
        decision = decide(scope, subject["revision_check"], accept, state)
        if decision is not None:
            items.append({"finding": ref, "result": not_submitted(hit, *decision, state)})
            continue
        if sent >= selection.max_findings:
            # Left out unreviewed, without spending the excerpt budget or the caller walk.
            over_limit.append(ref)
            continue
        shown = reader.read(hit, integrity)
        if shown is None:
            items.append({"finding": ref, "result": not_submitted(hit, "inconclusive", "payload_limit", state)})
            continue
        request = prompt.build_request(prompt.finding_view(hit), rule_reference(hit["producer"], hit["rule"]), shown)
        items.append({"finding": ref, "request": request,
                      "evidence": {"source_check": state, "excerpts": [public(row) for row in shown]}})
        sent += 1
    requests = [{"finding": item["finding"], **item["request"]} for item in items if "request" in item]
    # `selected` counts the findings that have a request or a result, as analysis-v1 records them.
    chosen = {**selection.summary(), "selected": len(items)}
    settings = provider.settings()
    return Plan(subject, described, chosen, items, digest(described, requests, settings), over_limit, settings)

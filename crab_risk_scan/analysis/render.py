"""`analysis show`: overlay an analysis-v1 document on the report it is bound to, as JSON or Markdown.

Both inputs are untrusted. The caller validates them against their schemas; this module refuses an
analysis whose binding (findings digest, target and report revision) or finding identities do not match
the report, or that records a model result for a finding run never submits (credential or dependency).
The report is never re-rendered or re-evaluated: findings keep their order, severity and suppression, and
model output is only shown next to them, labelled as model-assessed. Model text is stripped of control and
invisible format characters and value-redacted again, because the analysis file may have been edited.
"""
import json
import re

from .excerpts import scope_reason
from .redact import redact_text
from .run import CONTROL, INVISIBLE
from .subject import findings_digest, finding_ref

OUTCOMES = ("true_positive", "false_positive", "inconclusive", "not_submitted", "failed", "skipped", "unreviewed")
LABELS = {"true_positive": "model-assessed true positive", "false_positive": "model-assessed false positive",
          "inconclusive": "model-assessed inconclusive", "not_submitted": "inconclusive, not submitted",
          "failed": "analysis failed", "skipped": "not submitted (out of scope)", "unreviewed": "unreviewed"}
ADVISORY = "Machine-generated, advisory; does not change severity, exceptions or the policy."
REPLAY = "Replay provider: test data, not a model assessment."
HIDDEN = "Hidden as model-assessed false positive: {count}; run without --hide-model-false-positives to restore."
LISTS = (("prerequisites", "Prerequisites"), ("mitigations", "Mitigations"), ("assumptions", "Assumptions"))
# GFM turns bare scheme:// and www. text into links, also after a delimiter such as '_' or '*'; a backslash
# before ':' or the '.' of every www. keeps it plain text.
AUTOLINK = re.compile(r"(?i)(?<=[a-z0-9])://|www\.")


class BindingError(ValueError):
    """The analysis does not belong to the report. Messages are fixed text."""


def _key(ref):
    return json.dumps([ref.get(name) for name in ("fingerprint", "producer", "rule", "path", "line", "end_line")])


def bind(report, analysis):
    """{finding key: result} after checking that `analysis` was made from `report`. Raises BindingError."""
    subject = analysis["subject"]
    if (subject["findings_sha256"] != findings_digest(report) or subject["target"] != report["target"]
            or subject["report_revision"] != report.get("revision")):
        raise BindingError("the analysis does not belong to this report: findings, target or revision differ")
    known = {_key(finding_ref(hit)): hit for hit in report["findings"]}
    results = {}
    for row in analysis["results"]:
        key = _key(row["finding"])
        if key not in known:
            raise BindingError("the analysis names a finding that is not in the report")
        # run never submits a credential or dependency finding, so no model result can exist for one.
        if row["status"] != "not_submitted" and scope_reason(known[key]):
            raise BindingError("the analysis records a model result for a finding that is never submitted")
        if key in results:
            raise BindingError("the analysis lists a finding more than once")
        results[key] = row
    return results


def outcome(row):
    """One of OUTCOMES for an analysis-v1 result, or unreviewed for None.

    Only an analyzed result is model-assessed. A not_submitted result is not_submitted when it was in scope
    but not sent (verdict inconclusive), and skipped when it was out of scope.
    """
    if row is None:
        return "unreviewed"
    if row["status"] == "analyzed":
        return row["verdict"]
    if row["status"] == "failed":
        return "failed"
    return "not_submitted" if row["verdict"] == "inconclusive" else "skipped"


def _text(value):
    return redact_text(INVISIBLE.sub("", CONTROL.sub("", value)))


def overlay(row):
    """The `analysis` object shown next to a finding: outcome and label, then the cleaned model output."""
    state = outcome(row)
    shown = {"outcome": state, "label": LABELS[state], "status": row and row["status"],
             "verdict": row and row["verdict"], "reason": row and row.get("reason")}
    if row is None:
        return shown
    if "reasoning" in row:
        shown["reasoning"] = _text(row["reasoning"])
    if "citations" in row:
        shown["citations"] = row["citations"]
    if "assessment" in row:
        assessment = row["assessment"]
        shown["assessment"] = {"vulnerable_in_context": assessment["vulnerable_in_context"],
                               **{key: [_text(item) for item in assessment[key]] for key, _ in LISTS},
                               "remediation": _text(assessment["remediation"])}
    return shown


def view(report, analysis, hide_false_positives=False):
    """The JSON document of `analysis show`. Raises BindingError."""
    results = bind(report, analysis)
    counts = dict.fromkeys(OUTCOMES, 0)
    findings, hidden = [], 0
    for hit in report["findings"]:
        shown = overlay(results.get(_key(finding_ref(hit))))
        counts[shown["outcome"]] += 1
        if hide_false_positives and shown["status"] == "analyzed" and shown["verdict"] == "false_positive":
            hidden += 1
            continue
        findings.append({**hit, "analysis": shown})
    notices = [ADVISORY]
    if analysis["provider"]["kind"] == "replay":
        notices.append(REPLAY)
    if hide_false_positives:
        notices.append(HIDDEN.format(count=hidden))
    subject = analysis["subject"]
    return {"show_version": 1, "notices": notices, "target": report["target"], "revision": report.get("revision"),
            "revision_check": subject["revision_check"],
            "unknown_revision_accepted": subject["unknown_revision_accepted"], "provider": analysis["provider"],
            "created_at": analysis["created_at"], "payload_sha256": analysis["payload_sha256"],
            "hide_model_false_positives": bool(hide_false_positives), "counts": counts, "hidden": hidden,
            "findings": findings}


def markdown(document):
    """Markdown for a view(). Every report and model value passes through esc below.

    esc wraps reports.markdown.esc: it also removes C1 controls and bidirectional or invisible format
    characters, and breaks bare URLs so that neither the report nor the model can add a link.
    """
    from ..reports.markdown import esc as _esc, table

    def esc(value):
        if value is None:
            return ""
        text = _esc(INVISIBLE.sub("", str(value)))
        return AUTOLINK.sub(lambda match: "\\://" if match.group(0) == "://" else match.group(0)[:-1] + "\\.", text)

    provider = document["provider"]
    lines = ["# Report Analysis", ""]
    lines += [f"> {esc(notice)}" for notice in document["notices"]] + [""]
    lines += table(["Field", "Value"], [
        ["Target", esc(document["target"])],
        ["Report revision", esc(document["revision"] or "not recorded")],
        ["Revision check", esc(document["revision_check"]
                               + (", unknown revision accepted" if document["unknown_revision_accepted"] else ""))],
        ["Provider", esc(f"{provider['name']} ({provider['kind']}), model {provider['model']}, "
                         f"billing {provider['billing']}")],
        ["Provider origin", esc(provider["origin"] or "none")],
        ["Created", esc(document["created_at"])],
        ["Payload digest", esc(document["payload_sha256"])]])
    lines += ["## Outcomes", ""]
    lines += table(["Outcome", "Findings"], [[esc(LABELS[name]), str(document["counts"][name])] for name in OUTCOMES]
                   + [["hidden in this view", str(document["hidden"])]])
    lines += ["## Findings", ""]
    rows = []
    for hit in document["findings"]:
        shown = hit["analysis"]
        rows.append([esc(hit["severity"]), esc(hit["rule"]), esc(_location(hit)), "yes" if hit["suppressed"] else "no",
                     esc(shown["label"]), esc(shown["reason"] or "")])
    lines += table(["Severity", "Rule", "Location", "Suppressed", "Analysis", "Reason"], rows) if rows \
        else ["No findings in this view.", ""]
    details = [hit for hit in document["findings"] if hit["analysis"]["status"] == "analyzed"]
    if details:
        lines += ["## Model-assessed details", ""]
    for hit in details:
        shown = hit["analysis"]
        lines += [f"### {esc(hit['rule'])} at {esc(_location(hit))}", "",
                  f"- Fingerprint: {esc(hit['fingerprint'])}", f"- Analysis: {esc(shown['label'])}"]
        if shown["reason"]:
            lines.append(f"- Reason: {esc(shown['reason'])}")
        if shown.get("reasoning"):
            lines.append(f"- Reasoning: {esc(shown['reasoning'])}")
        for citation in shown.get("citations", []):
            lines.append(f"- Citation: {esc(_span(citation))} {esc(citation['role'])}, integrity "
                         f"{esc(citation['integrity'])}")
        assessment = shown.get("assessment")
        if assessment:
            lines.append(f"- Vulnerable in context: {esc(assessment['vulnerable_in_context'])}")
            for key, title in LISTS:
                for item in assessment[key]:
                    lines.append(f"- {title}: {esc(item)}")
            lines.append(f"- Remediation: {esc(assessment['remediation'])}")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def _location(hit):
    if not hit.get("path"):
        return "no location"
    if hit.get("line") is None:
        return hit["path"]
    end = hit.get("end_line")
    return f"{hit['path']}:{hit['line']}" + (f"-{end}" if end and end != hit["line"] else "")


def _span(citation):
    start, end = citation["start_line"], citation["end_line"]
    return f"{citation['path']}:{start}" + (f"-{end}" if end != start else "")

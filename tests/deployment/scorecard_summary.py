"""Write the OpenSSF Scorecard aggregate and every check to the GitHub Actions job summary.

Usage: scorecard_summary.py RESULTS.json

The Scorecard job publishes results.json beside its SARIF. A low score is informational and exits 0.
A missing file exits 1 unless publication was skipped, because Scorecard writes the JSON only when it
publishes. Unreadable JSON also exits 1.
"""
import json
import os
import re
import sys
from pathlib import Path

LEGEND = "`?` marks an inconclusive check. Scorecard leaves it out of the aggregate."
MARKDOWN = re.compile(r"([\\`*_\[\]<>|~])")


def cell(value):
    """One line of table text with Markdown delimiters escaped."""
    return MARKDOWN.sub(r"\\\1", " ".join(str(value).split()))


def render(data, *, workflow_sha="", published="", status=""):
    """Return the Markdown summary and the warnings for one Scorecard JSON result."""
    try:
        commit = data["repo"]["commit"]
        version = data["scorecard"]["version"]
        checks = sorted(data["checks"], key=lambda check: check["name"])
        rows = [(check["name"], int(check["score"]), check.get("reason", ""),
                 (check.get("documentation") or {}).get("url", "")) for check in checks]
        score = data["score"]
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"not a Scorecard JSON result ({exc.__class__.__name__}: {exc})") from None
    warnings = []
    if workflow_sha and commit != workflow_sha:
        warnings.append(f"Scorecard scanned {commit[:12]}, not the workflow commit {workflow_sha[:12]}. "
                        "The SARIF was not uploaded to code scanning, so no alert is filed under the wrong commit.")
    lines = [
        "## OpenSSF Scorecard",
        "",
        f"Aggregate score: **{score} / 10** for `{commit[:12]}` (Scorecard {cell(version)}, {cell(data.get('date', ''))}).",
        f"Published to api.scorecard.dev: {'yes' if published == 'true' else 'no'} (status: {cell(status or 'none')}).",
        "",
    ]
    for warning in warnings:
        lines += [f"> **Warning:** {warning}", ""]
    lines += ["| Check | Score | Reason |", "|---|---|---|"]
    for name, value, reason, url in rows:
        label = f"[{cell(name)}]({url})" if url.startswith("https://") and not re.search(r"[\s()]", url) else cell(name)
        lines.append(f"| {label} | {'?' if value < 0 else value} | {cell(reason)} |")
    lines += ["", LEGEND, ""]
    return "\n".join(lines), warnings


def main(argv=None, environ=None):
    environ = os.environ if environ is None else environ
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: scorecard_summary.py RESULTS.json", file=sys.stderr)
        return 2
    path = Path(args[0])
    status = environ.get("PUBLICATION_STATUS", "")
    if not path.is_file():
        if status == "skipped":
            text = ("## OpenSSF Scorecard\n\nPublication was skipped, so Scorecard wrote no JSON result. "
                    "Only the canonical repository publishes. Without the JSON the analyzed commit is unknown, so the "
                    "SARIF was not uploaded to code scanning. It is in the scorecard-results artifact.\n")
            warnings = []
        else:
            print(f"::error title=Scorecard::{path.name} is missing; the Scorecard analysis did not finish")
            return 1
    else:
        try:
            text, warnings = render(json.loads(path.read_text(encoding="utf-8")),
                                    workflow_sha=environ.get("GITHUB_SHA", ""),
                                    published=environ.get("RESULTS_PUBLISHED", ""), status=status)
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            print(f"::error title=Scorecard::cannot read {path.name}: {exc}")
            return 1
    for warning in warnings:
        print(f"::warning title=Scorecard::{warning}")
    summary = environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

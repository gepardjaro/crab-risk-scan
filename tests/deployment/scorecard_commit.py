"""Allow the Scorecard SARIF upload only for the commit the scan actually analyzed.

Usage: scorecard_commit.py RESULTS.json

Code scanning files an upload under the workflow commit (GITHUB_SHA). Scorecard scans the head of the
default branch when the scan starts, which differs from GITHUB_SHA if a push landed in between. The only
record of the analyzed commit is `repo.commit` in the results.json written beside the SARIF by the same
scan. The SARIF itself carries no repository commit: its `automationDetails.id` holds the commit of the
Scorecard tool.

Exit 0 and write `commit=SHA` to GITHUB_OUTPUT when results.json names GITHUB_SHA. Exit 0 without the
output when publication was skipped, because Scorecard then writes no results.json and the analyzed commit
cannot be established. Exit 1 on a different commit, a missing or unreadable results.json, or an invalid
commit identifier. The upload job runs only when the output equals GITHUB_SHA.
"""
import json
import os
import re
import sys
from pathlib import Path

COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def analyzed_commit(data):
    """Return `repo.commit` of a Scorecard JSON result, or raise ValueError."""
    try:
        commit = data["repo"]["commit"]
    except (KeyError, TypeError):
        raise ValueError("not a Scorecard JSON result (no repo.commit)") from None
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
        raise ValueError("repo.commit is not a full commit SHA")
    return commit


def main(argv=None, environ=None):
    environ = os.environ if environ is None else environ
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: scorecard_commit.py RESULTS.json", file=sys.stderr)
        return 2
    path = Path(args[0])
    workflow_sha = environ.get("GITHUB_SHA", "")
    if not COMMIT.fullmatch(workflow_sha):
        print("::error title=Scorecard upload::GITHUB_SHA is not a full commit SHA; not uploading the SARIF")
        return 1
    if not path.is_file():
        if environ.get("PUBLICATION_STATUS", "") == "skipped":
            print("::warning title=Scorecard upload::Publication was skipped, so Scorecard wrote no "
                  f"{path.name} and the analyzed commit is unknown. The SARIF does not record it, so it is "
                  "not uploaded to code scanning. It is kept in the scorecard-results artifact.")
            return 0
        print(f"::error title=Scorecard upload::{path.name} is missing; the analyzed commit is unknown, "
              "so the SARIF is not uploaded")
        return 1
    try:
        commit = analyzed_commit(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"::error title=Scorecard upload::cannot read {path.name}: {exc}. The SARIF is not uploaded.")
        return 1
    if commit != workflow_sha:
        print(f"::error title=Scorecard upload::Scorecard analyzed {commit[:12]}, not the workflow commit "
              f"{workflow_sha[:12]}. The SARIF is not uploaded, because code scanning would file its alerts "
              "under the workflow commit. Run Scorecard again.")
        return 1
    output = environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"commit={commit}\n")
    print(f"Scorecard analyzed the workflow commit {commit[:12]}; the SARIF may be uploaded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

---
name: add-detector
description: Add or tune a built-in CRAB static check, including its dispatch, rule identifier, precision fixtures and coverage documentation.
---
Describe the exact source construct and one plausible lookalike. Check crab_risk_scan/rules.py and crab_risk_scan/pinch.py for an existing rule ID and reusable parser. Add paired fixtures to tests/test_scan.py and exercise the real CLI.

Implement the check as a text-to-Hit iterator. Register the file family in the [scan dispatcher](../../../crab_risk_scan/pipeline.py), including its parser-coverage status when an optional parser is needed. When multiple checks share a family, compose them behind the same dispatch entry. Report a stable ID, 1-based line and remediation. Keep matched source out of the message. Decide whether the rule is a review signal (`kind: review`) or a vulnerability, and record its CWE.

Run the tests and `python -m crab_risk_scan scan examples/demo --engines none`. Update the [coverage matrix](../../../docs/coverage.md) with supported syntax and one known blind spot. Summarize expected false positives and any change to existing findings.

Add, revise or retire the rule's entry in [the detection rule reference](../../../docs/detection-rules.md) in the same change. Link the implementation and the fixture that distinguishes a match from its closest clean case.

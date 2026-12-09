"""Trusted rule text from CRAB's packaged Opengrep rules, kept apart from untrusted report fields.

The rule file is read with a strict line reader instead of a YAML parser, so the core stays
standard-library only. A form it does not expect yields no text, never a guess.
"""
from functools import lru_cache
from pathlib import Path
import re

RULES = Path(__file__).resolve().parents[1] / "opengrep-v1.yml"
_ID = re.compile(r"  - id: (crab-[a-z0-9-]{1,64})")
_MESSAGE = re.compile(r"    message: ([A-Za-z0-9(`][^#]{0,500})")


@lru_cache(maxsize=1)
def messages():
    """{rule id: message} for each packaged rule whose message is a single-line plain scalar."""
    try:
        lines = RULES.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return {}
    found, seen, current = {}, set(), None
    for line in lines:
        rule = _ID.fullmatch(line)
        if rule:
            current = None if rule[1] in seen else rule[1]
            if rule[1] in seen:
                found.pop(rule[1], None)  # an ambiguous ID has no trusted text
            seen.add(rule[1])
            continue
        if line.startswith("  - "):
            current = None
            continue
        if current is not None and line.startswith("    message:"):
            match = _MESSAGE.fullmatch(line)
            if match and not match[1].endswith((" ", ":")) and ": " not in match[1]:
                found[current] = match[1]
            current = None
    return found


def rule_reference(producer, rule):
    """Packaged text for an Opengrep crab-* rule (the last dotted component of its ID), else None."""
    if producer != "opengrep" or not isinstance(rule, str):
        return None
    return messages().get(rule.rsplit(".", 1)[-1])

"""Value-only secret masking for source excerpts and model text. Regex detection is not exhaustive.

Only the matched value is replaced, so ordinary code such as `password = form.password.data` or
`token = request.headers.get("x")` stays readable. Records name the line and detector, never text.
"""
from collections import Counter
import math
import re

from ..image_secrets import TOKEN_PATTERNS

# image_secrets patterns are ASCII byte patterns; compile the same expressions for text.
TOKENS = {name: re.compile(pattern.pattern.decode("ascii"), re.ASCII) for name, pattern in TOKEN_PATTERNS.items()}
PEM_END = re.compile(r"-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
# `auth` but not `author`, now that quoted values may contain spaces.
KEYWORDS = r"password|passwd|secret|token|api[_-]?key|apikey|credential|auth(?!or)"
# A key naming a credential (also a subscript key such as `config["password"]`), an optional type
# annotation, `:`/`=`/`:=`/`=>`, then a quoted literal with an optional b, f, r or u prefix in single,
# double, back or tripled quotes. The value may contain spaces (passphrases) but no quote or newline.
ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([A-Za-z0-9_.-]{0,64}(?:" + KEYWORDS + r")[A-Za-z0-9_.-]{0,64}['\"]?\]?"
    r"(?:\s{0,8}:\s{0,8}[A-Za-z_][A-Za-z0-9_.\[\]]{0,64})?\s{0,8}(?::=|=>|[:=])\s{0,8}[bfru]{0,2})"
    r"('''|\"\"\"|['\"`])([^'\"`\n]{8,256})\2")
# `=` only as trailing base64 padding, so `NAME=value` keeps its name.
RUN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_=-])")
CREDENTIAL_LINE = "[CRAB-REDACTED credential-finding line]"
PRIVATE_KEY_LINE = "[CRAB-REDACTED private-key line]"


def mask(detector):
    return "[CRAB-REDACTED " + detector + "]"


def entropy(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _high_entropy(match):
    value = match.group(0)
    if any(c.isalpha() for c in value) and any(c.isdigit() for c in value) and entropy(value) >= 4.0:
        return mask("high-entropy")
    return value


def _values(text):
    """Mask token, assignment-literal and high-entropy values in one line; return (text, detectors)."""
    found = []
    for name, pattern in TOKENS.items():
        if name != "private-key":
            text, count = pattern.subn(mask(name), text)
            if count:
                found.append(name)
    text, count = ASSIGNMENT.subn(lambda m: m.group(1) + m.group(2) + mask("assignment-literal") + m.group(2), text)
    if count:
        found.append("assignment-literal")
    masked = RUN.sub(_high_entropy, text)
    if masked != text:
        found.append("high-entropy")
    return masked, found


def plain(line):
    """Text with undecodable bytes (surrogate escapes from SourceLines) replaced."""
    return line.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def redact_lines(lines, path=None, credential_spans=None, *, first_line=1, in_private_key=False):
    """Redact consecutive source lines starting at `first_line` of `path`.

    `credential_spans` maps a path to (start, end) line spans of credential findings; an end of None
    covers the rest of the file. `in_private_key` is true when a key block opened above the first line.
    Returns (lines, records) where records are [{"line", "detector"}].
    """
    spans = (credential_spans or {}).get(path, ())
    out, records = [], []
    for number, line in enumerate(lines, first_line):
        line = plain(line)
        if any(start <= number and (end is None or number <= end) for start, end in spans):
            out.append(CREDENTIAL_LINE)
            records.append({"line": number, "detector": "credential-finding"})
            continue
        if in_private_key or TOKENS["private-key"].search(line):
            in_private_key = not PEM_END.search(line)
            out.append(PRIVATE_KEY_LINE)
            records.append({"line": number, "detector": "private-key"})
            continue
        line, found = _values(line)
        out.append(line)
        records.extend({"line": number, "detector": name} for name in found)
    return out, records


def private_key_blocks(lines):
    """[(begin, end)] line numbers of private key blocks; end is None when a block never closes."""
    blocks, begin = [], None
    for number, line in enumerate(lines, 1):
        if "PRIVATE KEY-----" not in line:
            continue
        if begin is None and TOKENS["private-key"].search(line):
            begin = number
        if begin is not None and PEM_END.search(line):
            blocks.append((begin, number))
            begin = None
    if begin is not None:
        blocks.append((begin, None))
    return blocks


def redact_text(text):
    """Redact free text such as model output, line by line, with the same value detectors."""
    lines, _ = redact_lines(text.split("\n"))
    return "\n".join(lines)

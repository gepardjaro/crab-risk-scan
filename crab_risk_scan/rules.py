"""Trusted built-in rules. Each check receives text, never a running application."""
import ast
import re
import warnings
from dataclasses import dataclass


@dataclass(frozen=True)
class Hit:
    rule: str
    line: int
    severity: str
    message: str
    byte_offset: int | None = None
    end_byte_offset: int | None = None
    end_line: int | None = None


def python_tls(source):
    # Invalid escapes warn with the offending source text; warnings must not reach stderr.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        owner = node.func.value
        if isinstance(owner, ast.Name) and owner.id == "ssl" and node.func.attr == "_create_unverified_context":
            yield Hit("CRAB-PY-001", node.lineno, "medium",
                      "Review use of an unverified TLS context. Prefer ssl.create_default_context().",
                      node.col_offset, node.end_col_offset, node.end_lineno)


def is_dockerfile(path):
    name = path.name
    return (name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")) and not (
        name.endswith((".dockerignore", ".Dockerignore")))


USER_UNKNOWN = "dockerfile_user_unknown"
# A final stage without USER runs as its base image's user, which CRAB does not resolve. Unlike USER_UNKNOWN,
# this is a coverage gap but not an error: every instruction was read.
USER_INHERITED = "dockerfile_user_inherited"


def inspect_dockerfile(source):
    """Assess explicit final-stage USER only. Never resolve a base image or a build argument.

    USER_INHERITED when the final stage has no USER instruction. USER_UNKNOWN when CRAB cannot tell: no FROM,
    a final USER or FROM it cannot read, any heredoc, or a keyword that continues on the next line."""
    user = None  # None: the final stage has no USER; False: its user cannot be read.
    escape = "\\"
    continued = False
    stage = False
    for line, raw in enumerate(source.splitlines(), 1):
        instruction = raw.strip()
        if not instruction or instruction.startswith("#"):
            if not stage and re.fullmatch(r"#\s*escape\s*=\s*`", instruction, re.I):
                escape = "`"
            continue
        was_continued, continued = continued, instruction.endswith(escape)
        if "<<" in instruction:
            # A heredoc body can contain text that looks like top-level FROM/USER.
            return [], [USER_UNKNOWN]
        if was_continued:
            continue
        parts = instruction.split(None, 1)
        keyword = parts[0].upper()
        if continued and len(parts) == 1 and ("FROM".startswith(keyword[:-1]) or "USER".startswith(keyword[:-1])):
            # BuildKit joins continuation lines before it reads the keyword: this can be FROM or USER.
            return [], [USER_UNKNOWN]
        if keyword == "FROM":
            stage = True
            # Without an image on this line, CRAB cannot tell that the stage inherits a base image's user.
            user = None if len(parts) == 2 and parts[1] != escape else False
        elif keyword == "USER" and stage:
            user = False
            if not continued and len(parts) == 2:
                identity = parts[1].partition(":")[0]
                if re.fullmatch(r"[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)?", parts[1]):
                    user = line, identity
    if not stage or user is False:
        return [], [USER_UNKNOWN]
    if user is None:
        return [], [USER_INHERITED]
    if user[1] == "root" or re.fullmatch("0+", user[1]):
        return [Hit("CRAB-CTR-001", user[0], "medium",
                    "Final stage explicitly selects root. Review whether a non-root USER is sufficient.")], []
    return [], []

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
# A final stage without USER runs as its base image's user, which CRAB does not resolve. Unlike USER_UNKNOWN, it
# leaves the scope partial but is neither an error nor a coverage gap: every instruction was read.
USER_INHERITED = "dockerfile_user_inherited"
# Go's unicode.IsSpace: what BuildKit trims before and after the `#` of a parser directive.
GO_SPACE = ("\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
            "\u2028\u2029\u202f\u205f\u3000")
# Whitespace around '=' uses Go regexp's narrower \s, unlike the outer Unicode trim.
DIRECTIVE = re.compile(r"(escape|syntax|check)[\t\n\f\r ]*=[\t\n\f\r ]*", re.ASCII | re.IGNORECASE)


def inspect_dockerfile(source):
    """Assess explicit final-stage USER only. Never resolve a base image or a build argument.

    Lines, comments, the escape directive and continuations are read as BuildKit reads them. USER_INHERITED when
    the final stage has no USER instruction. USER_UNKNOWN when CRAB cannot tell: no FROM, a final USER or FROM it
    cannot read, a keyword split across lines that may be FROM or USER and that no later FROM or USER settles, or
    any heredoc."""
    user = None  # None: the final stage has no USER; False: its user cannot be read.
    escape = "\\"
    directives = True
    continued = False
    stage = False
    for line, raw in enumerate(source.split("\n"), 1):
        raw = raw.rstrip("\r")
        instruction = raw.strip()
        if directives:
            text = raw.lstrip(GO_SPACE)
            if text.startswith("#"):
                body = text[1:].strip(GO_SPACE)
                directive = DIRECTIVE.match(body)
                if directive and directive.end() < len(body):
                    if directive[1].lower() == "escape" and directive.end() == len(body) - 1 and body[-1] == "`":
                        escape = "`"
                    continue
            directives = False
        if not instruction or instruction.startswith("#"):
            continue
        tail = raw.rstrip(" \t")
        # The escape character at the end continues the line unless another escape character escapes it.
        was_continued, continued = continued, tail.endswith(escape) and tail[-2:-1] != escape
        if "<<" in instruction:
            # A heredoc body can contain text that looks like top-level FROM/USER.
            return [], [USER_UNKNOWN]
        if was_continued:
            continue
        parts = instruction.split(None, 1)
        keyword = parts[0].upper()
        if continued and len(parts) == 1 and ("FROM".startswith(keyword[:-1]) or "USER".startswith(keyword[:-1])):
            # BuildKit joins the lines before it reads the keyword, so this may be FROM or USER.
            user = False
        elif keyword == "FROM":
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

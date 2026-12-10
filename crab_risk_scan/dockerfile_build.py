"""Opt-in Dockerfile build-input review: secret-like ARG/ENV and unverified remote inputs.

Dockerfiles are untrusted text. Every step is a single linear pass (no backtracking pattern runs over a whole
instruction), secret contents are never read, and no value, URL or command text is retained in a hit.
"""
import json
import posixpath
import re
from dataclasses import dataclass

from .image_secrets import TOKEN_PATTERNS
from .rules import Hit


@dataclass(frozen=True)
class BuildHit(Hit):
    dockerfile_build: dict | None = None
    identity: tuple | None = None


RULES = {
    "CRAB-BUILD-001": ("low", "Pass build secrets with RUN --mount=type=secret instead of ARG or ENV."),
    "CRAB-BUILD-002": ("medium", "Remove the literal credential from the Dockerfile, rotate it, and use a BuildKit "
                                 "secret mount."),
    "CRAB-BUILD-003": ("medium", "Download to a file, verify its checksum or signature, then execute it."),
    "CRAB-BUILD-004": ("low", "Verify the remote input with ADD --checksum, a commit pin, or a checksum/signature "
                              "check in the same RUN."),
}
CWE = {"CRAB-BUILD-001": ["CWE-522"], "CRAB-BUILD-002": ["CWE-798"], "CRAB-BUILD-003": ["CWE-494"],
       "CRAB-BUILD-004": ["CWE-494"]}
# Checkov checks that test the same construct as a CRAB-BUILD signal (pinned 3.2.495 catalog).
RELATED_CHECKOV = {"remote_add": frozenset({"CKV_DOCKER_4"})}
SCOPE = "dockerfile-build"
UNTERMINATED = "dockerfile_build_heredoc_unterminated"
UNPARSED = "dockerfile_build_unparsed"
FAILED = "dockerfile_build_failed"

_DIRECTIVE = re.compile(r"#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(\S*)\s*")
# BuildKit's shape: an optional descriptor, `<<` or `<<-`, then a delimiter word without `<`.
_HEREDOC = re.compile(r"\d*<<(-?)([\"']?)([^<\"'\s]+)\2")
_FLAG = re.compile(r"\s*(--\S*)")
_KEYWORD = re.compile(r"(\S*)\s*(.*)", re.S)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}")
_REFERENCE = re.compile(r"(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*(?::?-)?\})+")
_BOOLEAN = frozenset({"true", "false", "yes", "no", "on", "off"})
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_PARTS = re.compile(r"[_.-]+")
_SECRET_TOKENS = frozenset({"password", "passwd", "pwd", "passphrase", "secret", "secrets", "token", "credential",
                            "credentials", "apikey", "privatekey"})
_SECRET_PAIRS = frozenset({("api", "key"), ("access", "key"), ("secret", "key"), ("private", "key"),
                           ("client", "secret"), ("auth", "token")})
_NOT_SECRET_LAST = frozenset({"file", "path", "dir", "url", "uri", "endpoint", "host", "name", "id", "user",
                              "username", "type", "length", "ttl", "enabled", "disabled", "enable", "disable",
                              "expiry", "expires", "seconds", "timeout", "manager", "provider", "issuer", "version",
                              "mode", "backend", "store", "header", "location", "ref",
                              # Configuration of a credential, not the credential itself.
                              "interval", "rounds", "iterations", "cost", "audience", "policy", "required", "days",
                              "hours", "minutes", "count", "size", "algorithm", "format", "limit", "lifetime",
                              "duration", "retries", "scope", "scopes"})
# Standard variables that hold the path of a credentials file, not a credential.
_PATH_NAMES = frozenset({"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"})
# Shell analysis: a linear split on literal operators, then whole-token comparisons.
_NORMALIZE = re.compile(r"\$\(|<\(|>&|<&|&>|[(){}`]")
_OPERATORS = re.compile(r"(\|\||&&|\|&|[;&|\n])")
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh"})
_INTERPRETERS = frozenset({"perl", "ruby", "node", "php"})
_PYTHON = re.compile(r"python[0-9.]*")
_DOWNLOADERS = frozenset({"curl", "wget"})
_PREFIXES = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "time", "exec", "nohup", "command",
                       "(", "{", "$(", "`"})
_SUDO_ARGS = frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"})
_XARGS_ARGS = frozenset({"-I", "-i", "-n", "-P", "-d", "-L", "-l", "-s", "-a", "-E", "-e"})
# Wrappers that run their operand as a command: (options that take a separate argument, leading operands to skip).
_WRAPPERS = {"sudo": (_SUDO_ARGS, 0), "xargs": (_XARGS_ARGS, 0), "nice": (frozenset({"-n"}), 0),
             "stdbuf": (frozenset({"-i", "-o", "-e"}), 0), "timeout": (frozenset({"-s", "-k"}), 1)}
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_OPENERS = frozenset({"$(", "<(", "`"})
# A part holding only these closes a group: the operator after it applies to the group's last command.
_CLOSERS = frozenset({"}", ")", "fi", "done", "esac"})
_INLINE_CODE = frozenset({"-c", "-e", "-r"})
_NO_OP = frozenset({"true", ":"})
_SHELL_C = re.compile(r"-[A-Za-z]*c")
_SHA2SUM = frozenset({"sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum"})
_SCHEMES = (("https://", "https"), ("http://", "http"), ("ftp://", "ftp"))
_GIT_PREFIXES = ("git@", "git://", "ssh://")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_HTTP_CHECKSUM = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass
class Instruction:
    keyword: str
    text: str
    line: int
    end_line: int
    stage: int | None
    heredocs: list
    exec_form: list | None = None
    escape: str = "\\"


class Unterminated(Exception):
    pass


_WORD_PATTERNS = {}


def _word_pattern(escape):
    """(word pattern, double-quote unescape pattern) for a Dockerfile escape character."""
    if escape not in _WORD_PATTERNS:
        e = re.escape(escape)
        _WORD_PATTERNS[escape] = (
            re.compile(rf"""(\s+)|([^\s"'{e}]+)|"((?:[^"{e}]|{e}.)*)"|'([^']*)'|{e}(.)|(.)""", re.S),
            re.compile(rf"{e}([\"${e}])"))
    return _WORD_PATTERNS[escape]


def words(text, escape="\\", strict=False):
    """[(raw, value, start, end)] for whitespace-separated words, honouring quotes. Linear in the text.

    With `strict`, an unbalanced quote or a trailing escape raises ValueError."""
    pattern, unescape = _word_pattern(escape)
    out = []
    raw, value, start = [], [], None
    for match in pattern.finditer(text):
        space, plain, double, single, escaped, other = match.groups()
        if space is not None:
            if start is not None:
                out.append(("".join(raw), "".join(value), start, match.start()))
                raw, value, start = [], [], None
            continue
        if other is not None and strict:
            raise ValueError("unbalanced quote")
        if start is None:
            start = match.start()
        raw.append(match.group(0))
        if plain is not None:
            value.append(plain)
        elif double is not None:
            value.append(unescape.sub(r"\1", double))
        elif single is not None:
            value.append(single)
        elif escaped is not None:
            value.append(escaped)
        else:
            value.append(other)
    if start is not None:
        out.append(("".join(raw), "".join(value), start, len(text)))
    return out


def _flags(text):
    """(leading --flag tokens, remaining text) without scanning past the first non-flag word."""
    flags, position = [], 0
    while match := _FLAG.match(text, position):
        flags.append(match.group(1))
        position = match.end()
    return flags, text[position:]


def _exec_form(text):
    stripped = text.strip()
    if not stripped.startswith("["):
        return None
    try:
        value = json.loads(stripped)
    except (ValueError, RecursionError):
        # Deep nesting exhausts the JSON scanner; Docker treats unparsable JSON as shell form.
        return None
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return None


def instructions(source):
    """Logical instructions with first/last physical lines, stage index and heredoc bodies.

    Returns (instructions, reasons). Lines are split like the fingerprint source lines (LF, optional CR)."""
    lines = [line[:-1] if line.endswith("\r") else line for line in source.split("\n")]
    escape = "\\"
    index = 0
    while index < len(lines) and (match := _DIRECTIVE.fullmatch(lines[index].strip())):
        if match.group(1).lower() == "escape" and match.group(2) in ("\\", "`"):
            escape = match.group(2)
        index += 1
    found, reasons = [], []
    stage = None
    while index < len(lines):
        stripped = lines[index].strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        start = last = index
        parts = []
        current = lines[index].lstrip()
        while True:
            trimmed = current.rstrip()
            if not trimmed.endswith(escape):
                parts.append(current)
                break
            parts.append(trimmed[:-1])
            index += 1
            # Comment and empty lines inside a continuation are dropped, as by the Dockerfile parser.
            while index < len(lines) and (not lines[index].strip() or lines[index].lstrip().startswith("#")):
                index += 1
            if index >= len(lines):
                break
            current, last = lines[index], index
        index = last
        keyword, rest = _KEYWORD.match("".join(parts)).groups()
        keyword = keyword.upper()
        rest = rest.strip()
        if keyword == "FROM":
            stage = 0 if stage is None else stage + 1
        heredocs = []
        exec_form = None
        if keyword in ("RUN", "ADD", "COPY"):
            _, command = _flags(rest)
            exec_form = _exec_form(command)
            if exec_form is None and "<<" in command:
                for raw, _, _, _ in words(command, escape):
                    if marker := _HEREDOC.fullmatch(raw):
                        heredocs.append([marker.group(3), marker.group(1) == "-", None])
        for heredoc in heredocs:
            name, chomp, _ = heredoc
            body = []
            while True:
                index += 1
                if index >= len(lines):
                    index = len(lines) - 1
                    reasons.append(UNTERMINATED)
                    break
                line = lines[index].lstrip("\t") if chomp else lines[index]
                if line == name:
                    break
                body.append(line)
            heredoc[2] = "\n".join(body)
        found.append(Instruction(keyword, rest, start + 1, index + 1, stage,
                                 [tuple(h) for h in heredocs], exec_form, escape))
        index += 1
    return found, sorted(set(reasons))


def secret_name(name):
    tokens = [t.lower() for t in _PARTS.split(_CAMEL.sub(r"\1_\2", name)) if t]
    if not tokens or "public" in tokens or tokens[-1] in _NOT_SECRET_LAST:
        return False
    if _normal_secret(name) in _PATH_NAMES:
        return False
    if tokens == ["pwd"]:
        return False  # The shell's working directory variable.
    return (any(t in _SECRET_TOKENS for t in tokens)
            or any(pair in _SECRET_PAIRS for pair in zip(tokens, tokens[1:])))


def _value_class(value):
    if not value:
        return "none"
    if _REFERENCE.fullmatch(value):
        return "reference"
    if value.lower() in _BOOLEAN:
        return None
    return "literal"


def _normal_secret(name):
    return name.upper().replace("-", "_").replace(".", "_")


def _secret_mounts(item):
    names = set()
    flags, _ = _flags(item.text)
    for flag in flags:
        if not flag.startswith("--mount="):
            continue
        options = {}
        for part in flag[len("--mount="):].strip("\"'").split(","):
            key, _, value = part.partition("=")
            options[key.strip().lower()] = value.strip()
        if options.get("type") != "secret":
            continue
        target = options.get("target") or options.get("dst") or options.get("destination")
        ident = options.get("id") or (posixpath.basename(target.rstrip("/")) if target else "")
        for value in (ident, options.get("env")):
            if value:
                names.add(_normal_secret(value))
    return names


def _declarations(item):
    """[(name, value or None)] of an ARG or ENV instruction. Raises ValueError for unbalanced quoting."""
    tokens = words(item.text, item.escape, strict=True)
    if not tokens:
        return []
    if item.keyword == "ENV" and "=" not in tokens[0][1]:
        # Legacy `ENV KEY value...`: the remainder of the instruction is the value.
        return [(tokens[0][1], " ".join(value for _, value, _, _ in tokens[1:]))]
    out = []
    for _, value, _, _ in tokens:
        name, sep, assigned = value.partition("=")
        out.append((name, assigned if sep else None))
    return out


def _detector(value):
    raw = value.encode("utf-8", "surrogateescape")
    return next((name for name, pattern in TOKEN_PATTERNS.items() if pattern.search(raw)), None)


def _hit(rule, item, evidence, identity):
    severity, message = RULES[rule]
    signal, instruction = evidence.pop("signal"), evidence.pop("instruction")
    stage = {} if item.stage is None else {"stage": item.stage}
    evidence = {"signal": signal, "instruction": instruction, **stage, **evidence}
    return BuildHit(rule, item.line, severity, message, end_line=item.end_line if item.end_line != item.line else None,
                    dockerfile_build=evidence, identity=identity)


def _declaration_hits(item, mounts):
    literal, other = [], []
    for name, value in _declarations(item):
        if not name or not secret_name(name):
            continue
        kind = "none" if value is None else _value_class(value)
        if kind is None:
            continue
        evidence = {"signal": "secret_declaration", "instruction": item.keyword}
        if _NAME.fullmatch(name):
            evidence["name"] = name
        evidence["value"] = kind
        if kind == "literal" and (detector := _detector(value)):
            evidence["detector"] = detector
        evidence["secret_mount"] = item.stage is not None and _normal_secret(name) in mounts.get(item.stage, ())
        rule = "CRAB-BUILD-002" if kind == "literal" else "CRAB-BUILD-001"
        (literal if kind == "literal" else other).append(
            _hit(rule, item, evidence, ("secret_declaration", name)))
    # A literal credential's lines get a keyed identity; an unkeyed sibling would hash the same lines.
    return literal or other


def _command(tokens):
    """(command word, index, reached through `sh -c`/eval then a command substitution, through xargs)."""
    index, shell, substituted, xargs = 0, False, False, False
    while index < len(tokens):
        token = tokens[index]
        base = posixpath.basename(token) if "/" in token else token
        if token in _PREFIXES or base in _PREFIXES:
            substituted = substituted or (shell and token in ("$(", "`"))
            index += 1
            continue
        if base in _WRAPPERS:
            takes_argument, operands = _WRAPPERS[base]
            xargs = xargs or base == "xargs"
            index += 1
            while index < len(tokens) and tokens[index].startswith("-"):
                index += 2 if tokens[index] in takes_argument else 1
            index += operands
            continue
        if base == "env":
            index += 1
            while index < len(tokens) and (tokens[index].startswith("-") or _ASSIGNMENT.match(tokens[index])):
                index += 1
            continue
        if _ASSIGNMENT.match(token):
            # `sh -c 'V=$(curl ...)'` captures the output in a variable; the shell does not run it.
            shell = False
            index += 1
            continue
        if base in _SHELLS and index + 1 < len(tokens) and len(tokens[index + 1]) <= 16 \
                and _SHELL_C.fullmatch(tokens[index + 1]):
            shell = True
            index += 2
            continue
        if base == "eval":
            shell = True
            index += 1
            continue
        return base, index, substituted, xargs
    return None, index, substituted, xargs


def _sink(word, extra=()):
    return word is not None and (word in _SHELLS or word in _INTERPRETERS or word in extra
                                 or _PYTHON.fullmatch(word) is not None)


def _download_source(tokens, xargs):
    for token in tokens:
        lowered = token[:8].lower()
        for prefix, name in _SCHEMES:
            if lowered.startswith(prefix):
                return name
    if any("$" in token for token in tokens) or xargs:
        return "variable"
    return None


def _embedded(word, rest):
    """(source, passed as inline code to a shell or interpreter) for a download that a command or process
    substitution places among a command's arguments. Linear: each scan stops at the next opener."""
    for index in range(1, len(rest) - 1):
        if rest[index] not in _OPENERS or posixpath.basename(rest[index + 1]) not in _DOWNLOADERS:
            continue
        end = index + 2
        while end < len(rest) and rest[end] not in _OPENERS and rest[end] != ")":
            end += 1
        source = _download_source(rest[index + 2:end], False)
        if source is not None:
            flag = rest[index - 1]
            inline = rest[index] != "<(" and len(flag) <= 16 and (
                _SHELL_C.fullmatch(flag) is not None if word in _SHELLS else _sink(word) and flag in _INLINE_CODE)
            return source, inline
    return None, False


def _verifies(word, tokens):
    if word is None:
        return False
    rest = set(tokens)
    if word in _SHA2SUM:
        return bool(rest & {"-c", "--check"})
    if word == "shasum":
        return bool(rest & {"-c", "--check"}) and any(
            t == "-a" and n in ("256", "384", "512") for t, n in zip(tokens, tokens[1:]))
    if word == "gpgv":
        return True
    if word in ("gpg", "gpg2"):
        return "--verify" in rest
    if word == "cosign":
        return len(tokens) > 1 and tokens[1] in ("verify", "verify-blob")
    if word in ("minisign", "signify"):
        letters = "V" if word == "minisign" else "CV"
        return any(t.startswith("-") and not t.startswith("--") and len(t) <= 8 and any(c in t for c in letters)
                   for t in tokens[1:])
    if word == "openssl":
        return len(tokens) > 1 and tokens[1] == "dgst" and "-verify" in rest
    return False


def _shebang_shell(body):
    first = body.split("\n", 1)[0]
    if not first.startswith("#!"):
        return True  # Evaluated with the default shell.
    parts = first[2:].split()
    if not parts:
        return True
    base = posixpath.basename(parts[0])
    if base == "env":
        base = next((posixpath.basename(p) for p in parts[1:] if not p.startswith("-")), "")
    return base in _SHELLS


def _run_text(item):
    if item.exec_form is not None:
        return " ".join(item.exec_form)
    _, command = _flags(item.text)
    if not item.heredocs:
        return command
    remaining = [value for raw, value, _, _ in words(command, item.escape) if not _HEREDOC.fullmatch(raw)]
    first = posixpath.basename(remaining[0]) if remaining else None
    bodies = []
    for _, _, body in item.heredocs:
        if (first is None and _shebang_shell(body)) or first in _SHELLS:
            bodies.append(body.replace("\\\n", " "))
    return "\n".join([command, *bodies])


def _run_hits(item):
    text = _NORMALIZE.sub(lambda m: " > " if "&" in m.group() else f" {m.group()} ", _run_text(item))
    text = text.translate({ord('"'): " ", ord("'"): " "})
    pieces = _OPERATORS.split(text)
    segments = []  # [tokens, operator before, operator after]
    before = None
    for position, piece in enumerate(pieces):
        if position % 2:
            before = piece
            if segments:
                segments[-1][2] = piece
            continue
        tokens = piece.split()
        if not tokens:
            before = None
        elif not all(token in _CLOSERS for token in tokens):
            segments.append([tokens, before, None])
    analysed = []
    for tokens, before, after in segments:
        word, index, substituted, xargs = _command(tokens)
        rest = tokens[index:]
        source, inline = (_download_source(rest[1:], xargs), False) if word in _DOWNLOADERS else (None, False)
        if source is None:
            source, inline = _embedded(word, rest)
        analysed.append((word, rest, before, after, substituted or inline, source))
    pipe, download, verified = False, None, False
    for position, (word, rest, before, after, substituted, source) in enumerate(analysed):
        following = analysed[position + 1] if position + 1 < len(analysed) else None
        if source is not None:
            download = download or source
            if substituted or (following is not None and following[2] in ("|", "|&") and _sink(following[0])):
                pipe = pipe or source
        if _sink(word, ("source", ".")):
            for token, after_token in zip(rest, rest[1:]):
                if token == "<(" and posixpath.basename(after_token) in _DOWNLOADERS:
                    pipe = pipe or _download_source(rest, False) or "variable"
                    break
        # A check reached only when an earlier command fails, or whose failure `|| true` discards, proves nothing.
        discarded = after == "||" and following is not None and following[0] in _NO_OP
        verified = verified or (before != "||" and not discarded and _verifies(word, rest))
    if pipe:
        return [_hit("CRAB-BUILD-003", item, {"signal": "pipe_to_shell", "instruction": "RUN", "source": pipe},
                     ("pipe_to_shell",))]
    if download and not verified:
        return [_hit("CRAB-BUILD-004", item, {"signal": "run_download", "instruction": "RUN", "source": download},
                     ("run_download",))]
    return []


def _add_source(value):
    """(kind, verified by itself) for a remote ADD source, or None for a local or variable source."""
    lowered = value.lower()
    if lowered.startswith(_GIT_PREFIXES):
        kind = "git"
    elif lowered.startswith(("http://", "https://")):
        path = value.split("#", 1)[0].split("?", 1)[0].rstrip("/")
        kind = "git" if path.lower().endswith(".git") else "https" if lowered.startswith("https://") else "http"
    else:
        return None
    if kind == "git":
        _, _, fragment = value.partition("#")
        return kind, _COMMIT.fullmatch(fragment.partition(":")[0]) is not None
    return kind, False


def _add_hits(item):
    flags, command = _flags(item.text)
    checksum = next((flag.partition("=")[2] for flag in flags if flag.startswith("--checksum=")), None)
    if item.exec_form is not None:
        sources = item.exec_form[:-1]
    else:
        sources = [value for _, value, _, _ in words(command, item.escape)][:-1]
    for value in sources:
        found = _add_source(value)
        if found is None:
            continue
        kind, pinned = found
        if kind == "git":
            pinned = pinned or (checksum is not None and _COMMIT.fullmatch(checksum) is not None)
        else:
            pinned = checksum is not None and _HTTP_CHECKSUM.fullmatch(checksum) is not None
        if not pinned:
            return [_hit("CRAB-BUILD-004", item, {"signal": "remote_add", "instruction": "ADD", "source": kind},
                         ("remote_add",))]
    return []



def inspect(source):
    """(hits, reasons) for one Dockerfile. Never raises for malformed input; reasons are fixed tokens."""
    try:
        items, reasons = instructions(source)
        mounts = {}
        for item in items:
            if item.keyword == "RUN" and item.stage is not None:
                mounts.setdefault(item.stage, set()).update(_secret_mounts(item))
        hits = []
        for item in items:
            if item.keyword in ("ARG", "ENV"):
                try:
                    hits.extend(_declaration_hits(item, mounts))
                except ValueError:
                    reasons.append(f"{UNPARSED}.line-{item.line}")
            elif item.keyword == "RUN":
                hits.extend(_run_hits(item))
            elif item.keyword == "ADD":
                hits.extend(_add_hits(item))
        return hits, sorted(set(reasons))
    except (ValueError, RecursionError):
        return [], [FAILED]


def _overlaps(a, b):
    return a["line"] <= (b.get("end_line") or b["line"]) and b["line"] <= (a.get("end_line") or a["line"])


def relate(observations):
    """Link other producers' observations of the same construct, by fingerprint. Groups are not merged."""
    by_path = {}
    for hit in observations:
        if hit.get("path") and hit.get("line") and (
                hit["producer"] == "gitleaks" or (hit["producer"] == "checkov" and (
                    hit.get("framework") == "secrets" or hit["rule"] in RELATED_CHECKOV["remote_add"]))):
            by_path.setdefault(hit["path"], []).append(hit)
    if not by_path:
        return
    for hit in observations:
        evidence = hit.get("dockerfile_build")
        if hit["producer"] != "crab" or not evidence or not hit.get("line"):
            continue
        signal = evidence["signal"]
        related = set()
        for other in by_path.get(hit["path"], ()):
            if signal == "secret_declaration":
                same = other["producer"] == "gitleaks" or other.get("framework") == "secrets"
            elif signal == "remote_add":
                same = other["producer"] == "checkov" and other["rule"] in RELATED_CHECKOV["remote_add"]
            else:
                same = False
            if same and _overlaps(hit, other):
                related.add(other["fingerprint"])
        if related:
            evidence["related"] = sorted(related)


def identity(evidence):
    """The fingerprint identity of a finding's `dockerfile_build` evidence, or None when the report omits the
    declared name (an unusual name is hashed but never written to the report)."""
    if not isinstance(evidence, dict) or not isinstance(evidence.get("signal"), str):
        return None
    if evidence["signal"] == "secret_declaration":
        name = evidence.get("name")
        return ("secret_declaration", name) if isinstance(name, str) else None
    return (evidence["signal"],)


def unevaluated_rules(head):
    """CRAB-BUILD rules whose absence from `head` does not show that a base finding was fixed."""
    coverage = head.get("container_coverage") if isinstance(head, dict) else None
    scope = coverage.get(SCOPE) if isinstance(coverage, dict) else None
    if isinstance(scope, dict) and (scope.get("status") == "complete" or (
            scope.get("status") == "skipped" and scope.get("reasons") == ["not_applicable"])):
        return set()
    return {"crab/" + rule for rule in RULES}

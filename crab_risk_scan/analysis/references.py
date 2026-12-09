"""Heuristic caller lookup for the code around a finding.

The enclosing function or class is found with `ast` for Python and anchored declaration patterns for
other languages; callers are lines elsewhere that call that name. There is no import resolution and no
call graph, so hits can be missed or name an unrelated symbol. Names never leave this module.
"""
import ast
import os
import re
import warnings

from .subject import local_path

MAX_FILES = 2000
MAX_BYTES = 32 * 1024 * 1024
MAX_HITS = 3
PARSE_LIMIT = 1024 * 1024  # characters of a Python file parsed with ast
LOOKBACK = 200
SKIP_DIRS = frozenset({"node_modules", "vendor", "__pycache__"})
FAMILIES = ({".py"}, {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}, {".go"}, {".java"}, {".rb"}, {".php"}, {".cs"})
_MODIFIERS = r"(?:(?:public|private|protected|internal|static|final|abstract|synchronized|async|override|virtual|sealed)\s+)"
DECLARATIONS = {
    ".js": [re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
            re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?"
                       r"(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"),
            re.compile(r"^\s*(?:(?:public|private|protected|static|async|get|set)\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{")],
    ".go": [re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")],
    ".java": [re.compile(r"^\s*" + _MODIFIERS + r"+[\w<>\[\],.?]+\s+([A-Za-z_]\w*)\s*\(")],
    ".rb": [re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)")],
    ".php": [re.compile(r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?([A-Za-z_]\w*)\s*\(")],
}
DECLARATIONS.update({ext: DECLARATIONS[".js"] for ext in (".jsx", ".mjs", ".cjs", ".ts", ".tsx")})
DECLARATIONS[".cs"] = DECLARATIONS[".java"]
KEYWORDS = frozenset({"if", "for", "do", "try", "new", "case", "catch", "constructor", "else", "elif", "function", "return", "switch", "while", "with", "using",
                      "lock", "fixed", "foreach", "typeof", "sizeof", "await", "yield", "super", "this"})


def extension(path):
    return os.path.splitext(path)[1].lower()


def family(path):
    ext = extension(path)
    return next((group for group in FAMILIES if ext in group), None)


def _python_definitions(lines):
    """[(first line, last line, name)] of every function and class, or None when the file is not parsed.

    A file over PARSE_LIMIT characters is not parsed: ast needs hundreds of bytes of memory per source
    byte, and the file comes from an untrusted checkout.
    """
    source = "\n".join(lines)
    if len(source) > PARSE_LIMIT:
        return None
    try:
        # Invalid escapes warn with the offending source text; warnings must not reach stderr.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return [(node.lineno, node.end_lineno or node.lineno, node.name) for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]


def _python_symbol(definitions, line):
    best = None
    for first, last, name in definitions or ():
        if first <= line <= last and (best is None or first >= best[1]):
            best = (name, first)
    return best


def _declared_symbol(lines, line, ext):
    patterns = DECLARATIONS.get(ext, ())
    for number in range(min(line, len(lines)), max(line - LOOKBACK, 0), -1):
        for pattern in patterns:
            match = pattern.match(lines[number - 1][:1000])
            if match and match[1] not in KEYWORDS:
                return match[1], number
    return None


def enclosing_symbol(lines, path, line, symbols=None):
    """(name, declaration line) of the innermost definition around `line`, or None.

    `symbols` is an optional dict that keeps each Python file's definitions, so a file is parsed once.
    """
    if extension(path) == ".py":
        symbols = {} if symbols is None else symbols
        if path not in symbols:
            symbols[path] = _python_definitions(lines)
        found = _python_symbol(symbols[path], line)
    else:
        found = _declared_symbol(lines, line, extension(path))
    if found is None:
        return None
    name = found[0]
    if len(name) < 4 or (name.startswith("__") and name.endswith("__")):
        return None
    return found


def _files(root, group):
    """Repository-relative candidate files in a deterministic order, within the file and byte caps."""
    pending, count, total = [""], 0, 0
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(os.path.join(root, folder) if folder else root) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError:
            continue
        subfolders = []
        for entry in entries:
            relative = folder + "/" + entry.name if folder else entry.name
            try:
                if entry.is_dir(follow_symlinks=False):
                    if not entry.name.startswith(".") and entry.name not in SKIP_DIRS:
                        subfolders.append(relative)
                    continue
                if not entry.is_file(follow_symlinks=False) or extension(entry.name) not in group:
                    continue
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            if count >= MAX_FILES or total + size > MAX_BYTES:
                return
            count, total = count + 1, total + size
            yield relative
        pending.extend(reversed(subfolders))


def callers(sources, path, line, symbols=None):
    """Up to three (path, line) call sites of the symbol enclosing path:line, sorted by (path, line).

    `sources` is the CheckoutLines of the checkout; every file is read through it. `symbols` caches
    parsed Python definitions across calls (see enclosing_symbol).
    """
    group = family(path) if local_path(path) else None
    lines = sources.lines(path) if group else None
    if lines is None or sources.root is None:
        return []
    found = enclosing_symbol(lines, path, line, symbols)
    if found is None:
        return []
    name, declared = found
    call = re.compile(r"(?<![\w$])" + re.escape(name) + r"\s*\(")
    definition = re.compile(r"\b(?:def|function|func)\s+$")
    hits = []
    for relative in _files(str(sources.root), group):
        text = sources.lines(relative)
        if text is None:
            continue
        for number, row in enumerate(text, 1):
            if relative == path and number == declared:
                continue
            match = call.search(row[:4000])
            if match and not definition.search(row[:match.start()]):
                hits.append((relative, number))
                if len(hits) >= MAX_HITS:
                    return sorted(hits)
    return sorted(hits)

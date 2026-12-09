"""Offline reachability evidence for Python dependency advisories (`--advisory-symbols`).

An operator supplies advisory-to-symbol metadata in a trusted file outside the checkout. For every
Python dependency advisory whose identifiers match an entry, first-party Python files near the
finding's manifest are parsed with `ast.parse` and searched for direct calls to the affected symbols.

Target files are decoded and parsed only. They are never imported, compiled to code objects or
executed, and no module name taken from a target is handed to an importer. The evidence is
reporting metadata: it never changes identity, severity, suppression, groups or the policy result.
"""
import ast
import hashlib
import json
import os
import re
import stat
import warnings
from collections import defaultdict
from datetime import date
from pathlib import Path, PurePosixPath

from .evidence import network_path, purl_key, reject_constant

# Metadata bounds.
METADATA_LIMIT = 4 * 1024 * 1024
MAX_ADVISORIES = 10_000
MAX_ALIASES = 32
MAX_ENTRY_SYMBOLS = 64
# Walk bounds; FILE_LIMIT equals the built-in checks' limit, so a file failure here is also a built-in error.
MAX_FILES = 20_000
FILE_LIMIT = 1024 * 1024
# Per-finding output bounds.
MAX_CALLS = 20
MAX_SYMBOLS = 256
MAX_FINDING_ADVISORIES = 32

ANALYSIS = "first_party_direct_calls"
STATUSES = ("observed", "not_observed", "unknown")
REASONS = ("no_symbol_metadata", "no_manifest", "manifest_not_found", "no_source_files", "analysis_incomplete",
           "dynamic_import", "dynamic_code", "dynamic_attribute", "star_import", "indirect_reference",
           "member_access", "ambiguous_binding", "reexport", "shadowed_module")
COVERAGE_STATUSES = ("complete", "partial", "skipped")
COVERAGE_REASONS = ("file_limit", "size_limit", "syntax_error", "decode_error", "recursion_limit", "walk_error",
                    "no_python_findings", "expected_directory")
MESSAGE = "invalid advisory symbol metadata (use a trusted file outside the checkout)"

# A superset of pipeline.EXCLUDE (a test enforces it); not imported from pipeline, which imports reporting.
EXCLUDE = frozenset({".git", ".venv", "__pycache__", "node_modules"})
INSTALLED = frozenset({"site-packages", "dist-packages"})
PYTHON_ECOSYSTEMS = frozenset({"pypi", "pip", "pipenv", "poetry", "uv", "python-pkg"})

_SOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_IDENTIFIER = re.compile(r"[\w@.+:/~^!-]{1,256}", re.ASCII)  # reporting.identifier
_PACKAGE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,254}[A-Za-z0-9])?")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){1,15}")
_NEWLINES = re.compile(r"\r\n|\r|\n")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
# Symbols have at most 16 segments; a longer reference is kept to 17, which still shows every affected prefix.
MAX_SEGMENTS = 17

# Helper modules whose functions load modules or reach attributes by name.
HELPER_ROOTS = frozenset({"importlib", "runpy", "sys", "operator", "builtins", "pkgutil", "pydoc"})
# Built-in names that count only when not bound in the file (or when reached through `builtins.`).
DYNAMIC_BUILTINS = frozenset({"__import__", "exec", "eval", "compile", "getattr", "vars", "globals", "locals"})
# Module loaders -> True when the first argument names the module (a literal is recorded).
IMPORTERS = {"importlib.import_module": True, "builtins.__import__": True, "importlib.__import__": True,
             "runpy.run_module": True, "runpy.run_path": False, "importlib.util.spec_from_file_location": False,
             "importlib.util.spec_from_loader": False, "importlib.util.module_from_spec": False,
             "pkgutil.resolve_name": True, "pydoc.locate": True}
CODE = frozenset({"builtins.exec", "builtins.eval", "builtins.compile"})
ATTRIBUTE_FUNCTIONS = frozenset({"builtins.getattr", "builtins.vars"})
# Accessors by name: operator helpers and the namespaces of the file itself (`globals()['parse']`).
ACCESSORS = frozenset({"operator.attrgetter", "operator.methodcaller", "builtins.globals", "builtins.locals"})
# Members that look up an attribute by name (`widgetlib.__dict__.get('parse')`).
NAME_LOOKUPS = frozenset({"__dict__", "__getattribute__", "__getattr__"})
# Modules whose loaders or code runners a lookup by name can reach (`getattr(builtins, name)`).
LOADERS = frozenset({"builtins", "importlib", "importlib.util", "runpy", "pkgutil", "pydoc"})
# sys.modules members that read or install a module by name; a membership test or key listing does neither.
MODULE_READERS = frozenset({"sys.modules.get", "sys.modules.setdefault", "sys.modules.pop", "sys.modules.__getitem__",
                            "sys.modules.__setitem__", "sys.modules.__delitem__"})
MODULE_NAMES = frozenset({"sys.modules.keys", "sys.modules.__contains__", "sys.modules.__len__"})
# PEP 695 type parameters (Python 3.12+) bind names like parameters do.
TYPE_PARAMS = tuple(getattr(ast, name) for name in ("TypeVar", "ParamSpec", "TypeVarTuple") if hasattr(ast, name))
CALL, BASE, VALUE = "call", "base", "value"


def normalize(name):
    """PEP 503 normalized distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


class Metadata:
    """Validated advisory symbol metadata and its (package, identifier) index."""

    def __init__(self, source, as_of, sha256, entries):
        self.source, self.as_of, self.sha256, self.entries = source, as_of, sha256, entries
        self.index = defaultdict(list)
        for entry in entries:
            for name in (entry["id"], *entry["aliases"]):
                if entry not in self.index[(entry["package"], name)]:
                    self.index[(entry["package"], name)].append(entry)

    def matches(self, package, identifiers):
        """Entries for a normalized package whose id or aliases meet `identifiers`, sorted by id."""
        found = {}
        for name in identifiers:
            for entry in self.index.get((package, name), ()):
                found[entry["id"]] = entry
        return [found[key] for key in sorted(found)]


def _string(value, pattern, limit=256):
    if not isinstance(value, str) or len(value) > limit or not pattern.fullmatch(value):
        raise ValueError()
    return value


def _list(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        raise ValueError()
    return value


def parse(doc, sha256):
    """Strictly validate a parsed metadata document. Raises ValueError without detail."""
    if (not isinstance(doc, dict) or set(doc) != {"version", "source", "as_of", "advisories"}
            or type(doc["version"]) is not int or doc["version"] != 1):
        raise ValueError()
    source = _string(doc["source"], _SOURCE)
    as_of = _string(doc["as_of"], _DATE)
    date.fromisoformat(as_of)
    entries, seen = [], set()
    for row in _list(doc["advisories"], 0, MAX_ADVISORIES):
        if not isinstance(row, dict) or set(row) != {"id", "aliases", "ecosystem", "package", "symbols"}:
            raise ValueError()
        advisory = _string(row["id"], _IDENTIFIER)
        aliases = [_string(alias, _IDENTIFIER) for alias in _list(row["aliases"], 0, MAX_ALIASES)]
        symbols = [_string(symbol, _SYMBOL) for symbol in _list(row["symbols"], 1, MAX_ENTRY_SYMBOLS)]
        if (not isinstance(row["ecosystem"], str) or row["ecosystem"].lower() != "pypi"
                or len(set(aliases)) != len(aliases) or len(set(symbols)) != len(symbols)):
            raise ValueError()
        package = normalize(_string(row["package"], _PACKAGE))
        # Only a duplicate primary id is ambiguous; records that share an alias (a CVE) are expected.
        if (package, advisory) in seen:
            raise ValueError()
        seen.add((package, advisory))
        entries.append({"id": advisory, "aliases": sorted(aliases), "package": package, "symbols": sorted(symbols)})
    return Metadata(source, as_of, sha256, entries)


def read(path):
    """Bounded bytes of a regular file and their SHA-256."""
    path = Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError()
    with path.open("rb") as stream:
        raw = stream.read(METADATA_LIMIT + 1)
    if len(raw) > METADATA_LIMIT:
        raise ValueError()
    return raw, hashlib.sha256(raw).hexdigest()


def load(path, directory):
    """Metadata from a trusted local file outside the scanned directory. Every failure is one fixed message."""
    try:
        if network_path(str(path)) or Path(path).resolve().is_relative_to(Path(directory).resolve()):
            raise ValueError()
        raw, digest = read(path)
        return parse(json.loads(raw, parse_constant=reject_constant), digest)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError):
        raise ValueError(MESSAGE) from None


def inside(path, folder):
    """True when `path` resolves inside `folder` (the ci workspace check)."""
    try:
        return network_path(str(path)) or Path(path).resolve().is_relative_to(Path(folder).resolve())
    except (OSError, ValueError, RuntimeError):
        return True


# Findings -----------------------------------------------------------------------------------------

def assessed(hit):
    """A Python dependency vulnerability advisory outside a container image."""
    package = hit.get("package")
    if (hit.get("category") != "sca" or hit.get("kind") != "vulnerability" or hit.get("risk_type") != "vulnerability"
            or hit.get("image_digest") or not isinstance(package, dict)):
        return False
    key = purl_key(package.get("purl"))
    ecosystem = package.get("ecosystem")
    return bool(key and key.startswith("pkg:pypi/")) or (
        isinstance(ecosystem, str) and ecosystem.lower() in PYTHON_ECOSYSTEMS)


def _scope(manifest):
    """The directory of a canonical manifest path, or None."""
    if not isinstance(manifest, str) or not manifest:
        return None
    parent = PurePosixPath(manifest).parent.as_posix()
    return parent if parent not in ("", "/") else "."


def _in_scope(path, scope):
    return scope == "." or path.startswith(scope + "/")


# Walk ---------------------------------------------------------------------------------------------

class Tree:
    """Analyzed .py files of one walk: relative path -> facts or failure token."""

    def __init__(self):
        self.facts = {}
        self.failed = {}
        self.folders = set()
        self.local = set()
        self.excluded = 0
        self.reasons = set()
        self.incomplete = False   # a failure not tied to one analyzed file: every scope is incomplete


def _venv(folder):
    try:
        (folder / "pyvenv.cfg").lstat()
        return True
    except OSError:
        return False


def walk(root):
    """Candidate files, walked folders, local module names and excluded entries. Follows no links."""
    tree = Tree()
    candidates = []
    if root.is_symlink() or not root.is_dir():
        tree.reasons.add("expected_directory")
        tree.incomplete = True
        return tree, candidates

    def failed(_exc):
        tree.reasons.add("walk_error")
        tree.incomplete = True

    for folder, dirs, files in os.walk(root, onerror=failed):
        base = Path(folder)
        relative = base.relative_to(root).as_posix()
        tree.folders.add(relative)
        kept = []
        for name in sorted(dirs):
            child = base / name
            if name in EXCLUDE or name in INSTALLED or child.is_symlink() or _venv(child):
                tree.excluded += 1
            else:
                kept.append(name)
        dirs[:] = kept
        python = False
        for name in sorted(files):
            path = base / name
            if path.suffix != ".py":
                continue
            python = True
            tree.local.add(path.stem)
            try:
                regular = stat.S_ISREG(path.lstat().st_mode)
            except OSError:
                regular = False
            if not regular:
                tree.excluded += 1
                continue
            if len(candidates) >= MAX_FILES:
                tree.reasons.add("file_limit")
                tree.incomplete = True
                return tree, candidates
            relative_path = path.relative_to(root).as_posix()
            if _SURROGATE.search(relative_path):
                # A name that is not valid UTF-8 cannot be written to the report; count it as not analyzed
                # in the scopes that contain it.
                tree.failed[relative_path] = "walk_error"
                tree.reasons.add("walk_error")
                continue
            candidates.append((relative_path, path))
        if python and relative != ".":
            # Every package directory above the file is importable, PEP 420 namespace packages included.
            tree.local.update(relative.split("/"))
    return tree, candidates


def source(path):
    """Decoded text of one file, or a fixed failure token. The same limits as the built-in checks."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(FILE_LIMIT + 1)
    except OSError:
        return None, "walk_error"
    if len(raw) > FILE_LIMIT:
        return None, "size_limit"
    try:
        return raw.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return None, "decode_error"


def syntax(text):
    """The module AST, or a fixed failure token. Warnings (invalid escapes) are never printed."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(text), None
    except RecursionError:
        return None, "recursion_limit"
    except (SyntaxError, ValueError):
        return None, "syntax_error"


# Per-file facts -----------------------------------------------------------------------------------

class Facts:
    """What one file binds, references and loads dynamically. No source text is kept."""
    __slots__ = ("refs", "imports", "code", "attributes", "accessor", "stars", "ambiguous", "exports", "wanted",
                 "local_star", "renames")

    def __init__(self):
        self.refs = []            # (qualname, position, line, column, ambiguous)
        self.imports = []         # literal module name, or None when not literal
        self.code = False
        self.attributes = set()   # qualnames reached through getattr, vars, __dict__ or __getattribute__
        self.accessor = False     # operator.attrgetter / methodcaller, globals(), locals() or vars()
        self.stars = set()        # tracked modules star-imported
        self.ambiguous = set()    # tracked qualnames of names that are also bound another way
        self.exports = {}         # name -> tracked qualnames bound by import (a local module re-exports them)
        self.wanted = set()       # names taken from local modules
        self.local_star = False   # a star import of a local module
        self.renames = set()      # (alias, name) pairs of renamed imports from local modules


class _Columns:
    """1-based character columns from UTF-8 byte offsets, with one offset table per non-ASCII line."""

    def __init__(self, text):
        self.lines = _NEWLINES.split(text)
        self.tables = {}

    def __call__(self, line, offset):
        if not 1 <= line <= len(self.lines):
            return offset + 1
        table = self.tables.get(line)
        if table is None:
            text = self.lines[line - 1]
            table = self.tables[line] = False if text.isascii() else [
                index for index, char in enumerate(text) for _ in range(len(char.encode("utf-8")))]
        if table is False:
            return offset + 1
        return (table[offset] if offset < len(table) else len(self.lines[line - 1])) + 1


def _position(node, parents):
    parent = parents.get(node)
    if isinstance(parent, ast.Call) and parent.func is node:
        return CALL
    if (isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and any(item is node for item in parent.decorator_list)):
        return CALL
    if isinstance(parent, ast.ClassDef) and any(item is node for item in parent.bases):
        return BASE
    return VALUE


def _name(node):
    """A literal absolute module name (`pkg:attr` read as `pkg.attr`), or None when it is not literal.

    A literal naming a helper module (`__import__('importlib')`) leads to a loader, so it is not literal either.
    """
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value and node.value[0] != "."):
        return None
    name = node.value.replace(":", ".")
    return None if name.partition(".")[0] in HELPER_ROOTS else name


def _literal(call):
    return _name(call.args[0]) if call is not None and call.args else None


def _membership(compare, node):
    return any(item is node and isinstance(op, (ast.In, ast.NotIn))
               for op, item in zip(compare.ops, compare.comparators))


def _by_name(found, module, key):
    """A lookup by name on a loader module (`getattr(builtins, name)`, `__builtins__['__import__']`)."""
    name = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None
    qualname = f"{module}.{name}" if name else None
    if name is None or qualname in IMPORTERS:
        found.imports.append(None)
    if module == "builtins" and (name is None or qualname in CODE):
        found.code = True


def _modules(found, qualname, top, parent, call):
    """sys.modules reads or installs a module by name, except in a membership test or a key listing."""
    if qualname == "sys.modules":
        if isinstance(parent, ast.Subscript) and parent.value is top:
            found.imports.append(_name(parent.slice))
        elif not (isinstance(parent, ast.Compare) and _membership(parent, top)):
            found.imports.append(None)
    elif qualname in MODULE_READERS and call is not None:
        found.imports.append(_literal(call))
    elif qualname not in MODULE_NAMES:
        found.imports.append(None)


def _dynamic(found, qualname, top, parent, call, lookups):
    """Record what a resolved reference loads, runs or looks up by name."""
    if qualname in IMPORTERS:
        found.imports.append(_literal(call) if IMPORTERS[qualname] else None)
    elif qualname == "sys.modules" or qualname.startswith("sys.modules."):
        _modules(found, qualname, top, parent, call)
    elif qualname in CODE:
        found.code = True
    elif qualname in ACCESSORS:
        found.accessor = True
    elif qualname == "builtins" and isinstance(parent, ast.Subscript) and parent.value is top:
        _by_name(found, "builtins", parent.slice)   # __builtins__ is a dict outside __main__
    elif qualname == "builtins.get" and call is not None:
        _by_name(found, "builtins", call.args[0] if call.args else None)
    elif qualname in ATTRIBUTE_FUNCTIONS and call is not None:
        if call.args:
            lookups.append((qualname, call))
        else:
            found.accessor = True   # vars() is locals()


NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef,
                 ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _bound_names(node):
    """Names one binding node introduces in its own scope."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                         ast.MatchAs, ast.MatchStar)) or isinstance(node, TYPE_PARAMS):
        return [node.name] if node.name else []
    if isinstance(node, ast.Name):
        return [node.id] if isinstance(node.ctx, (ast.Store, ast.Del)) else []
    if isinstance(node, ast.MatchMapping):
        return [node.rest] if node.rest else []
    if isinstance(node, ast.Import):
        return [a.asname or a.name.partition(".")[0] for a in node.names]
    if isinstance(node, ast.ImportFrom):
        return [a.asname or a.name for a in node.names if a.name != "*"]
    return []


def facts(module, text, roots, local):
    """Collect bindings, resolved references and dynamic constructs with ast.walk; no recursion."""
    columns = _Columns(text)
    parents, annotations = {}, set()
    imported, other = defaultdict(set), set()
    local_bound = set()
    module_bound = set()  # names bound in module scope, which hide a builtin everywhere in the file
    nested = {}           # node -> inside a function, lambda, class or comprehension scope
    found = Facts()
    for node in ast.walk(module):
        inner = nested.get(node, False) or isinstance(node, NESTED_SCOPES)
        for child in ast.iter_child_nodes(node):
            parents[child] = node
            nested[child] = inner
        annotation = None
        if isinstance(node, ast.arg):
            other.add(node.arg)
            annotation = node.annotation
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            other.add(node.name)
            annotation = node.returns
        elif isinstance(node, ast.AnnAssign):
            annotation = node.annotation
        elif isinstance(node, ast.ClassDef):
            other.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            other.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            other.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            other.update(node.names)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            other.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            other.add(node.rest)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.partition(".")[0]
                target = alias.name if alias.asname else name
                imported[name].add(target)
                if alias.name.partition(".")[0] in local:
                    local_bound.add(name)
        elif isinstance(node, ast.ImportFrom):
            module_name = node.module or ""
            is_local = node.level > 0 or module_name.partition(".")[0] in local
            prefix = "." * node.level + module_name
            for alias in node.names:
                if alias.name == "*":
                    if node.level == 0 and module_name.partition(".")[0] in roots:
                        found.stars.add(module_name)
                    if is_local:
                        found.local_star = True
                    continue
                name = alias.asname or alias.name
                imported[name].add(f"{prefix}.{alias.name}" if module_name else prefix + alias.name)
                if is_local:
                    found.wanted.add(alias.name)
                    local_bound.add(name)
                    if name != alias.name:
                        found.renames.add((name, alias.name))
        elif isinstance(node, TYPE_PARAMS):
            other.add(node.name)
        if isinstance(node, ast.Global):
            module_bound.update(node.names)
        elif not nested.get(node, False):
            module_bound.update(_bound_names(node))
        if annotation is not None:
            # Names in an annotation are types, but a call written in one runs when the annotation is evaluated.
            stack = [(annotation, False)]
            while stack:
                item, called = stack.pop()
                called = called or isinstance(item, ast.Call)
                if not called:
                    annotations.add(item)
                stack.extend((child, called) for child in ast.iter_child_nodes(item))

    # Absolute imports of tracked roots; relative imports start with "." and never match a root.
    bindings = {}
    for name, targets in imported.items():
        tracked = sorted(t for t in targets if t.partition(".")[0] in roots)
        if tracked:
            bindings[name] = tracked
            found.exports[name] = frozenset(tracked)
            if len(targets) > 1 or name in other:
                found.ambiguous.update(tracked)
    ambiguous = {name for name, targets in imported.items()
                 if name in bindings and (len(targets) > 1 or name in other)}
    # A builtin's name bound only inside a function, class or comprehension leaves the real builtin in use
    # elsewhere in the file, so it stays dynamic; a module-level binding or a `global` name hides it.
    for name in DYNAMIC_BUILTINS - bindings.keys() - module_bound:
        bindings[name] = ["builtins." + name]
    if "__builtins__" not in bindings and "__builtins__" not in module_bound:
        bindings["__builtins__"] = ["builtins"]

    resolved = {}
    lookups = []
    for node in ast.walk(module):
        if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
            continue
        local_module = node.id in local_bound
        targets = bindings.get(node.id)
        if not targets and not local_module:
            continue
        top, parts = node, []
        while isinstance(parent := parents.get(top), ast.Attribute) and parent.value is top:
            parts.append(parent.attr)
            top = parent
        if local_module:
            found.wanted.update(parts)
        if not targets or top in annotations:
            continue
        position = _position(top, parents)
        parent = parents.get(top)
        call = parent if position == CALL and isinstance(parent, ast.Call) else None
        column = columns(top.lineno, top.col_offset)
        for target in targets:
            qualname = ".".join([*target.split("."), *parts[:MAX_SEGMENTS]][:MAX_SEGMENTS])
            resolved.setdefault(top, []).append(qualname)
            found.refs.append((qualname, position, top.lineno, column, node.id in ambiguous))
            _dynamic(found, qualname, top, parent, call, lookups)
            # widgetlib.__dict__['parse'], widgetlib.Parser.__dict__.get('feed'), widgetlib.__getattribute__('parse')
            index = next((i for i, part in enumerate(parts[:MAX_SEGMENTS]) if part in NAME_LOOKUPS), None)
            if index is not None:
                owner = ".".join([*target.split("."), *parts[:index]][:MAX_SEGMENTS])
                found.attributes.add(owner)
                if owner in LOADERS:
                    _by_name(found, owner, None)
    for qualname, call in lookups:
        first = call.args[0]
        # getattr(widgetlib.Parser(), name) reaches members of an instance of the resolved class.
        target = first.func if isinstance(first, ast.Call) else first
        owners = resolved.get(target, ())
        found.attributes.update(owners)
        key = call.args[1] if qualname == "builtins.getattr" and len(call.args) > 1 else None
        for owner in owners:
            if owner in LOADERS:
                _by_name(found, owner, key)
    return found


# Decision -----------------------------------------------------------------------------------------

def _prefixes(qualname):
    parts = qualname.split(".")
    return [".".join(parts[:i]) for i in range(1, len(parts))]


def decide(tree, scope, symbols):
    """Status inputs for one (scope, symbols) pair: calls, reasons and the number of analyzed files."""
    reasons = set()
    if scope is None:
        return [], {"no_manifest"}, 0
    if scope not in tree.folders:
        reasons.add("manifest_not_found")
    if tree.incomplete:
        reasons.add("analysis_incomplete")
    files = [(path, item) for path, item in sorted(tree.facts.items()) if _in_scope(path, scope)]
    failed = [path for path in tree.failed if _in_scope(path, scope)]
    if failed:
        reasons.add("analysis_incomplete")
    if not files and not failed and "manifest_not_found" not in reasons:
        reasons.add("no_source_files")
    if not symbols:
        return [], reasons, len(files)
    prefixes = {p for symbol in symbols for p in _prefixes(symbol)}
    near = symbols | prefixes
    roots = {symbol.partition(".")[0] for symbol in symbols}

    def under(qualname):
        return any(p in symbols for p in _prefixes(qualname))

    def related(qualname):
        return qualname in near or under(qualname)

    calls = set()
    wanted, local_star = set(), False
    for path, item in files:
        for qualname, position, line, column, ambiguous in item.refs:
            if ambiguous:
                if related(qualname):
                    reasons.add("ambiguous_binding")
            elif position == CALL and qualname in symbols:
                calls.add((path, line, column, qualname))
            elif position == VALUE and qualname in near:
                reasons.add("indirect_reference")
            elif ((position in (CALL, BASE) and qualname in prefixes and "." in qualname)
                  or (position == BASE and qualname in symbols) or under(qualname)):
                reasons.add("member_access")
        for literal in item.imports:
            if literal is None or literal in near or literal.partition(".")[0] in roots:
                reasons.add("dynamic_import")
        if item.code:
            reasons.add("dynamic_code")
        if (any(related(q) for q in item.attributes)
                or (item.accessor and any(q.partition(".")[0] in roots for qs in item.exports.values() for q in qs))):
            reasons.add("dynamic_attribute")
        if any(related(m) for m in item.stars):
            reasons.add("star_import")
        if any(related(q) for q in item.ambiguous):
            reasons.add("ambiguous_binding")
        wanted |= item.wanted
        local_star = local_star or item.local_star
    if wanted or local_star:
        # A local module that re-exports an affected name can sit outside the scope (a shared root module).
        exporters = {name for item in tree.facts.values() for name, qs in item.exports.items()
                     if any(related(q) for q in qs)}
        # Follow renames through local modules (`from compat import parse as load`), breadth first.
        aliases = defaultdict(set)
        for item in tree.facts.values():
            for alias, name in item.renames:
                aliases[name].add(alias)
        pending = list(exporters)
        while pending:
            for alias in aliases.pop(pending.pop(), ()):
                if alias not in exporters:
                    exporters.add(alias)
                    pending.append(alias)
        if exporters & wanted or (exporters and local_star):
            reasons.add("reexport")
    if tree.local & roots:
        reasons.add("shadowed_module")
    return sorted(calls), reasons, len(files)


def _evidence(scope, files, metadata, advisories, symbols, calls, reasons):
    status = "observed" if calls else "unknown" if reasons else "not_observed"
    return {"status": status, "analysis": ANALYSIS, "scope": scope, "files": files,
            "metadata": None if metadata is None else {
                "source": metadata.source, "as_of": metadata.as_of, "advisories": advisories[:MAX_FINDING_ADVISORIES]},
            "symbols": sorted(symbols)[:MAX_SYMBOLS], "symbol_count": len(symbols),
            "calls": [{"symbol": q, "path": path, "line": line, "column": column}
                      for path, line, column, q in calls[:MAX_CALLS]],
            "call_count": len(calls), "reasons": [] if status == "not_observed" else sorted(reasons)}


def analyze(root, roots):
    """Walk once and collect facts for every analyzable file."""
    tree, candidates = walk(Path(root))
    for relative, path in candidates:
        text, failure = source(path)
        module = None
        if failure is None:
            module, failure = syntax(text)
        if failure is None:
            try:
                tree.facts[relative] = facts(module, text, roots, tree.local)
            except RecursionError:
                failure = "recursion_limit"
        if failure is not None:
            tree.failed[relative] = failure
            tree.reasons.add(failure)
    return tree


def assess(findings, root, metadata):
    """Set `reachability` on every assessed finding in place and return the report summary."""
    selected = [hit for hit in findings if assessed(hit)]
    joined = []
    for hit in selected:
        identifiers = {hit["rule"], *(hit.get("aliases") or [])}
        entries = metadata.matches(normalize(str(hit["package"].get("name", ""))), identifiers)
        joined.append((hit, entries, frozenset(s for entry in entries for s in entry["symbols"])))
    summary = {"version": 1, "ecosystem": "pypi",
               "metadata": {"source": metadata.source, "as_of": metadata.as_of, "sha256": metadata.sha256,
                            "advisories": len(metadata.entries)},
               "coverage": {"status": "skipped", "files": 0, "excluded": 0, "failed": 0,
                            "reasons": ["no_python_findings"]},
               "counts": dict.fromkeys(STATUSES, 0)}
    if not selected:
        return summary
    roots = HELPER_ROOTS | {symbol.partition(".")[0] for _, _, symbols in joined for symbol in symbols}
    tree = analyze(root, roots)
    cache = {}
    for hit, entries, symbols in joined:
        scope = _scope(hit.get("manifest"))
        key = scope, symbols
        if key not in cache:
            cache[key] = decide(tree, scope, symbols)
        calls, reasons, files = cache[key]
        reasons = set(reasons)
        if not entries:
            reasons.add("no_symbol_metadata")
        hit["reachability"] = _evidence(scope, files, metadata if entries else None,
                                        [entry["id"] for entry in entries], symbols, calls, reasons)
        summary["counts"][hit["reachability"]["status"]] += 1
    summary["coverage"] = {"status": "partial" if tree.reasons else "complete", "files": len(tree.facts),
                           "excluded": tree.excluded, "failed": len(tree.failed), "reasons": sorted(tree.reasons)}
    return summary

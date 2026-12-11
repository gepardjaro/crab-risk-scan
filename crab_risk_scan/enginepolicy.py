"""Engine discovery policy: where external engines may come from, which versions may run, and which Mojo
grammar libraries CRAB may load.

Without a policy file nothing changes (`auto`). The operator's policy is a file at a fixed system
location; `CRAB_ENGINE_POLICY` and `--engine-policy` add policies that can only narrow it: the
strictest mode wins, and a location, version or grammar must be approved by every policy that
restricts it. Under `managed`, engines run only from approved installation roots; `strict` also
requires the verified engine manifest (#92). PATH, CRAB_ENGINE_DIR and explicit paths cannot widen
either mode. Diagnostics are fixed text naming a policy source or an engine, never a path or file
content. Standard library only.
"""
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import integrity, trustfiles

VERSION = 1
ENVIRONMENT = "CRAB_ENGINE_POLICY"
MODES = ("auto", "managed", "strict")
KEYS = {"version", "discovery", "roots", "versions", "manifest", "mojo_grammar"}
POLICY_LIMIT = 64 * 1024
ROOT_LIMIT = 64
VERSION_LIMIT = 32
GRAMMAR_DIGEST_LIMIT = 64
GRAMMAR_LIMIT = 64 * 1024 * 1024
INVALID = "engine_policy_invalid"
UNAPPROVED = "engine_location_unapproved"
ESCAPES = "engine_link_escapes"
UNPROTECTED = "engine_unprotected"
NOT_APPROVED = "version_not_approved"
MISMATCH = "version_mismatch"
# Fail an engine even under --engines auto: an installation in an approved root that cannot be
# trusted, or a version the operator did not approve, is not an optional engine that is absent.
FAILURES = frozenset({ESCAPES, UNPROTECTED, NOT_APPROVED, MISMATCH})
PROBLEMS = {UNAPPROVED: "it is outside the approved installation roots",
            ESCAPES: "a link, junction or reparse point on its path leaves the approved root",
            UNPROTECTED: "its installation can be changed by other users",
            NOT_APPROVED: "its version is not approved",
            MISMATCH: "its probed version differs from the pinned version",
            "not_installed": "its installation is missing or not a regular executable"}
_SYSTEM = object()
_VERSION_TEXT = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_LIBRARY = ".dll" if os.name == "nt" else ".dylib" if sys.platform == "darwin" else ".so"


class PolicyError(ValueError):
    """An engine policy is unreadable or invalid, or contradicts another engine setting. Fixed text."""
    reason = INVALID


class Blocked(integrity.IntegrityError):
    """The engine policy refuses one engine. `reason` is a stable report identifier."""

    def __init__(self, tool, reason):
        super().__init__(reason, f"engine policy: {tool}: {PROBLEMS[reason]}")


class Guard:
    """Runs before every launch under a managed or strict policy: `check` approves the engine again (raising
    integrity.IntegrityError), and the engine child's PATH is `search_path` instead of the inherited one."""

    def __init__(self, check, search_path):
        self.check = check
        self.search_path = search_path

    def __call__(self):
        self.check()


def _within(path, root):
    """Component-wise containment of two normalized paths; case-insensitive where the platform is."""
    path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _shared(info):
    """POSIX: an account other than root or this user owns the entry, or group or others may write to it."""
    return info.st_uid not in (0, os.geteuid()) or bool(info.st_mode & 0o022)


@dataclass(frozen=True)
class EnginePolicy:
    """The effective policy: the intersection of every loaded policy file.

    `roots`, `versions` and `grammars` hold one entry per policy that sets the key, so each policy's
    restriction applies on its own; an empty tuple means no policy restricts it."""
    mode: str = "auto"
    roots: tuple = ()
    versions: tuple = ()
    grammars: tuple = ()
    manifest: str | None = None
    sources: tuple = ()

    @property
    def active(self):
        return bool(self.sources)

    @property
    def restricts(self):
        """Managed or strict: discovery and execution follow the policy."""
        return self.mode != "auto"

    def _root(self, path):
        """The innermost approved root that contains `path` lexically, or None unless every root list does."""
        found = []
        for roots in self.roots:
            matches = [root for root in roots if _within(path, root)]
            if not matches:
                return None
            found += matches
        return max(found, key=len) if found else None

    def candidates(self, relatives):
        """`root/relative` for every approved root in policy order (system policy first), without repeats."""
        seen = []
        for roots in self.roots:
            for root in roots:
                for relative in relatives:
                    candidate = Path(root, *relative.split("/"))
                    if candidate not in seen:
                        seen.append(candidate)
                        yield candidate

    def search_path(self):
        """PATH for an engine child: the approved roots' bin folders, then the operating system's folders."""
        folders = []
        for roots in self.roots:
            for root in roots:
                folder = os.path.join(root, "bin")
                if folder not in folders and self._root(folder) is not None:
                    folders.append(folder)
        if os.name == "nt":
            system = os.environ.get("SYSTEMROOT", r"C:\Windows")
            folders += [os.path.join(system, "System32"), system]
        else:
            folders += [folder for folder in os.defpath.split(os.pathsep) if folder]
        return os.pathsep.join(folders)

    def guard(self, check):
        return Guard(check, self.search_path())

    def approve(self, path, role="executable"):
        """None if `path` may be used under this policy, else the reason it is blocked. Nothing is executed.

        Network and device paths are refused before any access. The path must lie inside a root of every
        policy that lists roots. Windows refuses a reparse point anywhere on the path, ancestors included,
        and compares canonical forms, so 8.3 and case aliases cannot leave a root. POSIX follows a link only
        when its target stays inside the same root, and requires the root and the folders above it to be
        protected (integrity.protected) and every folder below it and the file to belong to root or this
        user without group or other write access. `role` is executable (a regular .exe on Windows, an
        executable file on POSIX), module (a regular .psd1), file or directory."""
        text = os.fspath(path)
        if trustfiles.network_path(text) or not os.path.isabs(text) or os.path.normpath(text) != text:
            return UNAPPROVED
        root = self._root(text)
        if root is None:
            return UNAPPROVED
        try:
            reason = _walk_windows(text, root) if os.name == "nt" else _walk_posix(text, root)
            if reason is not None:
                return reason
            info = os.stat(text)
        except OSError:
            return "not_installed"
        if role == "directory":
            usable = stat.S_ISDIR(info.st_mode)
        elif role == "module":
            usable = stat.S_ISREG(info.st_mode) and text.lower().endswith(".psd1")
        elif role == "executable":
            usable = stat.S_ISREG(info.st_mode) and (text.lower().endswith(".exe") if os.name == "nt"
                                                     else os.access(text, os.X_OK))
        else:
            usable = stat.S_ISREG(info.st_mode)
        return None if usable else "not_installed"

    def version_reason(self, tool, version):
        """None if every policy that lists versions approves `version` of `tool`, else version_not_approved."""
        return None if all(version in allowed.get(tool, ()) for allowed in self.versions) else NOT_APPROVED

    def manifest_path(self, given):
        """The engine manifest a scan uses: under managed or strict the policy's manifest, which a flag or
        CRAB_ENGINE_MANIFEST may only repeat; strict without any manifest is a configuration error."""
        if not self.restricts:
            return given
        if self.manifest is not None:
            if given is not None and not _same_file(given, self.manifest):
                raise PolicyError("engine policy: --engine-manifest or CRAB_ENGINE_MANIFEST names another manifest "
                                  "than the engine policy")
            return self.manifest
        if self.mode == "strict" and given is None:
            raise PolicyError("strict engine policy requires an engine manifest")
        return given

    def manifest_reason(self, manifest, tool=None):
        """Why an engine manifest's installation may not run under this policy, or None: its installation and
        PowerShell runtime folders, and in strict mode every file a recorded link resolves to (a virtual
        environment's base interpreter), must be approved. Covers one tool's record, or all of them."""
        if not self.restricts:
            return None
        records = manifest.engines.values() if tool is None else [manifest.engines[tool]]
        paths = [(manifest.installation, "directory")]
        for record in records:
            if record.get("runtime"):
                paths.append((record["runtime"]["root"], "directory"))
            if self.mode == "strict":
                paths += [(entry["resolved"], "file") for tree in record["trees"].values()
                          for entry in (tree or {}).values() if "resolved" in entry]
        for path, role in paths:
            if reason := self.approve(path, role):
                return reason
        return None

    def check_manifest(self, manifest):
        """Raise PolicyError when the manifest's installation cannot run under this policy."""
        if self.manifest_reason(manifest) is not None:
            raise PolicyError("engine policy: the engine manifest records an installation outside the approved "
                              "roots, behind a link or changeable by other users")

    def approve_grammar(self, path):
        """The bytes of a `--mojo-grammar` library that every policy listing digests approves. Under managed
        or strict, a policy without `mojo_grammar` approves none. Read once, as a local regular file of at
        most 64 MiB. Returns None without a restricting policy. Raises PolicyError."""
        if not self.restricts:
            return None
        if not self.grammars:
            raise PolicyError("--mojo-grammar under a managed or strict engine policy requires approved digests "
                              "(mojo_grammar)")
        data = _read_grammar(path)
        digest = hashlib.sha256(data).hexdigest()
        if any(digest not in allowed for allowed in self.grammars):
            raise PolicyError("engine policy: the Mojo grammar does not match an approved digest")
        return data

    @contextlib.contextmanager
    def private_grammar(self, path):
        """The grammar library to load. Under managed or strict, a copy of the approved bytes in a new private
        folder, so the operator's path is never loaded and cannot change after the check."""
        if path is None or not self.restricts:
            yield path
            return
        data = self.approve_grammar(path)
        folder = tempfile.mkdtemp(prefix="crab-grammar-")
        try:
            copy = Path(folder, "mojo-grammar" + _LIBRARY)
            handle = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o700)
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
            yield copy
        finally:
            # Windows keeps a loaded library locked: its copy stays in the private folder until reboot cleanup.
            shutil.rmtree(folder, ignore_errors=True)


NO_POLICY = EnginePolicy()


def _same_file(first, second):
    first, second = os.path.abspath(first), os.path.abspath(second)
    if os.path.normcase(first) == os.path.normcase(second):
        return True
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _walk_windows(text, root):
    current = Path(text)
    checked = Path(current.anchor)
    for part in current.parts[1:]:
        checked = checked / part
        if os.lstat(checked).st_file_attributes & trustfiles.REPARSE_POINT:
            return ESCAPES
    return None if _within(os.path.realpath(text), root) else UNAPPROVED


def _walk_posix(text, root):
    if os.path.realpath(root) != root:
        return ESCAPES
    if not integrity.protected(root):
        return UNPROTECTED
    current = root
    for part in Path(text).relative_to(root).parts:
        current = os.path.join(current, part)
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in (0, os.geteuid()):
                return UNPROTECTED
            if not _within(os.path.realpath(current), root):
                return ESCAPES
        elif _shared(info):
            return UNPROTECTED
    real = os.path.realpath(text)
    if not _within(real, root):
        return ESCAPES
    current = root
    for part in Path(real).relative_to(root).parts:
        current = os.path.join(current, part)
        if _shared(os.lstat(current)):
            return UNPROTECTED
    return None


def _read_grammar(path):
    text = os.fspath(path)
    if trustfiles.network_path(text) or not os.path.isabs(text):
        raise PolicyError("--mojo-grammar must be an absolute local path")
    try:
        handle = os.open(text, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(handle, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise PolicyError("--mojo-grammar must be a regular file")
            data = stream.read(GRAMMAR_LIMIT + 1)
    except OSError as exc:
        raise PolicyError(f"--mojo-grammar cannot be read ({type(exc).__name__})") from None
    if len(data) > GRAMMAR_LIMIT:
        raise PolicyError("--mojo-grammar is larger than 64 MiB")
    return data


def system_policy_path():
    """The fixed location of the operator's policy; never taken from the environment."""
    return trustfiles.system_path("engine-policy.json")


def load(paths=(), *, environ=None, system_path=_SYSTEM, target=None, workspace=None):
    """Load the system policy, `CRAB_ENGINE_POLICY` and `paths` into their effective policy. Raises PolicyError.

    A missing system file means no system policy. The other files must exist, and are refused when they
    lie inside the scanned directory `target` or the CI `workspace`; CRAB_ENGINE_POLICY must be absolute."""
    environ = os.environ if environ is None else environ
    folders = [(Path(folder), label) for folder, label in ((target, "the scanned directory"),
                                                            (workspace, "the CI workspace")) if folder]
    loaded = []
    system = system_policy_path() if system_path is _SYSTEM else system_path
    if system is not None:
        item = _read(system, "system engine policy", system=True)
        if item is not None:
            loaded.append(item)
    sources = []
    if environ.get(ENVIRONMENT):
        sources.append((environ[ENVIRONMENT], ENVIRONMENT))
    sources += [(path, f"--engine-policy {index}") for index, path in enumerate(paths or (), 1)]
    for path, source in sources:
        trustfiles.check_local(path, source, PolicyError)
        if source == ENVIRONMENT and not os.path.isabs(path):
            raise PolicyError(f"{source}: the path must be absolute")
        for folder, label in folders:
            if _within(os.path.abspath(path), os.path.abspath(folder)) or \
                    _within(os.path.realpath(path), os.path.realpath(folder)):
                raise PolicyError(f"{source}: an engine policy inside {label} is refused")
        loaded.append(_read(Path(path), source, system=False))
    return combine(loaded)


def combine(loaded):
    """The effective policy of validated policies (see `validate`)."""
    if not loaded:
        return NO_POLICY
    manifests = {os.path.normcase(item["manifest"]) for item in loaded if item["manifest"]}
    if len(manifests) > 1:
        raise PolicyError("engine policies name different engine manifests")
    return EnginePolicy(mode=max((item["discovery"] for item in loaded), key=MODES.index),
                        roots=tuple(item["roots"] for item in loaded if item["roots"] is not None),
                        versions=tuple(item["versions"] for item in loaded if item["versions"] is not None),
                        grammars=tuple(item["mojo_grammar"] for item in loaded if item["mojo_grammar"] is not None),
                        manifest=next((item["manifest"] for item in loaded if item["manifest"]), None),
                        sources=tuple(item["source"] for item in loaded))


def _read(path, source, *, system):
    data = trustfiles.read_limited(path, source, PolicyError, system=system, limit=POLICY_LIMIT)
    if data is None:
        return None
    if len(data) > POLICY_LIMIT:
        raise PolicyError(f"{source}: larger than 64 KiB")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=trustfiles.unique,
                              parse_constant=trustfiles.reject_constant)
    except ValueError:
        raise PolicyError(f"{source}: not valid JSON, or has a duplicate key or a non-finite number") from None
    return validate(document, source)


def _root(value):
    """An absolute, normalized, local and canonical folder: no root is itself a link or an alias."""
    return (isinstance(value, str) and not trustfiles.network_path(value) and os.path.isabs(value)
            and os.path.normpath(value) == value and os.path.realpath(value) == value)


def validate(document, source="engine policy"):
    """Check a parsed policy document and return its normalized content. Raises PolicyError."""
    from .engines import TOOLS

    def fail(problem):
        raise PolicyError(f"{source}: {problem}")

    if not isinstance(document, dict):
        fail("expected a JSON object")
    if set(document) - KEYS:
        fail("has an unknown key")
    if type(document.get("version")) is not int or document["version"] != VERSION:
        fail("version must be 1")
    mode = document.get("discovery")
    if mode not in MODES:
        fail("discovery must be auto, managed or strict")
    if mode == "auto" and set(document) != {"version", "discovery"}:
        fail("an auto policy has only version and discovery")
    roots = versions = grammars = manifest = None
    if mode != "auto":
        roots = document.get("roots")
        if not isinstance(roots, list) or len(roots) > ROOT_LIMIT or not all(map(_root, roots)):
            fail(f"roots must list at most {ROOT_LIMIT} absolute, normalized local folders that are not links")
        roots = tuple(roots)
    if "versions" in document:
        versions = document["versions"]
        if not isinstance(versions, dict) or any(tool not in TOOLS for tool in versions) or not all(
                isinstance(items, list) and len(items) <= VERSION_LIMIT
                and all(isinstance(item, str) and _VERSION_TEXT.fullmatch(item) for item in items)
                for items in versions.values()):
            fail(f"versions must map engine names ({', '.join(TOOLS)}) to lists of version strings")
        versions = {tool: frozenset(items) for tool, items in versions.items()}
    if "mojo_grammar" in document:
        grammars = document["mojo_grammar"]
        if not isinstance(grammars, list) or len(grammars) > GRAMMAR_DIGEST_LIMIT or not all(
                isinstance(item, str) and _DIGEST.fullmatch(item) for item in grammars):
            fail("mojo_grammar must list lowercase SHA-256 hex digests")
        grammars = frozenset(grammars)
    if "manifest" in document:
        manifest = document["manifest"]
        if mode != "strict":
            fail("manifest is allowed only in a strict policy")
        if not isinstance(manifest, str) or trustfiles.network_path(manifest) or not os.path.isabs(manifest) \
                or os.path.normpath(manifest) != manifest:
            fail("manifest must be an absolute, normalized local path")
    return {"discovery": mode, "roots": roots, "versions": versions, "mojo_grammar": grammars,
            "manifest": manifest, "source": source}

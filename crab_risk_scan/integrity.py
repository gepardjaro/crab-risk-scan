"""Engine integrity manifests: the files CRAB's verified installer wrote, checked before every engine launch.

`engines install --manifest FILE` records what the installer wrote from checksum-verified downloads,
hash-locked wheels and verified modules. With `--engine-manifest FILE` (strict mode), each probe and
scan launch first compares the engine's complete installation with that record and never falls back
to another executable. Diagnostics name the engine, the component and a fixed problem only: file
names, link targets and manifest values can carry attacker-chosen text. Standard library only.
"""
import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

KIND = "crab-engine-manifest"
VERSION = 1
ENVIRONMENT = "CRAB_ENGINE_MANIFEST"
MANIFEST_LIMIT = 64 * 1024 * 1024
ENTRY_LIMIT = 200_000
DEPTH_LIMIT = 64
HASH_LIMIT = 8 * 1024 ** 3
REMEDY = "reinstall it with `crab-risk-scan engines install --manifest FILE` or restore the installation"
_HEX = set("0123456789abcdef")
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class IntegrityError(ValueError):
    """An engine or manifest failed verification. `reason` is a stable report identifier."""

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


def _invalid(problem):
    return IntegrityError("manifest_invalid", f"engine manifest: {problem}")


def local_path(path):
    """True unless the path names a network share or device, decided without touching the file system."""
    text = os.fspath(path)
    return not (len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/")


def _exposed(info):
    """POSIX: another account can change the entry, because it belongs to neither root nor this user or its
    group or other users may write to it. Strict mode applies this to every recorded file and folder."""
    return os.name == "posix" and (info.st_uid not in (0, os.geteuid()) or bool(info.st_mode & 0o022))


def protected(path):
    """POSIX: True if the file and every directory above it, by name and after resolving links, belong to
    root or this user and cannot be changed by others (sticky directories such as /tmp excepted)."""
    if os.name != "posix":
        return True
    absolute = os.path.abspath(path)
    seen = set()
    for start in (absolute, os.path.realpath(absolute)):
        current = start
        while current not in seen:
            seen.add(current)
            try:
                info = os.lstat(current)
            except OSError:
                return False
            # A link's own mode is meaningless and a sticky folder lets others add only their own entries:
            # for both, only the owner counts.
            exempt = stat.S_ISLNK(info.st_mode) or stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
            if info.st_uid not in (0, os.geteuid()) or not exempt and _exposed(info):
                return False
            parent = os.path.dirname(current)
            if parent == current:
                break
            current = parent
    return True


def _inside(path, root):
    path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def disjoint(root, target):
    """Neither tree contains the other (compared after resolving links)."""
    if target is None:
        return True
    root, target = os.path.realpath(root), os.path.realpath(target)
    return not _inside(root, target) and not _inside(target, root)


@dataclass
class Budget:
    entries: int = 0
    hashed: int = 0

    def entry(self):
        self.entries += 1
        if self.entries > ENTRY_LIMIT:
            raise IntegrityError("integrity_failed", "engine integrity: the installation exceeds the entry limit")

    def bytes(self, size):
        self.hashed += size
        if self.hashed > HASH_LIMIT:
            raise IntegrityError("integrity_failed", "engine integrity: the installation exceeds the size limit")


def _kind(info):
    if stat.S_ISLNK(info.st_mode):
        return "link"
    if getattr(info, "st_file_attributes", 0) & _REPARSE:
        return "reparse"
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "special"


def _digest(path, info, budget):
    """SHA-256 of a regular file, read through a handle that is the listed file and has no other name."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    handle = os.open(path, flags)
    with os.fdopen(handle, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) \
                or opened.st_nlink != 1:
            raise ValueError("replaced")
        budget.bytes(opened.st_size)
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest(), opened.st_size


def _file(path, budget):
    info = os.lstat(path)
    if _kind(info) != "file":
        raise ValueError("not a regular file")
    sha256, size = _digest(path, info, budget)
    return {"type": "file", "sha256": sha256, "size": size}


def _walk(root, budget):
    """Yield (relative POSIX path, path, lstat) for every entry below `root`, without following links."""
    stack = [(Path(root), PurePosixPath(), 0)]
    while stack:
        folder, relative, depth = stack.pop()
        if depth > DEPTH_LIMIT:
            raise IntegrityError("integrity_failed", "engine integrity: the installation exceeds the depth limit")
        with os.scandir(folder) as entries:
            for entry in entries:
                budget.entry()
                path, name = Path(entry.path), relative / entry.name
                info = os.lstat(path)
                yield name.as_posix(), path, info
                if _kind(info) == "dir":
                    stack.append((path, name, depth + 1))


def _link(path, root, budget):
    """A link stays inside its tree, or ends at a regular file outside it whose digest is recorded."""
    record = {"type": "link", "target": os.readlink(path)}
    resolved = os.path.realpath(path)
    if not _inside(resolved, os.path.realpath(root)):
        info = os.stat(resolved)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("link outside the tree")
        record["resolved"] = resolved
        record.update({key: value for key, value in _file(resolved, budget).items() if key != "type"})
    elif not os.path.exists(resolved):
        raise ValueError("dangling link")
    return record


def snapshot(root, budget=None):
    """Record a tree: files with SHA-256 and size, directories, and links with their targets."""
    budget = budget or Budget()
    tree = {}
    for relative, path, info in _walk(root, budget):
        kind = _kind(info)
        if kind == "file":
            sha256, size = _digest(path, info, budget)
            tree[relative] = {"type": "file", "sha256": sha256, "size": size}
        elif kind == "dir":
            tree[relative] = {"type": "dir"}
        elif kind == "link":
            tree[relative] = _link(path, root, budget)
        else:
            raise ValueError("unsupported entry")
    return tree


@dataclass(frozen=True)
class Trusted:
    executable: Path
    module_manifest: Path | None = None


class Manifest:
    """A loaded, validated manifest."""

    def __init__(self, document, path):
        self.document = document
        self.path = path
        self.installation = document["installation"]
        self.engines = document["engines"]

    def verify(self, tool, layout, lock, target=None, *, check_bin=True):
        """Verify one engine before a launch; return what to run. Raises IntegrityError.

        `layout` comes from CRAB's code: the record must cover exactly the files and trees the installer
        writes. The shared bin folder must hold only recorded files, because a planted library next to an
        executable can be loaded by it. `check_bin=False` skips that listing while a refresh adds engines.
        Folder protection is rechecked every time: the installation and runtime folders with every folder
        above them, and every folder from the installation down to bin and each tree root, which must be
        real directories. This narrows, but cannot close, the window between this check and the launch."""
        record = self.engines.get(tool)
        if record is None:
            raise IntegrityError("not_in_manifest", f"engine integrity: {tool} is not recorded in the engine manifest; "
                                                    "install it with `crab-risk-scan engines install --manifest FILE`")
        if record["lock"] != lock:
            raise IntegrityError("manifest_outdated", f"engine integrity: {tool} was recorded for another pinned "
                                                      f"version; {REMEDY}")
        if set(record["files"]) != layout["files"] or set(record["trees"]) != layout["trees"] \
                or bool(record.get("runtime")) != layout["runtime"]:
            raise _invalid(f"the {tool} record does not cover the files CRAB installs for it")
        fail = _failure(tool)
        installation, runtime = self.installation, record.get("runtime")
        if not disjoint(installation, target) or os.path.realpath(installation) != installation \
                or not os.path.isdir(installation):
            fail("installation folder", "moved, is a link or overlaps the scanned directory")
        if not protected(installation):
            fail("installation folder", "or a folder above it can be changed by other users")
        if runtime and (not disjoint(runtime["root"], target) or os.path.realpath(runtime["root"]) != runtime["root"]):
            fail("PowerShell runtime", "moved, is a link or overlaps the scanned directory")
        if runtime and not protected(runtime["root"]):
            fail("PowerShell runtime", "folder or a folder above it is missing or can be changed by other users")
        budget = Budget()
        try:
            _check_folders(fail, installation, record)
            bin_folder = os.path.join(installation, "bin")
            names = set(os.listdir(bin_folder))
            if check_bin and names != set(self.document["bin"]) or any(
                    _kind(os.lstat(os.path.join(bin_folder, name))) != "file" for name in names):
                fail("engine folder", "has an unexpected, missing or replaced entry")
            for relative, expected in record["files"].items():
                _check(fail, "executable" if relative == layout["executable"] else "engine file",
                       Path(installation, relative), expected, budget)
            for relative, tree in record["trees"].items():
                _check_tree(fail, _role(relative), Path(installation, relative), tree, budget)
            if runtime:
                _check_tree(fail, "PowerShell runtime", Path(runtime["root"]), runtime["tree"], budget)
        except IntegrityError:
            raise
        except OSError:
            fail("installation", "cannot be read")
        if runtime:
            return Trusted(Path(runtime["root"], runtime["executable"]), Path(installation, layout["module"]))
        return Trusted(Path(installation, layout["executable"]))


def _role(relative):
    return {"venvs": "virtual environment", "modules": "module"}.get(relative.split("/", 1)[0], "installation")


def _check_folders(fail, installation, record):
    """The folders between the installation and its recorded files and trees, bin included, checked parents
    first. Each must be a real directory, not a link or junction, so recorded paths cannot be redirected."""
    folders = {"bin"}
    for relative in [*record["files"], *record["trees"]]:
        folders.update(parent.as_posix() for parent in PurePosixPath(relative).parents if parent.parts)
    for relative in sorted(folders, key=lambda folder: folder.count("/")):
        _directory(fail, "engine folder" if relative == "bin" else _role(relative) + " folder",
                   Path(installation, relative))


def _directory(fail, role, path):
    """A real directory that only its owner, root or this user, can change. Checked at every verification:
    protection granted at installation time can be withdrawn later."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        fail(role, "is missing")
    if _kind(info) != "dir":
        fail(role, "was replaced by a link or another file")
    if _exposed(info):
        fail(role, "can be changed by other users")


def _failure(tool):
    def fail(role, problem):
        raise IntegrityError("integrity_failed", f"engine integrity: {tool}: the {role} {problem}; {REMEDY}")
    return fail


def _check(fail, role, path, expected, budget):
    try:
        actual = _file(path, budget)
    except IntegrityError:
        raise
    except FileNotFoundError:
        fail(role, "is missing")
    except (ValueError, OSError):
        fail(role, "was replaced by a link or another file")
    if actual != expected:
        fail(role, "changed since the manifest was written")
    if _exposed(os.lstat(path)):
        fail(role, "can be changed by other users")


def _check_tree(fail, role, root, expected, budget):
    """Compare the complete listing first, so unexpected entries are never opened, then the contents."""
    _directory(fail, role, root)
    actual = {}
    try:
        for relative, path, info in _walk(root, budget):
            actual[relative] = (path, info)
    except FileNotFoundError:
        fail(role, "changed while it was read")
    if set(actual) != set(expected) or any(_kind(info) != expected[relative]["type"]
                                           for relative, (_, info) in actual.items()):
        fail(role, "has an unexpected, missing or replaced entry")
    for relative, (path, info) in actual.items():
        if _kind(info) != "link" and _exposed(info):
            fail(role, "can be changed by other users")
        record = expected[relative]
        try:
            if record["type"] == "file":
                if info.st_size != record["size"] or _digest(path, info, budget) != (record["sha256"], record["size"]):
                    fail(role, "changed since the manifest was written")
            elif record["type"] == "link" and _link(path, root, budget) != record:
                fail(role, "changed since the manifest was written")
        except IntegrityError:
            raise
        except (ValueError, OSError):
            fail(role, "changed since the manifest was written")
        # A link out of the tree (a venv's base interpreter) runs as part of the engine: the file and every
        # folder above it must be as protected as the installation.
        if "resolved" in record and not protected(record["resolved"]):
            fail(role, "links to a file that can be changed by other users")


# --- Loading ------------------------------------------------------------------------------------


def _relative(value):
    if not isinstance(value, str) or not value or len(value) > 1024 or "\\" in value or ":" in value \
            or any(ord(character) < 32 for character in value):
        return False
    parts = value.split("/")
    return value[0] != "/" and all(part not in ("", ".", "..") for part in parts)


def _absolute(value):
    return isinstance(value, str) and os.path.isabs(value) and local_path(value) and os.path.normpath(value) == value


def _entry(value):
    if not isinstance(value, dict) or value.get("type") not in ("file", "dir", "link"):
        return False
    keys = {"file": {"type", "sha256", "size"}, "dir": {"type"},
            "link": {"type", "target"}}[value["type"]]
    if value["type"] == "link" and "resolved" in value:
        keys = keys | {"resolved", "sha256", "size"}
        if not _absolute(value["resolved"]):
            return False
    if set(value) != keys:
        return False
    if "sha256" in value and not (isinstance(value["sha256"], str) and len(value["sha256"]) == 64
                                  and set(value["sha256"]) <= _HEX):
        return False
    if "size" in value and not (type(value["size"]) is int and value["size"] >= 0):
        return False
    return value["type"] != "link" or isinstance(value["target"], str) and 0 < len(value["target"]) <= 4096


def _tree(value):
    return isinstance(value, dict) and all(_relative(key) and _entry(entry) for key, entry in value.items())


def _unique(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate key")
        document[key] = value
    return document


def _reject(_constant):
    raise ValueError("not strict JSON")


def validate(document, platform):
    """Check the structure of a parsed manifest. Raises IntegrityError (manifest_invalid)."""
    if not isinstance(document, dict) or set(document) != {"kind", "version", "platform", "installation",
                                                           "generator", "bin", "engines"}:
        raise _invalid("unexpected structure")
    if document["kind"] != KIND or type(document["version"]) is not int or document["version"] != VERSION:
        raise _invalid(f"expected {KIND} version {VERSION}")
    if document["platform"] != platform:
        raise _invalid("written for another platform")
    if not _absolute(document["installation"]) or not isinstance(document["generator"], str):
        raise _invalid("the installation folder must be an absolute, normalized local path")
    names = document["bin"]
    if not isinstance(names, list) or len(set(names)) != len(names) \
            or not all(_relative(name) and "/" not in name for name in names):
        raise _invalid("invalid bin listing")
    engines = document["engines"]
    if not isinstance(engines, dict):
        raise _invalid("invalid engine records")
    owned = []
    for tool, record in engines.items():
        if not isinstance(record, dict) or not {"version", "lock", "files", "trees"} <= set(record) \
                or set(record) - {"version", "lock", "files", "trees", "runtime"}:
            raise _invalid("invalid engine record")
        if not isinstance(record["version"], str) or not isinstance(record["lock"], str) \
                or len(record["lock"]) != 64 or not set(record["lock"]) <= _HEX:
            raise _invalid("invalid engine record")
        files, trees = record["files"], record["trees"]
        if not isinstance(files, dict) or not all(_relative(key) and isinstance(entry, dict)
                                                  and entry.get("type") == "file" and _entry(entry)
                                                  for key, entry in files.items()):
            raise _invalid("invalid file record")
        if not isinstance(trees, dict) or not all(_relative(key) and _tree(tree) for key, tree in trees.items()):
            raise _invalid("invalid tree record")
        owned += [key.removeprefix("bin/") for key in files if key.startswith("bin/") and key.count("/") == 1]
        runtime = record.get("runtime")
        if runtime is not None:
            if not isinstance(runtime, dict) or set(runtime) != {"root", "executable", "tree"} \
                    or not _absolute(runtime["root"]) or not _relative(runtime["executable"]) \
                    or not _tree(runtime["tree"]) \
                    or runtime["tree"].get(runtime["executable"], {}).get("type") != "file":
                raise _invalid("invalid PowerShell runtime record")
    if sorted(owned) != sorted(names):
        raise _invalid("the bin listing does not match the engine records")
    return document


def load(path, *, platform, target=None):
    """Load and validate a manifest. The file must be a local, protected regular file outside the target."""
    if not local_path(path):
        raise _invalid("network and device paths are not allowed")
    path = os.path.abspath(path)
    if target is not None and _inside(os.path.realpath(path), os.path.realpath(target)):
        raise _invalid("the manifest is inside the scanned directory")
    if not protected(path):
        raise _invalid("the manifest or a folder above it can be changed by other users")
    try:
        handle = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                         | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(handle, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MANIFEST_LIMIT:
                raise _invalid("not a regular file within the size limit")
            if _exposed(info):
                raise _invalid("the manifest or a folder above it can be changed by other users")
            data = stream.read(MANIFEST_LIMIT + 1)
    except OSError:
        raise _invalid("cannot be read, or is a link") from None
    if len(data) > MANIFEST_LIMIT:
        raise _invalid("not a regular file within the size limit")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject)
    except ValueError:
        raise _invalid("not valid JSON") from None
    validate(document, platform)
    if target is not None:
        roots = [document["installation"]] + [record["runtime"]["root"] for record in document["engines"].values()
                                              if record.get("runtime")]
        if not all(disjoint(root, target) for root in roots):
            raise _invalid("an installation folder overlaps the scanned directory")
    return Manifest(document, path)


def write(path, document):
    """Write the manifest atomically, readable by everyone and writable by its owner only."""
    data = (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > MANIFEST_LIMIT:
        raise ValueError("the manifest exceeds the size limit")
    folder = os.path.dirname(os.path.abspath(path))
    handle, temp = tempfile.mkstemp(dir=folder, prefix=".crab-manifest-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.chmod(temp, 0o644)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise

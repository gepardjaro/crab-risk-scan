"""Opt-in copies of raw engine reports for debugging (`--keep-raw DIR`).

Raw engine output can quote target source and secret context, so it never reaches a CRAB report,
diagnostic or artifact. This module copies it, only on request, into a new private folder and
reports problems as fixed tokens: it never prints a path or a byte of the copied content."""
import contextlib
import errno
import json
import os
import stat
import unicodedata
from pathlib import Path

from .evidence import token
from .reports.files import UnsafeOutputError, checked_parent, normalize, private_directory

FILE_LIMIT = 64 * 1024 * 1024
TOTAL_LIMIT = 1024 * 1024 * 1024
MANIFEST = "run-manifest.json"
_CHUNK = 1024 * 1024
_READ = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
# How an UnsafeOutputError reason is reported as a keep() token; any other reason is write_failed.
_UNSAFE = {"link": "symlink", "changed": "symlink", "not_directory": "not_directory"}


# Characters HFS+ ignores in names (Apple TN1150), plus the byte order mark.
_IGNORED = dict.fromkeys([*range(0x200C, 0x2010), *range(0x202A, 0x202F), *range(0x206A, 0x2070), 0xFEFF])


def _name(part):
    """Fold spellings that a file system can treat as one name: letter case, Unicode normalisation, ignored
    characters and, on Windows, trailing dots and spaces. Used only for names that do not exist yet, so it
    can only over-refuse. Aliases it cannot know (8.3 short names, NTFS stream syntax) are caught once
    the folders exist, by `overlapping`."""
    part = unicodedata.normalize("NFC", unicodedata.normalize("NFD", part.translate(_IGNORED)).casefold())
    return part.rstrip(" .") if os.name == "nt" else part


def _anchor(path):
    """The nearest existing ancestor-or-self of `path` and the names below it that do not exist yet."""
    current = Path(os.path.realpath(path))
    missing = []
    while not os.path.exists(current):
        if current.parent == current:
            return None, missing
        missing.insert(0, current.name)
        current = current.parent
    return current, missing


def _overlaps(path, base):
    """True when the new folder `path` would be `base`, sit inside it or contain it.

    Existing directories are compared by file identity, which holds on case-insensitive volumes and
    across aliases; only names that do not exist yet are compared by spelling."""
    try:
        anchor, missing = _anchor(base)
        if anchor is None:
            return False
        identity = os.stat(anchor)
        parent = Path(os.path.realpath(path.parent))
        for depth, ancestor in enumerate((parent, *parent.parents)):
            with contextlib.suppress(OSError):
                if os.path.samestat(os.stat(ancestor), identity):
                    # `base` exists and contains `path`, or both start with the same new name in `parent`.
                    return not missing or (depth == 0 and _name(missing[0]) == _name(path.name))
        return False
    except OSError:
        return True  # Undecidable: refuse rather than risk writing into an uploaded or scanned folder.


def overlapping(folder, other):
    """Identity check between two existing folders: True when one is, or lies inside, the other.

    The output folder is checked again with this once both exist, because a name check before either
    exists cannot see every alias a file system allows."""
    try:
        if not (os.path.isdir(folder) and os.path.isdir(other)):
            return False
        first, second = Path(os.path.realpath(folder)), Path(os.path.realpath(other))
        for inner, outer in ((first, second), (second, first)):
            identity = os.stat(outer)
            for ancestor in (inner, *inner.parents):
                with contextlib.suppress(OSError):
                    if os.path.samestat(os.stat(ancestor), identity):
                        return True
        return False
    except OSError:
        return True


def _operator_folder(path):
    """Whether `path` is the filesystem root or the home directory, which are never a checkout."""
    path = os.path.normcase(os.path.abspath(path))
    return path in (os.path.normcase(Path(path).anchor), os.path.normcase(os.path.expanduser("~")))


def roots(directory, workspace=None):
    """The untrusted directories of the keep-raw path checks: the scanned directory and the CI workspace,
    unless the workspace is the filesystem root or the home directory, as for the working directory.

    The working directory is always added by the checks themselves."""
    if workspace is not None and _operator_folder(workspace):
        workspace = None
    return tuple(path for path in (directory, workspace) if path is not None)


def validate(path, directory, *, output_dir=None, cache_dir=None, engines="auto", workspace=None):
    """Refuse a --keep-raw path that exists, overlaps a scanned, uploaded or cached folder or the CI workspace,
    or passes through a link the checkout could have planted. No side effects."""
    if engines == "none":
        raise ValueError("--keep-raw requires at least one engine")
    absolute = Path(os.path.abspath(path))
    # os.path functions report False rather than raising when a parent is not searchable.
    if os.path.lexists(absolute):
        raise ValueError("--keep-raw must name a new directory")
    if not os.path.isdir(absolute.parent):
        raise ValueError("--keep-raw requires an existing parent directory")
    if workspace is not None and _operator_folder(workspace):
        workspace = None
    untrusted = roots(directory, workspace)
    for base, label in ((directory, "the scanned directory"), (output_dir, "--output-dir"),
                        (cache_dir, "the engine cache"), (workspace, "the CI workspace")):
        if base is not None and _overlaps(absolute, base):
            raise ValueError(f"--keep-raw must not overlap {label}")
    # The same path checks as report outputs, so a checkout cannot redirect the raw copy.
    try:
        target = normalize(absolute)
    except UnsafeOutputError:
        raise ValueError("--keep-raw must be a local path") from None
    try:
        with checked_parent(target, untrusted=untrusted, create=False) as parent:
            exists = parent.lstat(target.name) is not None
    except UnsafeOutputError:
        raise ValueError("--keep-raw must not pass through a link or junction inside the scanned directory, the CI "
                         "workspace or the working directory, or through a link owned by another user") from None
    except OSError:
        raise ValueError("--keep-raw parent directory cannot be checked") from None
    if exists:
        raise ValueError("--keep-raw must name a new directory")
    return absolute


class _Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _open_source(path):
    """A read descriptor for a regular file, or None when the engine wrote nothing."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise _Refused("unreadable") from None
    if stat.S_ISLNK(info.st_mode):
        raise _Refused("symlink")
    if not stat.S_ISREG(info.st_mode):
        raise _Refused("not_regular_file")
    try:
        fd = os.open(path, _READ)
    except FileNotFoundError:
        return None
    except OSError as exc:
        # O_NOFOLLOW gives ELOOP (EMLINK on FreeBSD) when the path became a symlink after lstat.
        raise _Refused("symlink" if exc.errno in (errno.ELOOP, errno.EMLINK) else "unreadable") from None
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        regular = None
    if not regular:
        os.close(fd)
        raise _Refused("unreadable" if regular is None else "not_regular_file")
    return fd


def _copy(source, folder, stem, budget):
    """Copy one file into the checked directory `folder`. Returns (name or None, truncated); raises _Refused
    with a token."""
    fd = _open_source(source)
    if fd is None:
        return None, False
    target = None
    try:
        try:
            size = os.fstat(fd).st_size
        except OSError:
            raise _Refused("unreadable") from None
        truncated = size > FILE_LIMIT
        amount = min(size, FILE_LIMIT)
        if amount > budget[0]:
            raise _Refused("size_budget")
        name = stem + (".truncated" if truncated else "") + ".json"
        try:
            out = folder.create(name)
        except UnsafeOutputError:
            raise _Refused("symlink") from None
        except OSError:
            raise _Refused("write_failed") from None
        target = name
        closing = False
        try:
            remaining = amount
            while remaining:
                chunk = os.read(fd, min(_CHUNK, remaining))
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    view = view[os.write(out, view):]
                remaining -= len(chunk)
            closing = True
            os.close(out)  # A deferred write error (quota, network file system) can surface only here.
        except OSError:
            if not closing:
                with contextlib.suppress(OSError):
                    os.close(out)
            raise _Refused("write_failed") from None
        budget[0] -= amount - remaining
        target = None
        return name, truncated
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
        if target is not None:
            with contextlib.suppress(OSError):
                folder.unlink(target)


def _entry(producer, meta, name):
    """A run-manifest-v1 entry for an executed engine, or None when replay cannot express it."""
    status = meta.get("status")
    entry = {"producer": producer, "status": status}
    try:
        for key in ("version", "rule_pack"):
            value = meta.get(key)
            if value is not None or status != "skipped":
                entry[key] = token(value)
        if meta.get("reason") is not None:
            entry["reason"] = token(meta["reason"])
    except ValueError:
        return None
    if status in ("complete", "partial"):
        if name is None:
            return None
        entry["file"] = name
    elif status not in ("failed", "skipped"):
        return None
    return entry


def keep(folder, inputs, revision=None, *, untrusted=()):
    """Copy the raw reports that executed engines left in `inputs` into the new folder `folder`.

    `inputs` are collect() inputs; an executed engine's meta carries `raw_files`, a list of
    (suffix, path). File names are `NN-<producer><suffix>.json`, where NN is the report's
    imports[].input. The folder's path is checked again as validate() checked it, with the untrusted
    directories `untrusted` (see roots()), and every file is created in the folder that was made, not by
    path. Returns None or the first error token; later files are still attempted."""
    try:
        with private_directory(folder, untrusted=untrusted) as created:
            return _fill(created, inputs, revision)
    except FileExistsError:
        return "exists"
    except UnsafeOutputError as exc:
        return _UNSAFE.get(exc.reason, "write_failed")
    except PermissionError:
        return "permission_denied"
    except (OSError, ValueError):
        return "write_failed"


def _fill(folder, inputs, revision):
    first = None
    budget = [TOTAL_LIMIT]
    entries = []
    for ordinal, (producer, _, meta) in enumerate(inputs, 1):
        files = (meta or {}).get("raw_files")
        if files is None:
            continue
        kept = None
        for suffix, source in files:
            try:
                name, _ = _copy(source, folder, f"{ordinal:02d}-{producer}{suffix}", budget)
            except _Refused as exc:
                first = first or exc.reason
                continue
            except OSError:
                first = first or "write_failed"
                continue
            if not suffix:
                kept = name
        entries.append(_entry(producer, meta, kept))
    try:
        revision = token(revision)
    except ValueError:
        return first
    manifest = {"version": 1, "revision": revision, "reports": [e for e in entries if e is not None]}
    data = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    try:
        out = folder.create(MANIFEST)
    except UnsafeOutputError:
        return first or "symlink"
    except OSError:
        return first or "write_failed"
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(out, view):]
        finally:
            os.close(out)  # A deferred write error (quota, network file system) can surface only here.
    except OSError:
        # A truncated manifest would replay as a misleading partial list: leave none.
        with contextlib.suppress(OSError):
            folder.unlink(MANIFEST)
        first = first or "write_failed"
    return first

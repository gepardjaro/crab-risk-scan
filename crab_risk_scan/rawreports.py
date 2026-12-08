"""Opt-in copies of raw engine reports for debugging (`--keep-raw DIR`).

Raw engine output can quote target source and secret context, so it never reaches a CRAB report,
diagnostic or artifact. This module copies it, only on request, into a new private folder and
reports problems as fixed tokens: it never prints a path or a byte of the copied content."""
import contextlib
import errno
import json
import os
import stat
import sys
from pathlib import Path

from .evidence import token

FILE_LIMIT = 64 * 1024 * 1024
TOTAL_LIMIT = 1024 * 1024 * 1024
MANIFEST = "run-manifest.json"
_CHUNK = 1024 * 1024
_READ = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
_WRITE = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))


def _key(path):
    """A comparable spelling: resolved, without a Windows \\?\ prefix, case-folded where names fold."""
    text = os.path.realpath(path)
    if text.startswith("\\\\?\\"):
        text = text[4:]
    text = os.path.normcase(text)
    return Path(text.casefold() if sys.platform == "darwin" else text)


def _overlaps(path, base):
    """True when the new folder `path` would sit in `base` or contain it.

    An existing `base` is compared by file identity with each existing ancestor of `path`, which also
    holds on case-insensitive volumes; names are compared as well, for a `base` not created yet."""
    with contextlib.suppress(OSError):
        if os.path.isdir(base):
            identity = os.stat(base)
            for ancestor in path.parents:
                with contextlib.suppress(OSError):
                    if os.path.samestat(os.stat(ancestor), identity):
                        return True
    new, other = _key(path), _key(base)
    return new.is_relative_to(other) or other.is_relative_to(new)


def validate(path, directory, *, output_dir=None, cache_dir=None, engines="auto"):
    """Refuse a --keep-raw path that exists or overlaps a scanned, uploaded or cached folder. No side effects."""
    if engines == "none":
        raise ValueError("--keep-raw requires at least one engine")
    absolute = Path(os.path.abspath(path))
    # os.path functions report False rather than raising when a parent is not searchable.
    if os.path.lexists(absolute):
        raise ValueError("--keep-raw must name a new directory")
    if not os.path.isdir(absolute.parent):
        raise ValueError("--keep-raw requires an existing parent directory")
    for base, label in ((directory, "the scanned directory"), (output_dir, "--output-dir"),
                        (cache_dir, "the engine cache")):
        if base is not None and _overlaps(absolute, base):
            raise ValueError(f"--keep-raw must not overlap {label}")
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
    """Copy one file. Returns (name or None, truncated); raises _Refused with a token."""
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
        target = folder / name
        try:
            out = os.open(target, _WRITE, 0o600)
        except OSError:
            target = None
            raise _Refused("write_failed") from None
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
                os.unlink(target)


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


def keep(folder, inputs, revision=None):
    """Copy the raw reports that executed engines left in `inputs` into the new folder `folder`.

    `inputs` are collect() inputs; an executed engine's meta carries `raw_files`, a list of
    (suffix, path). File names are `NN-<producer><suffix>.json`, where NN is the report's
    imports[].input. Returns None or the first error token; later files are still attempted."""
    folder = Path(folder)
    try:
        os.mkdir(folder, 0o700)
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return "not_directory"
    except FileExistsError:
        return "exists"
    except PermissionError:
        return "permission_denied"
    except OSError:
        return "write_failed"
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
        out = os.open(folder / MANIFEST, _WRITE, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(out, view):]
        finally:
            os.close(out)
    except OSError:
        first = first or "write_failed"
    return first

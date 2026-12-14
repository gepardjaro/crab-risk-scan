"""Operator trust files: local paths, the known system folder, protected opening and strict JSON.

Shared by the network policy and the engine policy loaders. A failure raises the caller's exception class
with `f"{source}: {problem}"`, where `problem` is fixed text: file contents never reach a message.
Standard library only.
"""
import os
import stat
import sys
from pathlib import Path

UNSAFE = "must be owned by root or the current user and must not be writable by group or others"
LINK_LIMIT = 40
REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


def network_path(path):
    """True for a network share or device path, decided without touching the file system."""
    text = os.fspath(path)
    return len(text) >= 2 and text[0] in "\\/" and text[1] in "\\/"


def check_local(path, source, error):
    """Network and device paths are refused before any file system access, which could authenticate."""
    if network_path(path):
        raise error(f"{source}: network and device paths are not allowed")


def program_data():
    """The ProgramData known folder from SHGetKnownFolderPath, never from the environment; None if unknown."""
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    folder = GUID(0x62AB5D82, 0xFDC1, 0x4DC3, (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
    shell32, ole32 = ctypes.WinDLL("shell32"), ctypes.WinDLL("ole32")
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_void_p)]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    pointer = ctypes.c_void_p()
    if shell32.SHGetKnownFolderPath(ctypes.byref(folder), 0, None, ctypes.byref(pointer)) != 0:
        return None
    try:
        return ctypes.wstring_at(pointer.value)
    finally:
        ole32.CoTaskMemFree(pointer)


def system_path(name):
    """The fixed location of an operator file: /etc/crab-risk-scan/NAME, or ProgramData\\crab-risk-scan\\NAME."""
    if os.name != "nt":
        return Path("/etc/crab-risk-scan") / name
    base = program_data()
    return None if base is None else Path(base) / "crab-risk-scan" / name


def open_protected(path, source, error):
    """Open an operator file and return the descriptor, or None if it does not exist.

    Every component of the given path is checked, not only the file it resolves to; see `_open_posix`
    and `_open_windows`. Raises `error` or OSError."""
    text = os.fspath(path)
    if not os.path.isabs(text):
        raise error(f"{source}: the path must be absolute")
    return _open_windows(text, source, error) if os.name == "nt" else _open_posix(text, source, error)


def _trusted(info):
    return info.st_uid in (0, os.geteuid())


def _open_posix(path, source, error):
    """Walk the path from `/` one descriptor at a time, so no checked component is looked up by name again.

    Every directory, link and the file must be owned by root or the current user. A directory must not
    be writable by group or others unless it is sticky, like /tmp, where others cannot replace an entry
    they do not own. The file must not be writable by group or others. A link is followed only from such
    a directory, and its target is walked by the same rules, so /etc -> private/etc on macOS works while
    a link that another account could change is refused. The file is opened with O_NOFOLLOW and checked
    again through its descriptor. A missing component means "absent" only in a directory that nobody else
    can write to and only when it comes from the given path: a missing component of a link's target is an
    error, because the link is dangling. So /etc -> private/etc on macOS without a policy means "absent"."""
    def fail(message, info=None):
        # Linux normally maps every unmapped owner to 65534. A real account can
        # also have this UID, so this is a hint only and never grants trust.
        if (info is not None and sys.platform == "linux" and info.st_uid == 65534
                and not _trusted(info)):
            message += (". UID 65534 may represent an unmapped owner in a user namespace. "
                        "Use network isolation that preserves ownership, such as docker run --network none")
        raise error(f"{source}: {message}")

    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_PATH", 0)

    def enter(fd):
        stack.append(fd)
        info = os.fstat(fd)
        if not _trusted(info) or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            fail(f"every directory on its path {UNSAFE} (sticky directories excepted)", info)
        return bool(info.st_mode & 0o022)

    stack = []
    try:
        shared = enter(os.open("/", directory))
        # Each pending component records whether it came from a link's target rather than the given path.
        pending = [(name, False) for name in path.split("/")[::-1]]
        links = 0
        while pending:
            name, linked = pending.pop()
            if name in ("", "."):
                continue
            if name == "..":
                if len(stack) > 1:
                    os.close(stack.pop())
                shared = bool(os.fstat(stack[-1]).st_mode & 0o022)
                continue
            try:
                info = os.stat(name, dir_fd=stack[-1], follow_symlinks=False)
            except FileNotFoundError:
                if shared:
                    fail("it is missing from a directory that others can write to")
                if linked:
                    fail("the file does not exist or is a dangling link")
                return None
            if stat.S_ISLNK(info.st_mode):
                if not _trusted(info):
                    fail("every link on its path must be owned by root or the current user", info)
                links += 1
                if links > LINK_LIMIT:
                    fail("too many links on its path")
                target = os.readlink(name, dir_fd=stack[-1])
                if target.startswith("/"):
                    while len(stack) > 1:
                        os.close(stack.pop())
                    shared = bool(os.fstat(stack[0]).st_mode & 0o022)
                pending.extend((item, True) for item in target.split("/")[::-1])
                continue
            if any(item not in ("", ".") for item, _ in pending):
                shared = enter(os.open(name, directory, dir_fd=stack[-1]))
                continue
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=stack[-1])
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and _trusted(info) and not info.st_mode & 0o022:
                return fd
            os.close(fd)
            fail("not a regular file" if not stat.S_ISREG(info.st_mode) else f"the file {UNSAFE}", info)
        fail("not a regular file")
    finally:
        for fd in stack:
            os.close(fd)


def _open_windows(path, source, error):
    """No component may be a symbolic link, junction or other reparse point, and the opened handle must
    be the regular file that was checked. ACLs are not inspected: the operator restricts the folder."""
    current = Path(path)
    checked = Path(current.anchor)
    info = None
    for part in current.parts[1:]:
        checked = checked / part
        try:
            info = os.lstat(checked)
        except FileNotFoundError:
            return None
        if info.st_file_attributes & REPARSE_POINT:
            raise error(f"{source}: a link, junction or other reparse point on its path is refused")
    if info is None:
        raise error(f"{source}: not a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_BINARY)
    opened = os.fstat(fd)
    if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
        os.close(fd)
        raise error(f"{source}: not a regular file, or it changed while it was opened")
    return fd


def read_limited(path, source, error, *, system, limit):
    """Up to `limit` + 1 bytes of an operator file, or None when a system file does not exist.

    A system file is opened with `open_protected`; any other file must exist and be a regular file."""
    check_local(path, source, error)
    try:
        if system:
            handle = open_protected(path, source, error)
            if handle is None:
                return None
        else:
            handle = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(handle, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise error(f"{source}: not a regular file")
            return stream.read(limit + 1)
    except FileNotFoundError:
        raise error(f"{source}: the file does not exist or is a dangling link") from None
    except OSError as exc:
        raise error(f"{source}: cannot read it ({type(exc).__name__})") from None


def unique(pairs):
    """object_pairs_hook that refuses duplicate keys."""
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate key")
        document[key] = value
    return document


def reject_constant(_constant):
    """parse_constant that refuses NaN and Infinity."""
    raise ValueError("not strict JSON")

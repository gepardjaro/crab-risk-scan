"""Write report files without following links planted in a scanned or working directory.

CRAB treats the scanned directory, the CI workspace and the current working directory as untrusted: a
checkout can ship `crab-results -> ~/.ssh`. Below those roots no output component may be a symbolic link,
junction or other reparse point. Above them, links belong to the operator's environment (macOS reaches
/var through /private/var) and are followed, except a POSIX symlink owned by another user. A followed link
that leads into an untrusted root or any directory below it counts as inside that root, so the links after
it are refused. New directories are created private (0700) and files mode 0600 on POSIX; on Windows files
inherit the directory's ACL, and existing directories keep their permissions. On POSIX every step after the
check is relative to an open directory descriptor, so renaming a checked directory cannot redirect the write.
"""
import contextlib
import errno
import os
import re
import secrets
import stat
from pathlib import Path, PureWindowsPath

from ..evidence import network_path

_RESERVED = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])(?:\..*)?", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class UnsafeOutputError(ValueError):
    """An output path that could redirect a write outside the location the operator chose.

    `reason` is a fixed word for callers that report tokens instead of messages: `link` (a link, junction or
    reparse point that is refused or cannot be checked), `changed` (a directory replaced while in use),
    `not_directory`, `not_regular_file`, `path` (a network, device or stream path, or no file name) or `input`
    (the output would replace an input file), or `unsafe` when the raiser gave none."""

    def __init__(self, message, reason="unsafe"):
        super().__init__(message)
        self.reason = reason


def _shown(path):
    return _CONTROL.sub("?", str(path))[:300]


def _identity(st):
    return (st.st_dev, st.st_ino) if st.st_ino else None


def _reparse(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class _Roots:
    """Untrusted directories, recognized by spelling or by file identity (aliases, 8.3 names)."""

    def __init__(self, paths):
        self.spellings, self.identities = set(), set()
        home = os.path.normcase(os.path.expanduser("~"))
        cwd = os.getcwd()
        for index, path in enumerate((cwd, *paths)):
            if path is None:
                continue
            path = os.path.normcase(os.path.abspath(path))
            # The working directory of a container or a login shell is the operator's, not a checkout.
            if index == 0 and (path == os.path.normcase(Path(path).anchor) or path == home):
                continue
            self.spellings.add(path)
            with contextlib.suppress(OSError, ValueError):
                identity = _identity(os.stat(path))
                if identity:
                    self.identities.add(identity)

    def match(self, path, st):
        return os.path.normcase(str(path)) in self.spellings or _identity(st) in self.identities


def _lexical(target):
    """Refuse network, device and alternate-stream paths before the file system is touched."""
    text = str(target)
    if network_path(text):
        raise UnsafeOutputError(f"{_shown(text)}: is a network or device path", "path")
    if os.name == "nt":
        for part in PureWindowsPath(text).parts[1:]:
            if ":" in part or _RESERVED.fullmatch(part.rstrip(" .")):
                raise UnsafeOutputError(f"{_shown(text)}: names a device or an alternate data stream", "path")


def normalize(path):
    """The absolute, lexically normalized path that CRAB checks and writes (`a/link/../b` is `a/b`)."""
    target = Path(os.path.abspath(path))
    _lexical(target)
    if target.name in ("", ".", ".."):
        raise UnsafeOutputError(f"{_shown(target)}: is not a file name", "path")
    return target


def _posix_below(fd, path, roots):
    """Whether an open directory is an untrusted root or lies below one, found through its real parents.

    A link outside the roots can lead into a checkout subdirectory without naming the checkout itself, so
    the walk climbs `..` from the directory reached instead of trusting the spelling that led there.
    """
    st, up = os.fstat(fd), ".."
    try:
        while _identity(st) not in roots.identities:
            above = os.stat(up, dir_fd=fd)
            if _identity(above) == _identity(st):
                return False
            st, up = above, up + "/.."
    except OSError:
        raise UnsafeOutputError(f"{_shown(path)}: is a link whose real location cannot be checked", "link") from None
    return True


def _path_below(path, roots):
    """Whether a directory reached through a link is an untrusted root or lies below one (no descriptors)."""
    try:
        real = Path(os.path.realpath(path, strict=True))
        return any(roots.match(ancestor, os.stat(ancestor)) for ancestor in (real, *real.parents))
    except OSError:
        raise UnsafeOutputError(f"{_shown(path)}: is a link whose real location cannot be checked", "link") from None


class _Parent:
    """A checked output directory. POSIX operations are relative to its descriptor."""

    def __init__(self, path, fd=None, identity=None):
        self.path, self.fd, self.identity = path, fd, identity

    def _at(self, name):
        return {"dir_fd": self.fd} if self.fd is not None else {}

    def _name(self, name):
        return name if self.fd is not None else str(self.path / name)

    def _verify(self):
        # Windows has no directory descriptors: re-check that the directory is still the checked one.
        if self.fd is None and _identity(os.stat(self.path)) != self.identity:
            raise UnsafeOutputError(f"{_shown(self.path)}: changed while it was in use", "changed")

    def lstat(self, name):
        try:
            return os.stat(self._name(name), follow_symlinks=False, **self._at(name))
        except FileNotFoundError:
            return None

    def create(self, name, mode=0o600):
        """A new file's write descriptor. A mode other than 0600 is set exactly on POSIX, whatever the umask."""
        self._verify()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(self._name(name), flags | getattr(os, "O_CLOEXEC", 0), mode, **self._at(name))
        if mode != 0o600 and self.fd is not None:
            try:
                os.fchmod(fd, mode)
            except BaseException:
                os.close(fd)
                self.unlink(name)
                raise
        return fd

    def mkdir(self, name):
        """Create a new private (0700) directory in this one and return it as a checked _Parent."""
        self._verify()
        os.mkdir(self._name(name), 0o700, **self._at(name))
        path = self.path / name
        if self.fd is None:
            st = os.lstat(path)
            if _reparse(st) or not stat.S_ISDIR(st.st_mode):
                raise UnsafeOutputError(f"{_shown(path)}: changed while it was created", "changed")
            return _Parent(path, identity=_identity(st))
        st = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            child = os.open(name, flags, dir_fd=self.fd)
        except OSError:
            raise UnsafeOutputError(f"{_shown(path)}: changed while it was created", "changed") from None
        opened = os.fstat(child)
        # The directory just made is ours: another user who swapped it in a shared parent would own the new one.
        if _identity(opened) != _identity(st) or opened.st_uid != os.geteuid():
            os.close(child)
            raise UnsafeOutputError(f"{_shown(path)}: changed while it was created", "changed")
        return _Parent(path, child)

    def replace(self, source, destination):
        self._verify()
        if self.fd is not None:
            os.replace(source, destination, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        else:
            os.replace(self._name(source), self._name(destination))

    def unlink(self, name):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._name(name), **self._at(name))

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def _posix_parent(directory, roots, create, label):
    # O_PATH (Linux) needs only search permission, so a parent mode such as 0711 does not stop the walk.
    flags = os.O_RDONLY | getattr(os, "O_PATH", 0) | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(directory.anchor, flags)
    path = Path(directory.anchor)
    inside = roots.match(path, os.fstat(fd))
    try:
        for name in directory.parts[1:]:
            path = path / name
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if not create:
                    raise
                with contextlib.suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=fd)
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                if inside:
                    raise UnsafeOutputError(f"{_shown(path)}: is a symbolic link inside {label}", "link")
                if st.st_uid not in (0, os.geteuid()):
                    raise UnsafeOutputError(f"{_shown(path)}: is a symbolic link owned by another user", "link")
                child = os.open(name, flags, dir_fd=fd)
                try:
                    inside = _posix_below(child, path, roots)
                except BaseException:
                    os.close(child)
                    raise
            elif stat.S_ISDIR(st.st_mode):
                child = os.open(name, flags | os.O_NOFOLLOW, dir_fd=fd)
                if _identity(os.fstat(child)) != _identity(st):
                    os.close(child)
                    raise UnsafeOutputError(f"{_shown(path)}: changed while it was checked", "changed")
            else:
                raise UnsafeOutputError(f"{_shown(path)}: is not a directory", "not_directory")
            os.close(fd)
            fd = child
            inside = inside or roots.match(path, os.fstat(fd))
        return _Parent(directory, fd)
    except BaseException:
        os.close(fd)
        raise


def _path_parent(directory, roots, create, label):
    path = Path(directory.anchor)
    inside = roots.match(path, os.stat(path))
    for name in directory.parts[1:]:
        path = path / name
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            if not create:
                raise
            with contextlib.suppress(FileExistsError):
                os.mkdir(path, 0o700)
            st = os.lstat(path)
        if _reparse(st):
            if inside:
                raise UnsafeOutputError(f"{_shown(path)}: is a link, junction or reparse point inside {label}", "link")
            st = os.stat(path)
            inside = _path_below(path, roots)
        if not stat.S_ISDIR(st.st_mode):
            raise UnsafeOutputError(f"{_shown(path)}: is not a directory", "not_directory")
        inside = inside or roots.match(path, st)
    return _Parent(directory, identity=_identity(os.stat(directory)))


@contextlib.contextmanager
def checked_parent(target, *, untrusted=(), create=True, label="the scanned or working directory"):
    """Yield the checked parent directory of a normalized output path.

    `label` names the untrusted directories in diagnostics; with no `untrusted` paths only the working
    directory is untrusted.
    """
    roots = _Roots(untrusted)
    walk = _posix_parent if os.name != "nt" else _path_parent
    parent = walk(target.parent, roots, create, label)
    try:
        yield parent
    finally:
        parent.close()


def existing_file(parent, name, target):
    """The lstat result of `name` in a checked parent, None if absent; refuses links and non-regular files."""
    existing = parent.lstat(name)
    if existing is not None and (_reparse(existing) or not stat.S_ISREG(existing.st_mode)):
        raise UnsafeOutputError(f"{_shown(target)}: exists and is not a regular file", "not_regular_file")
    return existing


def _inputs(paths):
    """The file identities of the input files, through any links that name them."""
    for path in paths:
        with contextlib.suppress(FileNotFoundError):
            yield os.stat(path)


def atomic_write(path, data, *, untrusted=(), preserve=(), mode=0o600, create=True):
    """Replace path with data through a temporary file of `mode`. Returns the normalized path written.

    A failure before the rename leaves any previous file untouched and removes the temporary file.
    Existing destinations identifying one of the local input files in `preserve`, directly or through
    a link, are refused. With create=False a missing parent directory raises FileNotFoundError.
    """
    target = normalize(path)
    with checked_parent(target, untrusted=untrusted, create=create) as parent:
        existing = existing_file(parent, target.name, target)
        if existing is not None and any(os.path.samestat(existing, st) for st in _inputs(preserve)):
            raise UnsafeOutputError("output must not replace an input file", "input")
        temp = f".crab-{secrets.token_hex(8)}.tmp"
        fd = parent.create(temp, mode)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
            parent.replace(temp, target.name)
            temp = None
        finally:
            if temp:
                parent.unlink(temp)
    return target


@contextlib.contextmanager
def exclusive_file(path, *, untrusted=()):
    """Create a new file (mode 0600 on POSIX) in an existing, checked directory and yield its binary stream.

    On Windows the file inherits the directory's ACL, so it is only as private as that directory.

    The file is removed again if the block raises, so a caller can commit work inside it.
    """
    target = normalize(path)
    with checked_parent(target, untrusted=untrusted, create=False) as parent:
        # O_EXCL alone refuses any existing entry on POSIX; Windows has no O_NOFOLLOW, so look first there too.
        if parent.lstat(target.name) is not None:
            raise FileExistsError(errno.EEXIST, "output exists")
        stream = os.fdopen(parent.create(target.name), "wb")
        try:
            with stream:
                yield stream
        except BaseException:
            parent.unlink(target.name)
            raise


@contextlib.contextmanager
def private_directory(path, *, untrusted=()):
    """Create the new directory `path` (mode 0700) in an existing, checked parent and yield it as a checked
    directory whose create() and unlink() take names. Raises FileExistsError when `path` already exists.

    On POSIX the yielded directory is an open descriptor, so a later rename of the path cannot redirect the
    files created in it. On Windows its identity is checked again before each file is created."""
    target = normalize(path)
    with checked_parent(target, untrusted=untrusted, create=False) as parent:
        folder = parent.mkdir(target.name)
        try:
            yield folder
        finally:
            folder.close()

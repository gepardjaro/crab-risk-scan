"""Protected local storage for Sign in with ChatGPT registrations.

One record per issued OAuth client (`accounts/<id>.json`, id = first 16 hex digits of sha256(client_id)), an
`active` pointer and this host's `host-id` (`urn:uuid:...`, created once before the first sign-in and never
replaced). The store lives in the per-user, per-host application directory, never in a checkout and never in a
roaming profile: the host id identifies this machine.

POSIX: directories 0700 and files 0600, created by this module; every read and write checks that the store
directory, its subdirectories and files belong to the current user, are not links and grant nothing to group or
others, and fails closed otherwise. Windows: no component of the store may be a reparse point, and the token fields
are additionally encrypted for the current user with the Data Protection API (DPAPI), so a copied file or a
loosened folder ACL does not reveal them.

Records are replaced atomically (private temporary file + rename). A stable `<id>.lock` file serializes renewal,
sign-in and sign-out of one registration across threads and processes. Standard library only.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
import uuid
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath

PLAN_SCOPE = "chatgpt.tokens.use.direct"
ISSUER = "https://auth.openai.com"
TOKEN_FIELDS = ("access_token", "refresh_token", "id_token")
FILE_LIMIT = 256 * 1024
LOCK_WAIT = 180.0  # longer than a token renewal under the default request timeout
VERSION = 1
_ID = re.compile(r"[0-9a-f]{16}")
_HOST_ID = re.compile(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_ENTROPY = b"crab-risk-scan chatgpt credentials v1"
_REPARSE_POINT = 0x400


class StoreError(Exception):
    """The credential store is unsafe, unreadable or locked. Messages never contain file content."""


def state_dir():
    """The per-user, per-host directory of the ChatGPT account store (not configurable)."""
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        base = Path(local) if local and Path(local).is_absolute() else Path.home() / "AppData" / "Local"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        config = os.environ.get("XDG_CONFIG_HOME")
        base = Path(config) if config and Path(config).is_absolute() else Path.home() / ".config"
    return base / "crab-risk-scan" / "chatgpt"


def record_id(client_id):
    return hashlib.sha256(client_id.encode("utf-8")).hexdigest()[:16]


@dataclass
class Record:
    """One Sign in with ChatGPT registration (an issued client and the account that authorized it)."""
    client_id: str
    subject: str | None = None
    email: str | None = None
    issuer: str = ISSUER
    host_id: str | None = None
    scopes: tuple = ()
    access_token: str | None = None
    refresh_token: str | None = None
    id_token: str | None = None
    token_type: str | None = None
    expires_at: float | None = None
    earliest_refresh_at: float | None = None
    saved_at: float | None = None
    generation: int = 0
    welcomed: bool = False
    signed_in: bool = False
    signouts: int = 0
    label: str = ""

    @property
    def id(self):
        return record_id(self.client_id)

    @property
    def plan_usage(self):
        """ChatGPT plan usage is enabled: the grant includes the plan scope and the session is signed in."""
        return PLAN_SCOPE in self.scopes and self.signed_in

    def secrets(self):
        return tuple(value for value in (self.access_token, self.refresh_token, self.id_token) if value)

    def without_tokens(self):
        return replace(self, access_token=None, refresh_token=None, id_token=None, token_type=None,
                       expires_at=None, earliest_refresh_at=None, signed_in=False)


def _number(value):
    return float(value) if type(value) in (int, float) and value == value and abs(value) < 1e13 else None


def _text(value, limit=16384):
    return value if isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() else None


# --- Windows Data Protection API -------------------------------------------------------------------------------

def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(raw):
        buffer = ctypes.create_string_buffer(raw, len(raw))
        return Blob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.POINTER(Blob), ctypes.c_void_p,
                         ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    source, keep_source = blob(data)
    entropy, keep_entropy = blob(_ENTROPY)
    result = Blob()
    if not function(ctypes.byref(source), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(result)):
        raise StoreError("the Windows data protection API refused the ChatGPT credentials")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)
        del keep_source, keep_entropy


def _seal(value):
    if os.name != "nt":
        return value
    return {"dpapi": base64.b64encode(_dpapi(value.encode("utf-8"), True)).decode("ascii")}


def _unseal(value):
    """The token, or None when it cannot be read back (for example a record copied from another account)."""
    if os.name != "nt":
        return _text(value)
    if not isinstance(value, dict) or not isinstance(value.get("dpapi"), str):
        return None
    try:
        return _text(_dpapi(base64.b64decode(value["dpapi"], validate=True), False).decode("utf-8"))
    except (StoreError, ValueError, UnicodeDecodeError):
        return None


# --- File system checks ----------------------------------------------------------------------------------------

def _check(path, *, directory):
    """Fail closed unless `path` is a private, current-user directory or regular file that is not a link."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise StoreError(f"cannot inspect {path}: {exc.strerror or 'unreadable'}") from None
    kind_ok = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if os.name == "nt":
        if getattr(info, "st_file_attributes", 0) & _REPARSE_POINT or not kind_ok:
            raise StoreError(f"{path} must be a plain {'folder' if directory else 'file'}, not a link or "
                             "junction; remove it and sign in again")
        return
    if stat.S_ISLNK(info.st_mode) or not kind_ok:
        raise StoreError(f"{path} must be a {'directory' if directory else 'regular file'}, not a link; remove "
                         "it and sign in again")
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise StoreError(f"{path} must belong to the current user and grant no access to group or others "
                         f"(chmod {'700' if directory else '600'} {path})")


def _check_parent(path):
    """The `crab-risk-scan` folder that holds the store: a real directory of the current user that nobody else can
    write to, never a link or junction (which could place the tokens in a synchronized folder or a checkout, or let
    another user swap the store between a check and a write). It may hold other CRAB data, so it need not be
    private itself."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise StoreError(f"cannot inspect {path}: {exc.strerror or 'unreadable'}") from None
    linked = getattr(info, "st_file_attributes", 0) & _REPARSE_POINT if os.name == "nt" else \
        stat.S_ISLNK(info.st_mode)
    if linked or not stat.S_ISDIR(info.st_mode) or (os.name != "nt" and info.st_uid != os.geteuid()):
        raise StoreError(f"{path} must be a directory of the current user, not a link or junction")
    if os.name != "nt" and info.st_mode & 0o022:
        raise StoreError(f"{path} must not be writable by group or others (chmod go-w {path})")


def _check_folder(path, info):
    if not stat.S_ISDIR(info.st_mode):
        raise StoreError(f"{path} must be a folder")
    if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
        raise StoreError(f"{path} can be changed by other users, so it must not lead to ChatGPT credentials; it "
                         f"must be yours (or root's) and not writable by group or others (chmod go-w {path})")


def _check_path(path, *, complete):
    """POSIX: follow `path` from / one component at a time, links included, as the system will, and require every
    folder on the way to belong to the current user or root and to be writable by nobody else (sticky folders such
    as /tmp excepted: others cannot rename what they do not own), and every link to belong to the user or root.
    Then no other user can change where the path leads between a check and a later write. OpenSSH's StrictModes
    protects ~/.ssh with the same rule. Before the store creates its folders a missing component ends the walk;
    with `complete`, every component must exist."""
    path = os.fspath(path)
    pending = list(Path(path if os.path.isabs(path) else os.path.join(os.getcwd(), path)).parts)
    current, hops = pending.pop(0), 0
    _check_folder(current, os.lstat(current))
    while pending:
        name = pending.pop(0)
        if name == "..":
            current = os.path.dirname(current)
            continue
        candidate = os.path.join(current, name)
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            if complete:
                raise StoreError(f"{candidate} disappeared while CRAB was checking it") from None
            return
        except OSError as exc:
            raise StoreError(f"cannot inspect {candidate}: {exc.strerror or 'unreadable'}") from None
        if not stat.S_ISLNK(info.st_mode):
            _check_folder(candidate, info)
            current = candidate
            continue
        hops += 1
        if info.st_uid not in (0, os.geteuid()) or hops > 40:
            raise StoreError(f"{candidate} is a link of another user or part of a link loop, so it must not lead to "
                             "ChatGPT credentials")
        target = os.readlink(candidate)
        parts = list(Path(target).parts)
        if os.path.isabs(target):
            current = parts.pop(0)
        pending[:0] = parts


def _make_folders(path):
    """Create `path` and every missing folder above it, each with mode 700 (mkdir -p would leave the folders above
    group-writable under umask 002)."""
    missing, current = [], Path(path)
    while not os.path.lexists(current) and current.parent != current:
        missing.append(current)
        current = current.parent
    for folder in reversed(missing):
        try:
            os.mkdir(folder, 0o700)
        except FileExistsError:
            pass  # created meanwhile: the complete walk that follows decides whether it may be used
        except OSError as exc:
            raise StoreError(f"cannot create {folder}: {exc.strerror or 'refused'}") from None


def _replace(source, target):
    """os.replace, retried briefly on Windows, where a reader that has the target open blocks the rename."""
    for attempt in range(50):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 49:
                raise
            time.sleep(0.02)


class Store:
    def __init__(self, root=None):
        self.root = Path(root) if root is not None else state_dir()
        if os.name == "nt" and PureWindowsPath(self.root).drive.startswith("\\\\"):
            # A UNC or device path: opening it would connect to another computer outside the network policy.
            raise StoreError("the ChatGPT account store must be on a local disk, not a network path")
        self.accounts = self.root / "accounts"

    def _directories(self, create):
        parent = self.root.parent
        posix = os.name != "nt"  # on Windows the tokens are sealed for the current user (DPAPI)
        if posix:
            _check_path(parent.parent, complete=False)  # before anything is created
        try:
            _check_parent(parent)
        except FileNotFoundError:
            if not create:
                return False
            _make_folders(parent)
            _check_parent(parent)
        if posix:
            _check_path(parent, complete=True)
        for directory in (self.root, self.accounts):
            try:
                _check(directory, directory=True)
            except FileNotFoundError:
                if not create:
                    return False
                try:
                    directory.mkdir(mode=0o700, exist_ok=False)
                    if os.name != "nt":
                        os.chmod(directory, 0o700)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise StoreError(f"cannot create {directory}: {exc.strerror or 'refused'}") from None
                _check(directory, directory=True)
        return True

    def _read(self, path):
        try:
            _check(path, directory=False)
        except FileNotFoundError:
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StoreError(f"cannot read {path}: {exc.strerror or 'unreadable'}") from None
        with os.fdopen(fd, "rb") as stream:
            if os.name != "nt":
                info = os.fstat(stream.fileno())
                if info.st_uid != os.geteuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
                    raise StoreError(f"{path} must belong to the current user with mode 600")
            data = stream.read(FILE_LIMIT + 1)
        if len(data) > FILE_LIMIT:
            raise StoreError(f"{path} is too large")
        return data

    def _write(self, path, data):
        temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(temp, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                _replace(temp, path)
                temp = None
            finally:
                if temp is not None:
                    with contextlib.suppress(OSError):
                        os.unlink(temp)
        except OSError as exc:
            raise StoreError(f"cannot write {path}: {exc.strerror or 'refused'}") from None
        _check(path, directory=False)

    def host_id(self):
        """This host's `ext_agent_host_id`, created on first use and kept for the life of the store."""
        self._directories(True)
        path = self.root / "host-id"
        data = self._read(path)
        if data is None:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            try:
                fd = os.open(path, flags, 0o600)
            except FileExistsError:
                pass  # another process created it first: use theirs
            except OSError as exc:
                raise StoreError(f"cannot create {path}: {exc.strerror or 'refused'}") from None
            else:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(f"urn:uuid:{uuid.uuid4()}\n".encode("ascii"))
            for _ in range(50):
                data = self._read(path)
                if data and data.endswith(b"\n"):
                    break
                time.sleep(0.01)
        data = data or b""
        value = data.decode("ascii", "replace").strip()
        if not _HOST_ID.fullmatch(value):
            raise StoreError(f"{path} does not hold a host id; remove it to create a new one")
        return value

    def _decode(self, data, include_tokens):
        try:
            document = json.loads(data)
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(document, dict) or document.get("version") != VERSION:
            return None
        client_id = _text(document.get("client_id"), 256)
        if client_id is None:
            return None
        scopes = document.get("scopes")
        scopes = tuple(sorted({s for s in scopes if isinstance(s, str) and _text(s, 128)})) \
            if isinstance(scopes, list) else ()
        tokens = {name: document.get(name) for name in TOKEN_FIELDS}
        record = Record(
            client_id=client_id, subject=_text(document.get("subject"), 512), email=_text(document.get("email"), 320),
            issuer=_text(document.get("issuer"), 256) or ISSUER, host_id=_text(document.get("ext_agent_host_id"), 256),
            scopes=scopes, token_type=_text(document.get("token_type"), 32),
            expires_at=_number(document.get("expires_at")),
            earliest_refresh_at=_number(document.get("earliest_refresh_at")),
            saved_at=_number(document.get("saved_at_epoch")),
            generation=document.get("generation") if type(document.get("generation")) is int else 0,
            welcomed=document.get("welcomed") is True,
            signouts=document.get("signouts") if type(document.get("signouts")) is int else 0,
            signed_in=tokens["refresh_token"] is not None and tokens["access_token"] is not None)
        if include_tokens:
            values = {name: _unseal(value) if value is not None else None for name, value in tokens.items()}
            record = replace(record, **values,
                             signed_in=values["refresh_token"] is not None and values["access_token"] is not None)
        return record

    def _encode(self, record):
        saved = record.saved_at if record.saved_at is not None else time.time()
        document = {
            "version": VERSION, "email": record.email, "issuer": record.issuer, "subject": record.subject,
            "client_id": record.client_id, "ext_agent_host_id": record.host_id,
            **{name: _seal(value) if value else None
               for name, value in (("id_token", record.id_token), ("access_token", record.access_token),
                                   ("refresh_token", record.refresh_token))},
            "token_type": record.token_type,
            "expires_in": None if record.expires_at is None else max(0, int(record.expires_at - saved)),
            "scopes": list(record.scopes),
            "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(saved)), "saved_at_epoch": saved,
            "expires_at": record.expires_at, "earliest_refresh_at": record.earliest_refresh_at,
            "generation": record.generation, "welcomed": record.welcomed, "signouts": record.signouts,
        }
        return (json.dumps(document, indent=2) + "\n").encode("utf-8")

    def load(self, record_id, include_tokens=True):
        if not isinstance(record_id, str) or not _ID.fullmatch(record_id) or not self._directories(False):
            return None
        data = self._read(self.accounts / f"{record_id}.json")
        record = None if data is None else self._decode(data, include_tokens)
        if record is None or record.id != record_id:
            return None
        return self._labelled([record])[0]

    def save(self, record):
        self._directories(True)
        self._write(self.accounts / f"{record.id}.json", self._encode(record))

    def records(self, include_tokens=False):
        if not self._directories(False):
            return []
        found = []
        for path in sorted(self.accounts.glob("*.json")):
            if _ID.fullmatch(path.stem) and (data := self._read(path)) is not None:
                record = self._decode(data, include_tokens)
                if record is not None and record.id == path.stem:
                    found.append(record)
        return self._labelled(found)

    def _labelled(self, records):
        """Label each record with its e-mail, plus `#<end of client id>` when another registration shares it."""
        everyone = records if len(records) > 1 else self._peers(records)
        emails = [r.email for r in everyone]
        for record in records:
            name = record.email or "chatgpt-account"
            shared = record.email is None or emails.count(record.email) > 1
            record.label = f"{name}#{record.client_id[-6:]}" if shared else name
        return records

    def _peers(self, records):
        if not records or not self.accounts.is_dir():
            return records
        others = []
        for path in sorted(self.accounts.glob("*.json")):
            if path.stem != records[0].id and _ID.fullmatch(path.stem):
                with contextlib.suppress(StoreError):
                    if (data := self._read(path)) is not None and (other := self._decode(data, False)):
                        others.append(other)
        return records + others

    def active(self, include_tokens=False):
        if not self._directories(False):
            return None
        data = self._read(self.root / "active")
        identifier = None if data is None else data.decode("ascii", "replace").strip()
        return self.load(identifier, include_tokens) if identifier else None

    def set_active(self, record_id):
        self._directories(True)
        self._write(self.root / "active", f"{record_id}\n".encode("ascii"))

    def find(self, selector, include_tokens=False):
        """The record whose id, label or (unique) e-mail is `selector`, else None."""
        records = self.records(include_tokens)
        for match in ([r for r in records if selector in (r.id, r.label)],
                      [r for r in records if r.email == selector]):
            if len(match) == 1:
                return match[0]
        return None

    @contextlib.contextmanager
    def lock(self, record_id):
        """Exclusive lock of one registration, shared by threads and processes, waiting at most LOCK_WAIT."""
        if not _ID.fullmatch(record_id):
            raise StoreError("invalid account id")
        self._directories(True)
        path = self.accounts / f"{record_id}.lock"
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags, 0o600)
        except OSError as exc:
            raise StoreError(f"cannot open {path}: {exc.strerror or 'refused'}") from None
        try:
            _check(path, directory=False)
            deadline = time.monotonic() + LOCK_WAIT
            if os.name == "nt":
                import msvcrt
                acquire = lambda: (os.lseek(fd, 0, os.SEEK_SET), msvcrt.locking(fd, msvcrt.LK_NBLCK, 1))  # noqa: E731
                release = lambda: (os.lseek(fd, 0, os.SEEK_SET), msvcrt.locking(fd, msvcrt.LK_UNLCK, 1))  # noqa: E731
            else:
                import fcntl
                acquire = lambda: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # noqa: E731
                release = lambda: fcntl.flock(fd, fcntl.LOCK_UN)  # noqa: E731
            while True:
                try:
                    acquire()
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise StoreError("another CRAB process is still renewing or changing this ChatGPT "
                                         "account; try again") from None
                    time.sleep(0.02)
            try:
                yield
            finally:
                release()
        finally:
            os.close(fd)

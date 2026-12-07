"""Bounded Docker and OCI readers. Only canonical, verified exports reach engines."""
import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import tempfile
import zlib
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from .evidence import array, mapping, network_path, reject_constant
from .image_targets import reference

_OCI = "application/vnd.oci.image."
_MANIFEST = _OCI + "manifest.v1+json"
_CONFIG = _OCI + "config.v1+json"
_LAYERS = frozenset(_OCI + prefix + suffix for prefix in ("layer.v1.tar", "layer.nondistributable.v1.tar")
                    for suffix in ("", "+gzip", "+zstd"))
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_MEMBERS = 8192
_MAX_JSON = 1024 * 1024
_BLOCK = tarfile.BLOCKSIZE
_END = bytes(_BLOCK)
_STRUCT_KEYS = {key.casefold(): key for key in (
    "imageLayoutVersion", "schemaVersion", "mediaType", "artifactType", "subject", "manifests", "config",
    "layers", "digest", "size", "urls", "data", "platform", "os", "architecture", "rootfs", "type", "diff_ids", "User",
)}


class _Unsupported(ValueError):
    """Valid syntax outside the supported image or tar formats."""


class _Limit(ValueError):
    """Archive exceeds the inspection limits."""


def _struct(value):
    # OCI field names are case-sensitive, but common runtime decoders are not.
    # Never infer a default or a clean verdict from disagreeing interpretations.
    value = mapping(value)
    if any(key != _STRUCT_KEYS.get(key.casefold(), key) for key in value):
        raise ValueError("ambiguous field name")
    return value


def _members(stream, size):
    """Index offsets, not contents. Reject extensions *before* tarfile could consume them."""
    members = {}
    while True:
        header = stream.read(_BLOCK)
        if header == _END:
            # Do not let a second, concatenated layout hide behind an end marker.
            remaining = size - stream.tell()
            if (not _BLOCK <= remaining <= _MAX_JSON or remaining % _BLOCK or
                    any(stream.read(remaining)) or stream.tell() != size):
                raise ValueError("invalid tar padding")
            break
        if len(members) >= _MAX_MEMBERS:
            raise _Limit
        info = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        if info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
            raise _Unsupported
        name = info.name.removeprefix("./")
        parts = name.split("/")
        if (not name.isprintable() or "\\" in name or ":" in name or
                (not (name == "." and info.isdir()) and any(p in ("", ".", "..") for p in parts)) or
                name in members or info.size < 0 or (info.isdir() and info.size != 0)):
            raise ValueError("invalid or duplicate member")
        start = stream.tell()
        end = start + (info.size + _BLOCK - 1) // _BLOCK * _BLOCK
        if end > size:
            raise ValueError("truncated member")
        members[name] = None if info.isdir() else (start, info.size)
        stream.seek(end)
    for name in members:
        while "/" in name:
            name = name.rsplit("/", 1)[0]
            if members.get(name) is not None:
                raise ValueError("non-directory ancestor")
    return members


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _schema(doc, media_type):
    if (type(doc.get("schemaVersion")) is not int or doc["schemaVersion"] != 2 or
            doc.get("mediaType", media_type) != media_type or "artifactType" in doc or "subject" in doc):
        raise _Unsupported


def _runtime_user(config):
    if config.get("os") != "linux":
        return False, "image_platform_unsupported"
    user = _struct(config.get("config", {})).get("User", "")
    if user == "":
        return True, None
    if isinstance(user, str) and len(user) <= 256:
        uid, separator, group = user.partition(":")
        if not separator or (re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", group) and
                             (not group.isdecimal() or int(group) < 2**31)):
            if uid == "root":
                return True, None
            if re.fullmatch(r"[0-9]+", uid):
                number = int(uid)
                if number < 2**31:
                    return number == 0, None
    # Non-root *names* may alias UID 0. No account or environment resolution.
    return False, "image_user_unknown"


_MAX_BYTES = 8 * 1024**3
_CHUNK = 128 * 1024


@dataclass
class Image:
    digest: str
    kind: str
    config_digest: str
    platform: str
    tags: set[str]
    root: bool
    reason: str | None
    archive: Path | None


@contextmanager
def _regular(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise _Unsupported
    flags = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with open(path, "rb", buffering=0, opener=lambda p, f: os.open(p, f | flags)) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _Unsupported
        if info.st_size > _MAX_BYTES:
            raise _Limit
        yield stream, info.st_size


@contextmanager
def _directory_member(root, name):
    # Only fixed OCI names and validated hex digests reach this function.
    # Pin each parent on POSIX so concurrent renames cannot redirect a blob read.
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        with ExitStack() as stack:
            parent = None
            for part in (root, *name.split("/")[:-1]):
                parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                stack.callback(os.close, parent)
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            fd = os.open(name.split("/")[-1], flags, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise _Unsupported
                if info.st_size > _MAX_BYTES:
                    raise _Limit
                yield stream, info.st_size
    else:
        path = root
        for part in name.split("/"):
            path = path / part
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise _Unsupported
        if info.st_nlink != 1:
            raise _Unsupported
        with _regular(path) as entry:
            yield entry


class _Reader:
    def __init__(self, path, stream=None, size=None):
        self.path = path
        self.stream = stream
        self.members = _members(stream, size) if stream else None
        self.remaining = self.stored_remaining = _MAX_BYTES

    @contextmanager
    def member(self, name):
        if self.members is None:
            with _directory_member(self.path, name) as entry:
                yield entry
        else:
            member = self.members.get(name)
            if member is None:
                raise ValueError("missing member")
            start, size = member
            self.stream.seek(start)
            yield self.stream, size

    def metadata(self, name, digest=None):
        with self.member(name) as (stream, size):
            if size > _MAX_JSON:
                raise _Limit
            raw = stream.read(size)
            if len(raw) != size or (digest and _hash(raw) != digest):
                raise ValueError("metadata integrity mismatch")
            return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                              parse_constant=reject_constant), raw

    def descriptor(self, value, types):
        desc = _struct(value)
        if desc.keys() & {"urls", "data", "artifactType"} or desc.get("mediaType") not in types:
            raise _Unsupported
        digest = desc.get("digest")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError("invalid digest")
        name = "blobs/sha256/" + digest[7:]
        with self.member(name) as (_, size):
            if type(desc.get("size")) is not int or size != desc["size"]:
                raise ValueError("wrong descriptor size")
        return name, digest


def _hash(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _select(entries, selector, identity):
    entries = array(entries)
    if selector:
        entries = [entry for entry in entries if identity(mapping(entry)) == selector]
    if len(entries) != 1:
        raise _Unsupported
    return mapping(entries[0])


def _oci(reader, selector):
    if _struct(reader.metadata("oci-layout")[0]).get("imageLayoutVersion") != "1.0.0":
        raise _Unsupported
    index = _struct(reader.metadata("index.json")[0])
    _schema(index, _OCI + "index.v1+json")
    entry = _select(index.get("manifests"), selector, lambda row: row.get("digest"))
    name, digest = reader.descriptor(entry, (_MANIFEST, "application/vnd.docker.distribution.manifest.v2+json"))
    manifest = _struct(reader.metadata(name, digest)[0])
    _schema(manifest, entry["mediaType"])
    configs = (_CONFIG, "application/vnd.docker.container.image.v1+json")
    name, config_digest = reader.descriptor(manifest.get("config"), configs)
    config, raw = reader.metadata(name, config_digest)
    if "platform" in entry:
        platform = _struct(entry["platform"])
        if any(not platform.get(k) or platform[k] != mapping(config).get(k) for k in ("os", "architecture")):
            raise ValueError("inconsistent platform")
        if platform.get("variant") != config.get("variant"):
            raise _Unsupported
    annotations = mapping(entry.get("annotations", {}))
    tags = {ref for key in ("org.opencontainers.image.ref.name", "io.containerd.image.name")
            if (ref := reference(annotations.get(key)))}
    types = _LAYERS | {"application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.docker.image.rootfs.diff.tar"}
    descriptors = array(manifest.get("layers"))
    if len(descriptors) > 256:
        raise _Limit
    layers = [reader.descriptor(layer, types) for layer in descriptors]
    return config, raw, digest, tags, layers


def _docker(reader, selector):
    def identity(row):
        name = row["Config"]
        if not isinstance(name, str) or not re.fullmatch(r"(?:[0-9a-f]{64}\.json|blobs/sha256/[0-9a-f]{64})", name):
            raise _Unsupported
        return "sha256:" + name.split("/")[-1].removesuffix(".json")

    entry = _select(reader.metadata("manifest.json")[0], selector, identity)
    digest = identity(entry)
    config, raw = reader.metadata(entry["Config"], digest)
    tags = {tag for tag in array(entry.get("RepoTags") or []) if reference(tag)}
    layers = []
    for name in array(entry.get("Layers")):
        if not isinstance(name, str) or len(name) > 256 or reader.members.get(name) is None:
            raise ValueError("missing layer")
        blob = name.startswith("blobs/sha256/")
        layers.append((name, "sha256:" + name.split("/")[-1] if blob else None))
    return config, raw, digest, tags, layers


def _add(archive, name, stream, size):
    member = tarfile.TarInfo(name)
    member.size = size
    archive.addfile(member, stream)


def _layer(reader, layer, diff_id, archive, name):
    """Hash stored bytes and the bounded, decoded layer without extracting files."""
    source, digest = layer
    with tempfile.TemporaryFile() as stored:
        with reader.member(source) as (stream, size):
            reader.stored_remaining -= size
            if reader.stored_remaining < 0:
                raise _Limit
            checksum = hashlib.sha256()
            while size:
                block = stream.read(min(size, _CHUNK))
                if not block:
                    raise ValueError("truncated layer")
                size -= len(block)
                checksum.update(block)
                stored.write(block)
            if digest and digest != "sha256:" + checksum.hexdigest():
                raise ValueError("wrong layer digest")
        stored.seek(0)
        magic = stored.read(4)
        stored.seek(0)
        if magic == b"\x28\xb5\x2f\xfd":
            raise _Unsupported
        if not magic.startswith(b"\x1f\x8b"):
            reader.remaining -= stored.seek(0, io.SEEK_END)
            if reader.remaining < 0:
                raise _Limit
            if "sha256:" + checksum.hexdigest() != diff_id:
                raise ValueError("wrong diff ID")
            if archive:
                size = stored.tell()
                stored.seek(0)
                _add(archive, name, stored, size)
            return
        with tempfile.TemporaryFile() as decoded, gzip.GzipFile(fileobj=stored) as data:
            checksum = hashlib.sha256()
            while block := data.read(_CHUNK):
                reader.remaining -= len(block)
                if reader.remaining < 0:
                    raise _Limit
                checksum.update(block)
                if archive:
                    decoded.write(block)
            if "sha256:" + checksum.hexdigest() != diff_id:
                raise ValueError("wrong diff ID")
            if archive:
                size = decoded.tell()
                decoded.seek(0)
                _add(archive, name, decoded, size)


def _inspect(reader, selector, output, verify):
    oci = reader.members is None or "oci-layout" in reader.members or "index.json" in reader.members
    config, raw, digest, tags, layers = (_oci if oci else _docker)(reader, selector)
    config = _struct(config)
    rootfs = _struct(config.get("rootfs"))
    ids = array(rootfs.get("diff_ids"))
    if rootfs.get("type") != "layers" or len(ids) != len(layers) or any(
            not isinstance(d, str) or not _DIGEST.fullmatch(d) for d in ids):
        raise ValueError("invalid rootfs")
    if len(ids) > 256:
        raise _Limit
    root, reason = _runtime_user(config)
    arch = config.get("architecture")
    if not isinstance(arch, str) or not re.fullmatch("[a-z0-9_.-]{1,32}", arch):
        raise ValueError("invalid architecture")
    platform = "linux/" + arch if config.get("os") == "linux" else "unsupported"
    if "variant" in config:
        if not re.fullmatch("[a-z0-9_.-]{1,32}", config["variant"]):
            raise _Unsupported
        platform += "/" + config["variant"]
    image = Image(digest, "manifest" if oci else "config", _hash(raw), platform, tags, root, reason, output)
    if output:
        with tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as archive:
            config_name = image.config_digest[7:] + ".json"
            _add(archive, config_name, io.BytesIO(raw), len(raw))
            names = []
            for index, (layer, diff_id) in enumerate(zip(layers, ids)):
                name = f"{index:064x}/layer.tar"
                _layer(reader, layer, diff_id, archive, name)
                names.append(name)
            manifest = json.dumps([{"Config": config_name, "RepoTags": [], "Layers": names}]).encode()
            _add(archive, "manifest.json", io.BytesIO(manifest), len(manifest))
    elif verify or not oci:
        for layer, diff_id in zip(layers, ids):
            _layer(reader, layer, diff_id, None, None)
    return image


def prepare_image(path, *, selector=None, output=None, verify=True):
    """Read one target. Never give an engine the original path or unselected members."""
    try:
        if network_path(os.fspath(path)):
            raise _Unsupported
        path = Path(path)
        info = path.lstat()
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise _Unsupported
        if stat.S_ISDIR(info.st_mode):
            return _inspect(_Reader(path), selector, output, verify), None
        with _regular(path) as (stream, size):
            return _inspect(_Reader(path, stream, size), selector, output, verify), None
    except _Unsupported:
        return None, "image_archive_unsupported"
    except _Limit:
        return None, "image_archive_limit"
    except (gzip.BadGzipFile, zlib.error, EOFError, KeyError, ValueError, TypeError, RecursionError, tarfile.TarError):
        return None, "image_archive_invalid"
    except OSError:
        return None, "image_archive_unreadable"


def inspect_image(path: str | Path) -> tuple[str | None, bool, str | None]:
    """Compatibility metadata probe. CLI engine handoffs always verify layer bytes."""
    image, error = prepare_image(path, verify=False)
    return (image.digest, image.root, image.reason) if image else (None, False, error)

"""Inspect the configured user of a single local OCI image without unpacking layers."""
import hashlib
import json
import os
import re
import stat
import tarfile
from pathlib import Path

from .evidence import array, mapping, network_path, reject_constant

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


def _json(stream, member, digest=None):
    if member is None:
        raise ValueError("missing OCI metadata")
    start, size = member
    if size > _MAX_JSON:
        raise _Limit
    stream.seek(start)
    raw = stream.read(size)
    if len(raw) != size or (digest and hashlib.sha256(raw).hexdigest() != digest[7:]):
        raise ValueError("metadata integrity mismatch")
    return _struct(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=reject_constant))


def _descriptor(desc, media_types, members):
    desc = _struct(desc)
    if "urls" in desc or "data" in desc or "artifactType" in desc:
        raise _Unsupported
    if desc.get("mediaType") not in media_types:
        raise _Unsupported
    digest = desc.get("digest")
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("invalid sha256 digest")
    member = members.get("blobs/sha256/" + digest[7:])
    if member is None or type(desc.get("size")) is not int or member[1] != desc["size"]:
        raise ValueError("missing or incorrectly sized blob")
    return digest, member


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


def _inspect(stream, size):
    members = _members(stream, size)
    if _json(stream, members.get("oci-layout")).get("imageLayoutVersion") != "1.0.0":
        raise _Unsupported
    index = _json(stream, members.get("index.json"))
    _schema(index, _OCI + "index.v1+json")
    images = array(index.get("manifests"))
    if len(images) != 1:
        raise _Unsupported
    digest, member = _descriptor(images[0], (_MANIFEST,), members)
    manifest = _json(stream, member, digest)
    _schema(manifest, _MANIFEST)
    config_digest, member = _descriptor(manifest.get("config"), (_CONFIG,), members)
    config = _json(stream, member, config_digest)
    layers = array(manifest.get("layers"))
    rootfs = _struct(config.get("rootfs"))
    diff_ids = array(rootfs.get("diff_ids"))
    if rootfs.get("type") != "layers" or len(diff_ids) != len(layers):
        raise ValueError("inconsistent layer configuration")
    for layer, diff_id in zip(layers, diff_ids):
        _descriptor(layer, _LAYERS, members)  # Check references, never read or hash layer data.
        if not isinstance(diff_id, str) or not _DIGEST.fullmatch(diff_id):
            raise ValueError("invalid layer identifier")
    if not isinstance(config.get("architecture"), str) or not config["architecture"]:
        raise ValueError("missing image architecture")
    if "platform" in images[0]:
        platform = _struct(images[0]["platform"])
        if any(not platform.get(k) or platform[k] != config.get(k) for k in ("os", "architecture")):
            raise ValueError("inconsistent platform")
    root, reason = _runtime_user(config)
    return digest, root, reason


def inspect_image(path: str | Path) -> tuple[str | None, bool, str | None]:
    """Return (verified manifest digest, configured root, incomplete reason).

    A false root flag is a non-root verdict only when the reason is None.
    Supports regular uncompressed tar archives of single-manifest OCI layouts.
    """
    try:
        if network_path(os.fspath(path)) or not stat.S_ISREG(Path(path).lstat().st_mode):
            raise _Unsupported
        flags = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with open(path, "rb", buffering=0, opener=lambda p, f: os.open(p, f | flags)) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise _Unsupported
            return _inspect(stream, info.st_size)
    except _Unsupported:
        return None, False, "image_archive_unsupported"
    except _Limit:
        return None, False, "image_archive_limit"
    except OSError:
        return None, False, "image_archive_unreadable"
    except (ValueError, TypeError, RecursionError, tarfile.HeaderError):
        return None, False, "image_archive_invalid"

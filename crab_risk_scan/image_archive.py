"""Validated, daemon-free reader for Docker and OCI image archives. Standard library only.

Inputs: OCI image layout directories, OCI layout tar archives (`docker buildx build --output type=oci`,
`skopeo copy ... oci-archive:`), `docker save` tars from Docker 25 and later (an OCI layout plus
`manifest.json`) and legacy `docker save` / `podman save` tars (`manifest.json` only).

`open_archive` validates paths, links, member types and limits, verifies every content digest and selects
one image, all without reading a layer byte. Only `ImageArchive.export` reads layers: it validates each
layer's tar members, verifies the stored digest and the DiffID, and writes a single-image OCI layout that
engines read instead of the untrusted input. Later consumers (secrets, EOL, attribution) iterate layer
entries of that verified copy with `VerifiedImage.layer_entries`.
"""
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from .evidence import network_path, reject_constant

OCI = "application/vnd.oci.image."
OCI_INDEX = OCI + "index.v1+json"
OCI_MANIFEST = OCI + "manifest.v1+json"
OCI_CONFIG = OCI + "config.v1+json"
DOCKER = "application/vnd.docker."
DOCKER_LIST = DOCKER + "distribution.manifest.list.v2+json"
DOCKER_MANIFEST = DOCKER + "distribution.manifest.v2+json"
DOCKER_CONFIG = DOCKER + "container.image.v1+json"
INDEXES = (OCI_INDEX, DOCKER_LIST)
CONFIGS = {OCI_MANIFEST: OCI_CONFIG, DOCKER_MANIFEST: DOCKER_CONFIG}
COMPRESSION = {**{OCI + kind + suffix: method for kind in ("layer.v1.tar", "layer.nondistributable.v1.tar")
                  for suffix, method in (("", "none"), ("+gzip", "gzip"), ("+zstd", "zstd"))},
               DOCKER + "image.rootfs.diff.tar.gzip": "gzip"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REF_NAMES = ("org.opencontainers.image.ref.name", "io.containerd.image.name")
CHUNK = 1024 * 1024
BLOCK = tarfile.BLOCKSIZE
ZERO = bytes(BLOCK)
END_PADDING = 1024 * 1024
# Field names are case-sensitive, but common decoders are not: a case variant of a known field is ambiguous.
_KEYS = {key.casefold(): key for key in (
    "imageLayoutVersion", "schemaVersion", "mediaType", "artifactType", "subject", "manifests", "config", "layers",
    "digest", "size", "urls", "data", "platform", "os", "architecture", "variant", "rootfs", "type", "diff_ids",
    "User", "annotations")}
_LEGACY_KEYS = {key.casefold(): key for key in ("Config", "RepoTags", "Layers", "LayerSources")}
_LAYER_TYPES = {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE,
                tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE}
_OUTER_TYPES = {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE}


class ArchiveError(ValueError):
    """The archive cannot be identified or analyzed. `reason` is a stable report identifier; `format` is set
    when the layout was recognized before the failure."""

    format = None

    def __init__(self, reason, candidates=()):
        super().__init__(reason)
        self.reason = reason
        self.candidates = tuple(candidates)


@dataclass(frozen=True)
class Limits:
    members: int = 8192                 # outer archive members
    metadata: int = 1024 * 1024         # bytes per JSON document
    metadata_total: int = 64 * 1024 * 1024
    extension: int = 64 * 1024          # PAX and GNU long-name bytes per member
    descriptors: int = 1024
    depth: int = 4
    layers: int = 256
    stored: int = 64 * 1024 ** 3        # stored layer bytes, all layers
    layer_size: int = 32 * 1024 ** 3    # uncompressed bytes per layer
    expanded: int = 64 * 1024 ** 3      # uncompressed bytes, all layers
    entries: int = 1_000_000            # layer entries, all layers
    name: int = 4096


@dataclass(frozen=True)
class Platform:
    os: str
    architecture: str
    variant: str | None = None

    @classmethod
    def parse(cls, text):
        parts = text.split("/") if isinstance(text, str) else []
        if not 2 <= len(parts) <= 3 or not all(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,31}", part) for part in parts):
            raise ValueError("expected OS/ARCH or OS/ARCH/VARIANT")
        return cls(*parts)

    def __str__(self):
        return "/".join(part for part in (self.os, self.architecture, self.variant) if part)

    def matches(self, other):
        return other is not None and (self.os, self.architecture) == (other.os, other.architecture) and \
            (self.variant is None or self.variant == other.variant)


@dataclass(frozen=True)
class Layer:
    media_type: str
    compression: str          # none, gzip or zstd; legacy layers are sniffed when exported
    diff_id: str
    size: int                 # stored bytes
    digest: str | None        # stored digest; None for legacy layers until exported
    member: str               # name inside the source


@dataclass(frozen=True)
class Candidate:
    digest: str
    platform: str | None
    disposition: str          # selected, not_selected, missing, attestation, unsupported


@dataclass(frozen=True)
class Identity:
    manifest_digest: str | None
    config_digest: str
    index_digest: str | None
    platform: Platform | None
    layers: tuple

    @property
    def image_digest(self):
        return self.manifest_digest or self.config_digest


# --- Tar members ---------------------------------------------------------------------------------


@dataclass
class Member:
    name: str
    type: bytes
    size: int
    linkname: str
    mode: int
    _stream: object = field(default=None, repr=False)
    _left: int = 0

    def read(self, limit):
        """At most `limit` content bytes of this member; valid only until iteration advances."""
        if self._stream is None or self.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE):
            return b""
        data = self._stream.read(min(limit, self._left))
        self._left -= len(data)
        return data


class _Tar:
    """Sequential tar reader for untrusted input: extensions, names, types and termination are validated."""

    def __init__(self, read, skip, *, limits, types, layer):
        self._read, self._skip, self.limits, self.types, self.layer = read, skip, limits, types, layer
        self.position = 0

    def exact(self, size):
        data = self._read(size)
        if len(data) != size:
            raise ArchiveError("image_archive_invalid")
        self.position += size
        return data

    def skip(self, size):
        self._skip(size)
        self.position += size

    def _extension(self, info):
        if info.size > self.limits.extension:
            raise ArchiveError("image_archive_limit")
        data = self.exact(-(-info.size // BLOCK) * BLOCK)[:info.size]
        return data

    def members(self, *, on_end):
        names, files, parents = set(), set(), set()
        pax, long_name, long_link = {}, None, None
        while True:
            header = self.exact(BLOCK)
            if header == ZERO:
                on_end(self)
                return
            try:
                info = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
            except tarfile.HeaderError:
                raise ArchiveError("image_archive_invalid") from None
            if info.type == tarfile.XHDTYPE:
                pax = _pax(self._extension(info))
                continue
            if info.type == tarfile.GNUTYPE_LONGNAME:
                long_name = self._extension(info).rstrip(b"\0").decode("utf-8", "surrogateescape")
                continue
            if info.type == tarfile.GNUTYPE_LONGLINK:
                long_link = self._extension(info).rstrip(b"\0").decode("utf-8", "surrogateescape")
                continue
            if info.type not in self.types:
                raise ArchiveError("image_layer_unsupported" if self.layer else "image_archive_unsupported")
            name = pax.get("path", long_name if long_name is not None else info.name)
            link = pax.get("linkpath", long_link if long_link is not None else info.linkname)
            size = int(pax["size"]) if "size" in pax else info.size
            pax, long_name, long_link = {}, None, None
            directory = info.type == tarfile.DIRTYPE
            name = _member_name(name, directory=directory, layer=self.layer, limit=self.limits.name)
            if size < 0 or (size and info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE)):
                raise ArchiveError("image_archive_invalid")
            if len(link) > self.limits.name or "\0" in link:
                raise ArchiveError("image_archive_invalid")
            ancestors = _ancestors(name)
            if (name in files or (not directory and (name in names or name in parents))
                    or any(parent in files for parent in ancestors)):
                raise ArchiveError("image_archive_invalid")
            if info.type == tarfile.LNKTYPE and self.layer and _member_name(
                    link, directory=False, layer=True, limit=self.limits.name) not in files:
                raise ArchiveError("image_archive_invalid")
            names.add(name)
            parents.update(ancestors)
            if not directory:
                files.add(name)
            padded = -(-size // BLOCK) * BLOCK
            yield name, info.type, size, link, info.mode, padded
            # The caller consumes or skips exactly `padded` content bytes before resuming.


def _pax(data):
    records, position = {}, 0
    while position < len(data):
        space = data.find(b" ", position)
        if space < 0:
            raise ArchiveError("image_archive_invalid")
        try:
            length = int(data[position:space])
        except ValueError:
            raise ArchiveError("image_archive_invalid") from None
        record = data[space + 1:position + length]
        if length <= 0 or position + length > len(data) or not record.endswith(b"\n") or b"=" not in record:
            raise ArchiveError("image_archive_invalid")
        key, value = record[:-1].split(b"=", 1)
        records[key.decode("utf-8", "surrogateescape")] = value.decode("utf-8", "surrogateescape")
        position += length
    if "size" in records and not records["size"].isdigit():
        raise ArchiveError("image_archive_invalid")
    return records


def _member_name(name, *, directory, layer, limit):
    if len(name) > limit or "\0" in name or not name:
        raise ArchiveError("image_archive_invalid")
    if layer:
        name = name.lstrip("/")
        while name.startswith("./"):
            name = name[2:]
        name = name.rstrip("/") if directory else name
        if name in ("", "."):
            return "."
        parts = name.split("/")
        if any(part in ("", "..") for part in parts):
            raise ArchiveError("image_archive_invalid")
        return name
    name = name.removeprefix("./")
    if directory:
        name = name.rstrip("/") or "."
    if name == "." and directory:
        return name
    parts = name.split("/")
    if (not name.isprintable() or "\\" in name or ":" in name or name.startswith("/")
            or any(part in ("", ".", "..") for part in parts)):
        raise ArchiveError("image_archive_invalid")
    return name


def _ancestors(name):
    parts = name.split("/")
    return ["/".join(parts[:index]) for index in range(1, len(parts))]


# --- Sources ----------------------------------------------------------------------------------------


class _TarSource:
    """An uncompressed tar archive, indexed by offsets before any member content is read."""

    format = None

    def __init__(self, stream, size, limits):
        self.stream, self.size, self.limits = stream, size, limits
        self.members, links, count = {}, {}, 0
        reader = _Tar(stream.read, lambda n: stream.seek(n, os.SEEK_CUR), limits=limits, types=_OUTER_TYPES,
                      layer=False)
        for name, kind, size, link, _mode, padded in reader.members(on_end=self._end):
            count += 1
            if count > limits.members:
                raise ArchiveError("image_archive_limit")
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                links[name] = (kind, link)
            elif kind != tarfile.DIRTYPE:
                if reader.position + padded > self.size:
                    raise ArchiveError("image_archive_invalid")
                self.members[name] = (reader.position, size)
            reader.skip(padded)
        # `docker save` de-duplicates layers with links. A link must name a regular member inside the archive:
        # no escape, no absolute target and no chain.
        regular = dict(self.members)
        for name, (kind, link) in links.items():
            target = link if kind == tarfile.LNKTYPE else "/".join(name.split("/")[:-1] + [link])
            parts = []
            for part in target.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    if not parts:
                        raise ArchiveError("image_archive_invalid")
                    parts.pop()
                else:
                    parts.append(part)
            resolved = "/".join(parts)
            if link.startswith("/") or resolved not in regular:
                raise ArchiveError("image_archive_invalid")
            self.members[name] = regular[resolved]

    def _end(self, reader):
        # Do not let a second, concatenated archive hide behind the end marker. Writers pad the archive to
        # their record size, at most END_PADDING bytes, with zeros.
        remaining = self.size - reader.position
        if not BLOCK <= remaining <= END_PADDING or remaining % BLOCK:
            raise ArchiveError("image_archive_invalid")
        if any(self.stream.read(remaining)):
            raise ArchiveError("image_archive_invalid")

    def blob_size(self, name):
        member = self.members.get(name)
        return None if member is None else member[1]

    def has(self, name):
        return name in self.members

    def read(self, name, limit):
        start, size = self.members[name]
        if size > limit:
            raise ArchiveError("image_archive_limit")
        self.stream.seek(start)
        data = self.stream.read(size)
        if len(data) != size:
            raise ArchiveError("image_archive_invalid")
        return data

    def open(self, name):
        start, size = self.members[name]
        return _Window(self.stream, start, size)


class _Window:
    """A bounded view of one archive member."""

    def __init__(self, stream, start, size):
        self.stream, self.position, self.left = stream, start, size

    def read(self, size=CHUNK):
        size = min(size, self.left)
        if size <= 0:
            return b""
        self.stream.seek(self.position)
        data = self.stream.read(size)
        if not data:
            raise ArchiveError("image_archive_invalid")
        self.position += len(data)
        self.left -= len(data)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _DirectorySource:
    """An OCI layout directory. Only oci-layout, index.json and blobs/sha256/<hex> are ever opened, each
    without following links or reparse points."""

    def __init__(self, root):
        self.root = root

    ALLOWED = re.compile(r"oci-layout|index\.json|blobs/sha256/[0-9a-f]{64}")

    def _open(self, name):
        if not self.ALLOWED.fullmatch(name):
            raise ArchiveError("image_archive_invalid")
        parts = name.split("/")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            if os.name == "posix":
                folder = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    for part in parts[:-1]:
                        child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)
                        os.close(folder)
                        folder = child
                    handle = os.open(parts[-1], flags, dir_fd=folder)
                finally:
                    os.close(folder)
            else:
                # No dir_fd on Windows: refuse links and reparse points on every component, then check
                # that the opened handle is the file that was inspected.
                path = self.root
                for part in parts:
                    path = os.path.join(path, part)
                    info = os.lstat(path)
                    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                        raise ArchiveError("image_archive_invalid")
                handle = os.open(path, flags)
                opened = os.fstat(handle)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    os.close(handle)
                    raise ArchiveError("image_archive_invalid")
        except FileNotFoundError:
            raise
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                raise ArchiveError("image_archive_invalid") from None
            raise
        stream = os.fdopen(handle, "rb")
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            stream.close()
            raise ArchiveError("image_archive_invalid")
        return stream

    def blob_size(self, name):
        try:
            with self._open(name) as stream:
                return os.fstat(stream.fileno()).st_size
        except FileNotFoundError:
            return None

    def has(self, name):
        return bool(self.ALLOWED.fullmatch(name)) and self.blob_size(name) is not None

    def read(self, name, limit):
        with self._open(name) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ArchiveError("image_archive_limit")
        return data

    def open(self, name):
        return self._open(name)


# --- Metadata -------------------------------------------------------------------------------------


def _unique(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate key")
        document[key] = value
    return document


def _struct(value, keys=_KEYS):
    if not isinstance(value, dict) or any(key != keys.get(key.casefold(), key) for key in value):
        raise ArchiveError("image_archive_invalid")
    return value


def _array(value):
    if not isinstance(value, list):
        raise ArchiveError("image_archive_invalid")
    return value


class _Metadata:
    def __init__(self, source, limits):
        self.source, self.limits, self.total = source, limits, 0

    def json(self, name, digest=None, size=None, keys=_KEYS, array=False):
        if not self.source.has(name):
            raise ArchiveError("image_archive_invalid")
        raw = self.source.read(name, self.limits.metadata)
        self.total += len(raw)
        if self.total > self.limits.metadata_total:
            raise ArchiveError("image_archive_limit")
        if (size is not None and len(raw) != size) or (digest and hashlib.sha256(raw).hexdigest() != digest[7:]):
            raise ArchiveError("image_digest_mismatch")
        try:
            document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            raise ArchiveError("image_archive_invalid") from None
        return (_array(document) if array else _struct(document, keys)), raw


def _descriptor(desc):
    desc = _struct(desc)
    digest, size = desc.get("digest"), desc.get("size")
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or type(size) is not int or size < 0:
        raise ArchiveError("image_archive_invalid")
    if not isinstance(desc.get("mediaType"), str):
        raise ArchiveError("image_archive_invalid")
    return desc


def _blob(digest):
    return "blobs/sha256/" + digest[7:]


def _platform(value):
    if value is None:
        return None
    value = _struct(value)
    os_name, architecture, variant = value.get("os"), value.get("architecture"), value.get("variant")
    if not all(isinstance(item, str) and item for item in (os_name, architecture)) or \
            (variant is not None and not isinstance(variant, str)):
        raise ArchiveError("image_archive_invalid")
    return Platform(os_name, architecture, variant or None)


def _label(platform):
    return str(platform) if platform else None


@dataclass
class _Option:
    """An image candidate before selection."""
    digest: str
    names: tuple
    index_digest: str | None
    platform: Platform | None
    media_type: str | None = None
    size: int | None = None
    entry: dict | None = None      # legacy manifest.json entry


class ImageArchive:
    """One selected image of an archive. Use as a context manager."""

    def __init__(self, path, *, platform=None, ref=None, limits=Limits()):
        if network_path(os.fspath(path)):
            raise ArchiveError("image_archive_unsupported")
        self.limits, self.format = limits, None
        self._stream = self._verified = None
        try:
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400:
                self.source, self.format = _DirectorySource(os.fspath(path)), "oci-layout"
            elif stat.S_ISREG(info.st_mode):
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | \
                    getattr(os, "O_NONBLOCK", 0)
                self._stream = os.fdopen(os.open(path, flags), "rb")
                opened = os.fstat(self._stream.fileno())
                if not stat.S_ISREG(opened.st_mode):
                    raise ArchiveError("image_archive_unsupported")
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise ArchiveError("image_archive_invalid")   # replaced after inspection
                head = self._stream.read(4)
                self._stream.seek(0)
                if head[:2] == b"\x1f\x8b" or head == b"\x28\xb5\x2f\xfd":
                    raise ArchiveError("image_archive_unsupported")   # compressed outer archive
                self.source = _TarSource(self._stream, opened.st_size, limits)
            else:
                raise ArchiveError("image_archive_unsupported")
            self._load(platform, ref)
        except ArchiveError as exc:
            self.close()
            exc.format = self.format   # known once the layout was recognized, e.g. for selection errors
            raise
        except OSError:
            self.close()
            raise ArchiveError("image_archive_unreadable") from None
        except (ValueError, TypeError, KeyError, IndexError, RecursionError):
            self.close()
            raise ArchiveError("image_archive_invalid") from None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self._stream is not None:
            self._stream.close()
            self._stream = None

    # Selection --------------------------------------------------------------------------------------

    def _load(self, platform, ref):
        meta = _Metadata(self.source, self.limits)
        self._meta = meta
        oci = self.source.has("index.json") or self.source.has("oci-layout")
        legacy = self.source.has("manifest.json")
        if self.format is None:
            self.format = "docker-archive" if legacy else "oci-archive" if oci else None
        if oci:
            layout, _ = meta.json("oci-layout")
            if layout.get("imageLayoutVersion") != "1.0.0":
                raise ArchiveError("image_archive_unsupported")
            options, records = self._oci_options(meta)
        elif legacy:
            options, records = self._legacy_options(meta)
        else:
            raise ArchiveError("image_archive_unsupported")
        selector = Platform.parse(platform) if platform else None
        chosen = []
        for option in options:
            if ref and not (ref == option.digest or ref == option.index_digest or ref in option.names):
                continue
            if selector is not None and not selector.matches(self._option_platform(option)):
                continue
            chosen.append(option)
        if len(chosen) != 1:
            records += [Candidate(option.digest, _label(self._option_platform(option)), "not_selected")
                        for option in options]
            # No selector and nothing CRAB can analyze: the archive itself is unsupported, not the selection.
            reason = "image_selection_ambiguous" if chosen else "image_selection_unmatched" \
                if platform or ref else "image_archive_unsupported"
            raise ArchiveError(reason, sorted(records, key=lambda item: (item.platform or "", item.digest)))
        option = chosen[0]
        self.candidates = tuple(sorted(
            records + [Candidate(item.digest, _label(self._option_platform(item)),
                                 "selected" if item is option else "not_selected") for item in options],
            key=lambda item: (item.disposition != "selected", item.platform or "", item.digest)))
        self.names = option.names
        if option.entry is not None:
            self._legacy_image(meta, option)
        else:
            self._oci_image(meta, option)
            if legacy:
                self._agree_with_manifest_json(meta)

    def _oci_options(self, meta):
        index, _ = meta.json("index.json")
        self._schema(index, OCI_INDEX)
        options, records, seen = {}, [], [0]

        def expand(document, depth, names, parent):
            for desc in _array(document.get("manifests")):
                seen[0] += 1
                if seen[0] > self.limits.descriptors:
                    raise ArchiveError("image_archive_limit")
                desc = _descriptor(desc)
                annotations = desc.get("annotations") or {}
                if not isinstance(annotations, dict):
                    raise ArchiveError("image_archive_invalid")
                own = tuple(str(annotations[key]) for key in REF_NAMES if isinstance(annotations.get(key), str))
                aliases = names + own
                media = desc["mediaType"]
                platform = _platform(desc.get("platform"))
                if "vnd.docker.reference.type" in annotations or "artifactType" in desc or "urls" in desc \
                        or "data" in desc:
                    records.append(Candidate(desc["digest"], _label(platform), "attestation"
                                             if "vnd.docker.reference.type" in annotations or "artifactType" in desc
                                             else "unsupported"))
                elif media in INDEXES:
                    if self.source.blob_size(_blob(desc["digest"])) is None:
                        records.append(Candidate(desc["digest"], _label(platform), "missing"))
                    elif depth >= self.limits.depth:
                        raise ArchiveError("image_archive_limit")
                    else:
                        child, _ = meta.json(_blob(desc["digest"]), desc["digest"], desc["size"])
                        self._schema(child, media)
                        expand(child, depth + 1, aliases, desc["digest"])
                elif media in CONFIGS:
                    size = self.source.blob_size(_blob(desc["digest"]))
                    if size is None:
                        records.append(Candidate(desc["digest"], _label(platform), "missing"))
                    elif size != desc["size"]:
                        raise ArchiveError("image_digest_mismatch")
                    elif desc["digest"] in options:
                        # Aliases of one manifest merge, but must not describe it differently.
                        known = options[desc["digest"]]
                        if (known.platform, known.media_type) != (platform, media):
                            raise ArchiveError("image_archive_invalid")
                        known.names = tuple(dict.fromkeys(known.names + aliases))
                    else:
                        options[desc["digest"]] = _Option(desc["digest"], aliases, parent, platform, media,
                                                          desc["size"])
                else:
                    records.append(Candidate(desc["digest"], _label(platform), "unsupported"))

        expand(index, 0, (), None)
        return list(options.values()), records

    def _legacy_options(self, meta):
        entries, _ = meta.json("manifest.json", array=True)
        options = []
        for entry in _array(entries):
            entry = _struct(entry, _LEGACY_KEYS)
            config = entry.get("Config")
            layers = _array(entry.get("Layers"))
            tags = entry.get("RepoTags") or []
            if not isinstance(config, str) or not all(isinstance(item, str) for item in layers + _array(tags)):
                raise ArchiveError("image_archive_invalid")
            sources = entry.get("LayerSources") or {}
            if not isinstance(sources, dict):
                raise ArchiveError("image_archive_invalid")
            if any(isinstance(source, dict) and "urls" in source for source in sources.values()):
                raise ArchiveError("image_archive_unsupported")
            raw = self.source.read(config, self.limits.metadata) if self.source.has(config) else None
            if raw is None:
                raise ArchiveError("image_archive_invalid")
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
            named = re.fullmatch(r"(?:blobs/sha256/)?([0-9a-f]{64})(?:\.json)?", config)
            if named and named[1] != digest[7:]:
                raise ArchiveError("image_digest_mismatch")
            options.append(_Option(digest, tuple(tags), None, None, entry=entry))
        if len({option.digest for option in options}) != len(options):
            raise ArchiveError("image_archive_invalid")
        return options, []

    def _option_platform(self, option):
        if option.platform is None and getattr(option, "_config_platform", None) is None:
            option._config_platform = self._config_of(option)[2]
        return option.platform or option._config_platform

    def _config_of(self, option):
        """(manifest, config, platform) of a candidate; verifies both digests (metadata only)."""
        if option.entry is not None:
            config, _ = self._meta.json(option.entry["Config"], option.digest)
            manifest = None
        else:
            manifest, _ = self._meta.json(_blob(option.digest), option.digest, option.size)
            self._schema(manifest, option.media_type)
            desc = _descriptor(manifest.get("config"))
            if desc["mediaType"] != CONFIGS[option.media_type] and desc["mediaType"] not in CONFIGS.values():
                raise ArchiveError("image_archive_unsupported")
            if "urls" in desc or "data" in desc:
                raise ArchiveError("image_archive_unsupported")   # only content stored in the archive counts
            config, _ = self._meta.json(_blob(desc["digest"]), desc["digest"], desc["size"])
        # An empty or unknown OS is reported as an unsupported platform by the consumers, not as malformed input.
        architecture, os_name = config.get("architecture"), config.get("os", "")
        if not isinstance(architecture, str) or not architecture or not isinstance(os_name, str):
            raise ArchiveError("image_archive_invalid")
        variant = config.get("variant") if isinstance(config.get("variant"), str) else None
        return manifest, config, Platform(os_name, architecture, variant or None)

    def _schema(self, document, media_type):
        if type(document.get("schemaVersion")) is not int or document["schemaVersion"] != 2 or \
                document.get("mediaType", media_type) != media_type or "subject" in document or \
                "artifactType" in document:
            raise ArchiveError("image_archive_unsupported")

    def _oci_image(self, meta, option):
        manifest, config, config_platform = self._config_of(option)
        desc = _descriptor(manifest["config"])
        if option.platform is not None and (
                (option.platform.os, option.platform.architecture) !=
                (config_platform.os, config_platform.architecture)
                or option.platform.variant and config_platform.variant
                and option.platform.variant != config_platform.variant):
            raise ArchiveError("image_archive_invalid")
        diff_ids = self._diff_ids(config, len(_array(manifest.get("layers"))))
        layers, stored = [], 0
        for layer, diff_id in zip(manifest["layers"], diff_ids):
            layer = _descriptor(layer)
            if "urls" in layer or "data" in layer:
                raise ArchiveError("image_archive_unsupported")
            if layer["mediaType"] not in COMPRESSION:
                raise ArchiveError("image_layer_unsupported")
            if self.source.blob_size(_blob(layer["digest"])) != layer["size"]:
                raise ArchiveError("image_archive_invalid")
            stored += layer["size"]
            layers.append(Layer(layer["mediaType"], COMPRESSION[layer["mediaType"]], diff_id, layer["size"],
                                layer["digest"], _blob(layer["digest"])))
        self._config_member = _blob(desc["digest"])
        self._finish(manifest, config, Identity(option.digest, desc["digest"], option.index_digest,
                                                option.platform or config_platform, tuple(layers)), stored)

    def _legacy_image(self, meta, option):
        _, config, platform = self._config_of(option)
        names = option.entry["Layers"]
        diff_ids = self._diff_ids(config, len(names))
        layers, stored = [], 0
        for name, diff_id in zip(names, diff_ids):
            size = self.source.blob_size(name)
            if size is None:
                raise ArchiveError("image_archive_invalid")
            stored += size
            layers.append(Layer("", "", diff_id, size, None, name))
        self._config_member = option.entry["Config"]
        self._finish(None, config, Identity(None, option.digest, None, platform, tuple(layers)), stored)

    def _diff_ids(self, config, count):
        rootfs = _struct(config.get("rootfs"))
        diff_ids = _array(rootfs.get("diff_ids"))
        if rootfs.get("type") != "layers" or len(diff_ids) != count or \
                not all(isinstance(item, str) and DIGEST.fullmatch(item) for item in diff_ids):
            raise ArchiveError("image_archive_invalid")
        return diff_ids

    def _finish(self, manifest, config, identity, stored):
        self.manifest, self.config, self.identity = manifest, config, identity
        self.stored = stored

    def _agree_with_manifest_json(self, meta):
        """Docker 25+ writes both an OCI index and manifest.json. The index is authoritative, but an entry
        for the same configuration must not name other layers: two readers would see different images."""
        entries, _ = meta.json("manifest.json", array=True)
        expected = [layer.member for layer in self.identity.layers]
        for entry in _array(entries):
            entry = _struct(entry, _LEGACY_KEYS)
            if entry.get("Config") == _blob(self.identity.config_digest) and entry.get("Layers") != expected:
                raise ArchiveError("image_archive_invalid")

    # Layers -------------------------------------------------------------------------------------------

    def export(self, destination, *, deadline=None):
        """Write a verified single-image OCI layout to the new, private `destination` and return it.
        Every layer is read once, its members validated and its stored digest and DiffID verified.
        Nothing is left at `destination` when the export fails."""
        if len(self.identity.layers) > self.limits.layers or self.stored > self.limits.stored:
            raise ArchiveError("image_archive_limit")
        destination = Path(destination)
        try:
            destination.mkdir(mode=0o700)
        except OSError:
            raise ArchiveError("image_export_failed") from None
        try:
            return self._export(destination, deadline)
        except OSError:
            shutil.rmtree(destination, ignore_errors=True)
            raise ArchiveError("image_export_failed") from None
        except BaseException:
            shutil.rmtree(destination, ignore_errors=True)
            raise

    def verified(self, destination, *, deadline=None):
        """`export` once per archive: later calls return the same copy or raise the same error, so that
        every engine of a run reads one verified layout."""
        if self._verified is None:
            try:
                self._verified = self.export(destination, deadline=deadline)
            except ArchiveError as exc:
                self._verified = exc
        if isinstance(self._verified, ArchiveError):
            raise self._verified
        return self._verified

    def _export(self, destination, deadline):
        blobs = destination / "blobs" / "sha256"
        blobs.mkdir(parents=True)
        budget = {"expanded": 0, "entries": 0}
        layers, descriptors = [], []
        for layer in self.identity.layers:
            verified, descriptor = self._export_layer(layer, blobs, budget, deadline)
            layers.append(verified)
            descriptors.append(descriptor)
        config = self.source.read(self._config_member, self.limits.metadata)
        if hashlib.sha256(config).hexdigest() != self.identity.config_digest[7:]:
            raise ArchiveError("image_digest_mismatch")
        if self.manifest is not None:
            manifest = self.source.read(_blob(self.identity.manifest_digest), self.limits.metadata)
            media_type = self.manifest.get("mediaType", OCI_MANIFEST)
        else:
            # Legacy archives have no manifest: synthesize one for the verified layers. It is not the identity.
            media_type = OCI_MANIFEST
            manifest = json.dumps({"schemaVersion": 2, "mediaType": OCI_MANIFEST, "config": {
                "mediaType": OCI_CONFIG, "digest": self.identity.config_digest, "size": len(config)},
                "layers": descriptors}, sort_keys=True, separators=(",", ":")).encode()
        manifest_digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        if self.identity.manifest_digest and manifest_digest != self.identity.manifest_digest:
            raise ArchiveError("image_digest_mismatch")
        for data in (manifest, config):
            (blobs / hashlib.sha256(data).hexdigest()).write_bytes(data)
        descriptor = {"mediaType": media_type, "digest": manifest_digest, "size": len(manifest)}
        if self.identity.platform:
            descriptor["platform"] = {key: value for key, value in (
                ("os", self.identity.platform.os), ("architecture", self.identity.platform.architecture),
                ("variant", self.identity.platform.variant)) if value}
        (destination / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}', encoding="utf-8")
        (destination / "index.json").write_text(json.dumps({"schemaVersion": 2, "mediaType": OCI_INDEX,
                                                            "manifests": [descriptor]}), encoding="utf-8")
        return VerifiedImage(destination, self.identity, tuple(layers), self.limits)

    def _export_layer(self, layer, blobs, budget, deadline):
        stored = hashlib.sha256()
        temp = blobs / ".partial"
        with self.source.open(layer.member) as source, open(temp, "wb") as out:
            size = 0
            while chunk := source.read(CHUNK):
                _deadline(deadline)
                stored.update(chunk)
                size += len(chunk)
                out.write(chunk)
        digest = "sha256:" + stored.hexdigest()
        if size != layer.size or (layer.digest and digest != layer.digest):
            temp.unlink()
            raise ArchiveError("image_digest_mismatch")
        blob = blobs / digest[7:]
        os.replace(temp, blob)
        compression = layer.compression or _sniff(blob)
        diff = _validate_layer(blob, compression, self.limits, budget, deadline)
        if diff != layer.diff_id:
            raise ArchiveError("image_digest_mismatch")
        media_type = layer.media_type or (OCI + "layer.v1.tar" + ("+gzip" if compression == "gzip" else ""))
        verified = Layer(media_type, compression, layer.diff_id, size, digest, _blob(digest))
        return verified, {"mediaType": media_type, "digest": digest, "size": size}


def _sniff(path):
    with open(path, "rb") as stream:
        head = stream.read(4)
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head == b"\x28\xb5\x2f\xfd":
        return "zstd"
    return "none"


def _deadline(deadline):
    if deadline is not None and time.monotonic() > deadline:
        raise ArchiveError("image_archive_limit")


class _Expanded:
    """Pull reader over a decompressed layer, bounded per layer and across the image, hashing what it yields."""

    def __init__(self, stream, compression, limits, budget, deadline):
        if compression == "zstd":
            raise ArchiveError("image_layer_unsupported")
        self.stream, self.limits, self.budget, self.deadline = stream, limits, budget, deadline
        self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if compression == "gzip" else None
        self.pending, self.buffer, self.size, self.done = b"", bytearray(), 0, False
        self.diff = hashlib.sha256()

    def _decoded(self):
        _deadline(self.deadline)
        if self.decoder is None:
            return self.stream.read(CHUNK)
        while True:
            if not self.pending:
                if self.decoder.eof:
                    return b""
                self.pending = self.stream.read(CHUNK)
                if not self.pending:
                    raise ArchiveError("image_archive_invalid")   # truncated gzip stream
            try:
                data = self.decoder.decompress(self.pending, CHUNK)
            except zlib.error:
                raise ArchiveError("image_archive_invalid") from None
            self.pending = self.decoder.unconsumed_tail
            if self.decoder.eof:
                # Multi-member gzip is valid; anything else after the member is not.
                rest = self.decoder.unused_data + self.pending
                while len(rest) < 2:
                    more = self.stream.read(CHUNK)
                    if not more:
                        break
                    rest += more
                if rest:
                    if not rest.startswith(b"\x1f\x8b"):
                        raise ArchiveError("image_archive_invalid")
                    self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                self.pending = rest
            if data:
                return data
            if self.decoder.eof and not self.pending:
                return b""

    def read(self, size):
        while len(self.buffer) < size and not self.done:
            data = self._decoded()
            if not data:
                self.done = True
                break
            self.size += len(data)
            self.budget["expanded"] += len(data)
            if self.size > self.limits.layer_size or self.budget["expanded"] > self.limits.expanded:
                raise ArchiveError("image_archive_limit")
            self.diff.update(data)
            self.buffer += data
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    def skip(self, size):
        while size > 0:
            data = self.read(min(size, CHUNK))
            if not data:
                raise ArchiveError("image_archive_invalid")
            size -= len(data)

    def finish(self):
        """Only zero padding may follow the end marker."""
        while chunk := self.read(CHUNK):
            if any(chunk):
                raise ArchiveError("image_archive_invalid")


def _layer_members(expanded, limits, budget):
    reader = _Tar(expanded.read, expanded.skip, limits=limits, types=_LAYER_TYPES, layer=True)
    for name, kind, size, link, mode, padded in reader.members(on_end=lambda _reader: expanded.finish()):
        budget["entries"] += 1
        if budget["entries"] > limits.entries:
            raise ArchiveError("image_archive_limit")
        member = Member(name, kind, size, link, mode, expanded, size)
        yield member
        expanded.skip(member._left + padded - size)
        member._stream = None


def _validate_layer(path, compression, limits, budget, deadline):
    with open(path, "rb") as stream:
        expanded = _Expanded(stream, compression, limits, budget, deadline)
        for _member in _layer_members(expanded, limits, budget):
            pass
        if stream.read(1) or expanded.pending:
            raise ArchiveError("image_archive_invalid")
    return "sha256:" + expanded.diff.hexdigest()


@dataclass(frozen=True)
class VerifiedImage:
    """CRAB's private, verified copy of one image as an OCI layout."""
    path: Path
    identity: Identity
    layers: tuple
    limits: Limits

    def layer_entries(self, index):
        """Yield the members of one verified layer; `member.read(limit)` is valid until the next member."""
        layer, budget = self.layers[index], {"expanded": 0, "entries": 0}
        with open(self.path / layer.member, "rb") as stream:
            yield from _layer_members(_Expanded(stream, layer.compression, self.limits, budget, None), self.limits,
                                      budget)


def open_archive(path, *, platform=None, ref=None, limits=Limits()):
    """Validate an image archive and select one image without reading layers. Raises ArchiveError."""
    return ImageArchive(path, platform=platform, ref=ref, limits=limits)

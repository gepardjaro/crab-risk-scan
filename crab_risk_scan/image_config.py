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
from dataclasses import dataclass, field
from pathlib import Path

from .evidence import array, mapping, network_path, reject_constant
from .image_targets import PLATFORM_PART, platform_key, platform_matches, reference
from .image_provenance import history_indices

_OCI = "application/vnd.oci.image."
_MANIFEST = _OCI + "manifest.v1+json"
_CONFIG = _OCI + "config.v1+json"
_INDEX = _OCI + "index.v1+json"
_INDEXES = (_INDEX, "application/vnd.docker.distribution.manifest.list.v2+json")
_MANIFESTS = (_MANIFEST, "application/vnd.docker.distribution.manifest.v2+json")
_CONFIGS = (_CONFIG, "application/vnd.docker.container.image.v1+json")
_LAYERS = frozenset(_OCI + prefix + suffix for prefix in ("layer.v1.tar", "layer.nondistributable.v1.tar")
                    for suffix in ("", "+gzip", "+zstd"))
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_MEMBERS = 8192
_MAX_JSON = 1024 * 1024
_BLOCK = tarfile.BLOCKSIZE
_END = bytes(_BLOCK)
# Layer tar members: regular files, directories, links and device nodes. Extension headers are parsed separately.
_LAYER_TYPES = frozenset({tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE,
                          tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE})
_MAX_ENTRIES = 1_000_000  # layer members per image
_MAX_EXTENSION = 64 * 1024  # PAX and GNU long-name bytes per member
_MAX_NAME = 4096
_STRUCT_KEYS = {key.casefold(): key for key in (
    "imageLayoutVersion", "schemaVersion", "mediaType", "artifactType", "subject", "manifests", "config",
    "layers", "digest", "size", "urls", "data", "platform", "os", "architecture", "variant", "rootfs", "type",
    "diff_ids", "User", "history",
)}


class _Unsupported(ValueError):
    """Valid syntax outside the supported image or tar formats."""


class _Limit(ValueError):
    """Archive exceeds the inspection limits."""


class _Missing(ValueError):
    """A member the archive's metadata names is absent. Legacy scans keep reporting it as invalid."""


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
_MAX_CHILDREN = 64  # entries of one image index
# Every child of an index has the single-image budgets, but one input may never spend more than this in total,
# however many children share a layer blob.
_MAX_INDEX_BYTES = 2 * _MAX_BYTES
_MAX_INDEX_ENTRIES = 2 * _MAX_ENTRIES
# BuildKit provenance attestations, read only on request: in-toto layers with these predicate types.
_INTOTO = "application/vnd.in-toto+json"
SLSA = {"https://slsa.dev/provenance/v1": "slsa-v1", "https://slsa.dev/provenance/v0.2": "slsa-v0.2"}
_STATEMENT_TYPES = ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
_MAX_STATEMENTS = 8  # per image
_MAX_STATEMENT = 4 * 1024 * 1024
_MAX_STATEMENT_BYTES = 16 * 1024 * 1024  # per image


@dataclass(frozen=True)
class Statement:
    """What trust evaluation needs from one in-toto SLSA provenance statement. Never reported as such."""
    predicate: str  # a SLSA token
    subjects: frozenset  # claimed sha256:<hex> subject digests
    builder_id: str | None
    build_type: str | None


def statement(doc):
    """Parse an in-toto v0.1/v1 statement with a SLSA v1 or v0.2 predicate. Raises ValueError otherwise."""
    doc = mapping(doc)
    if doc.get("_type") not in _STATEMENT_TYPES or doc.get("predicateType") not in SLSA:
        raise ValueError("unsupported statement")
    entries = array(doc.get("subject"))
    if not entries:
        raise ValueError("missing subject")
    subjects = set()
    for subject in entries:
        value = mapping(mapping(subject).get("digest")).get("sha256")
        if value is not None:
            if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
                raise ValueError("invalid subject digest")
            subjects.add("sha256:" + value)
    predicate = mapping(doc.get("predicate"))

    def text(*keys):
        value = predicate
        for key in keys:
            value = value.get(key) if isinstance(value, dict) else None
        return value if isinstance(value, str) else None
    v1 = SLSA[doc["predicateType"]] == "slsa-v1"
    return Statement(SLSA[doc["predicateType"]], frozenset(subjects),
                     text("runDetails", "builder", "id") if v1 else text("builder", "id"),
                     text("buildDefinition", "buildType") if v1 else text("buildType"))


@dataclass
class Attestations:
    """BuildKit provenance listed for one selected manifest by the index (or indexes, after a merge) that
    listed it. `parents` holds each listing index's digest, None for an OCI root `index.json`; `statements`
    holds (layer or manifest digest, Statement or the fixed reason it could not be read)."""
    parents: list
    statements: list = field(default_factory=list)
    incomplete: str | None = None  # attestation_limit: the bounds left statements unread

    def merge(self, other):
        """Add the evidence another occurrence of the same manifest carried."""
        self.parents.extend(parent for parent in other.parents if parent not in self.parents)
        known = {key for key, _ in self.statements}
        self.statements.extend(row for row in other.statements if row[0] not in known)
        self.incomplete = self.incomplete or other.incomplete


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
    layers: tuple = ()  # Populated only after verification of the original layer bytes and DiffIDs.
    index_digest: str | None = None  # The image index this child was selected from, when there is one.
    attestations: Attestations | None = None  # Collected on request, for manifest identities only.


@contextmanager
def _regular(path, inspected=None):
    # `inspected` is the lstat result the caller already checked; the opened handle must be that file.
    inspected = inspected or path.lstat()
    if (not stat.S_ISREG(inspected.st_mode)
            or getattr(inspected, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise _Unsupported
    flags = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with open(path, "rb", buffering=0, opener=lambda p, f: os.open(p, f | flags)) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _Unsupported
        # Without dir_fd (Windows) a file can be swapped between the checks and the open.
        if (info.st_dev, info.st_ino) != (inspected.st_dev, inspected.st_ino):
            raise ValueError("file replaced after inspection")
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
        with _regular(path, info) as entry:
            yield entry


class _Reader:
    def __init__(self, path, stream=None, size=None):
        self.path = path
        self.stream = stream
        self.members = _members(stream, size) if stream else None
        self.remaining = self.stored_remaining = _MAX_BYTES
        self.entries = _MAX_ENTRIES
        self.total_remaining = self.total_stored = _MAX_INDEX_BYTES
        self.total_entries = _MAX_INDEX_ENTRIES
        self.clipped = False

    @contextmanager
    def child_budget(self):
        """Give one index child the single-image budgets, clipped to what is left of the input's totals.
        Whatever the child consumes is charged to the totals, also when it fails."""
        start = (min(_MAX_BYTES, self.total_remaining), min(_MAX_BYTES, self.total_stored),
                 min(_MAX_ENTRIES, self.total_entries))
        self.remaining, self.stored_remaining, self.entries = start
        self.clipped = start != (_MAX_BYTES, _MAX_BYTES, _MAX_ENTRIES)
        try:
            yield
        finally:
            self.total_remaining = max(0, self.total_remaining - (start[0] - self.remaining))
            self.total_stored = max(0, self.total_stored - (start[1] - self.stored_remaining))
            self.total_entries = max(0, self.total_entries - (start[2] - self.entries))

    def exhausted(self):
        return min(self.total_remaining, self.total_stored, self.total_entries) <= 0

    def overspent(self):
        return min(self.remaining, self.stored_remaining, self.entries) < 0

    @contextmanager
    def member(self, name):
        if self.members is None:
            with _directory_member(self.path, name) as entry:
                yield entry
        else:
            member = self.members.get(name)
            if member is None:
                raise _Missing("missing member")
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
        return name, digest, size


def _hash(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _select(entries, selector, identity):
    entries = array(entries)
    if selector:
        entries = [entry for entry in entries if identity(mapping(entry)) == selector]
    if len(entries) != 1:
        raise _Unsupported
    return mapping(entries[0])


def _oci_root(reader):
    """Check the layout marker and `index.json`; return its `manifests` array."""
    if _struct(reader.metadata("oci-layout")[0]).get("imageLayoutVersion") != "1.0.0":
        raise _Unsupported
    index = _struct(reader.metadata("index.json")[0])
    _schema(index, _INDEX)
    return index.get("manifests")


def _tags(entry):
    annotations = mapping(entry.get("annotations", {}))
    return {ref for key in ("org.opencontainers.image.ref.name", "io.containerd.image.name")
            if (ref := reference(annotations.get(key)))}


def _oci(reader, selector):
    entry = _select(_oci_root(reader), selector, lambda row: row.get("digest"))
    return _oci_manifest(reader, entry)


def _manifest_config(reader, entry):
    """(manifest, manifest digest, config, raw config) of one manifest descriptor, each read and verified."""
    name, digest, _ = reader.descriptor(entry, _MANIFESTS)
    manifest = _struct(reader.metadata(name, digest)[0])
    _schema(manifest, entry["mediaType"])
    name, config_digest, _ = reader.descriptor(manifest.get("config"), _CONFIGS)
    return manifest, digest, *reader.metadata(name, config_digest)


def _oci_manifest(reader, entry, tags=frozenset()):
    """One manifest descriptor: its verified manifest, config and layer descriptors."""
    manifest, digest, config, raw = _manifest_config(reader, entry)
    if "platform" in entry:
        platform = _struct(entry["platform"])
        if any(not platform.get(k) or platform[k] != mapping(config).get(k) for k in ("os", "architecture")):
            raise ValueError("inconsistent platform")
        # arm64 without a variant is arm64/v8; any other variant difference stays unsupported.
        if (platform_key(platform["os"], platform["architecture"], platform.get("variant"))
                != platform_key(config["os"], config["architecture"], config.get("variant"))):
            raise _Unsupported
    tags = _tags(entry) | set(tags)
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
        layers.append((name, "sha256:" + name.split("/")[-1] if blob else None, reader.members[name][1]))
    return config, raw, digest, tags, layers


def _add(archive, name, stream, size):
    member = tarfile.TarInfo(name)
    member.size = size
    archive.addfile(member, stream)


def _exact(read, size):
    data = read(size)
    if len(data) != size:
        raise ValueError("truncated layer")
    return data


def _pax(data):
    records, position = {}, 0
    while position < len(data):
        length, space, _ = data[position:position + 32].partition(b" ")
        if not space or not length.isdigit():
            raise ValueError("invalid PAX header")
        end = position + int(length)
        record = data[position + len(length) + 1:end]
        if end > len(data) or not record.endswith(b"\n") or b"=" not in record:
            raise ValueError("invalid PAX header")
        key, value = record[:-1].split(b"=", 1)
        records[key.decode("utf-8", "surrogateescape")] = value.decode("utf-8", "surrogateescape")
        position = end
    if "size" in records and not records["size"].isdigit():
        raise ValueError("invalid PAX size")
    return records


def _layer_name(name):
    """Lexical, like an extracting consumer: no empty or `..` components. Leading `/` and `./` are stripped."""
    if not name or len(name) > _MAX_NAME or "\0" in name:
        raise ValueError("invalid layer member")
    name = name.lstrip("/")
    while name.startswith("./"):
        name = name[2:]
    name = name.rstrip("/")
    if name in ("", "."):
        return "."
    if any(part in ("", "..") for part in name.split("/")):
        raise ValueError("invalid layer member")
    return name


def _check_layer(read, reader, observer=None):
    """Validate every member header of one decoded layer without extracting it.

    Engines that unpack layers then see no `..` names, no member below a non-directory such as a symlink,
    no replaced or duplicate file, no hard link to anything but an earlier file of the layer, and only zero
    padding after the end marker."""
    names, files, parents = set(), set(), set()
    pax, long_name, long_link = {}, None, None
    while True:
        header = _exact(read, _BLOCK)
        if header == _END:
            while block := read(_CHUNK):
                if any(block):
                    raise ValueError("data after layer end")
            return
        info = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
        if info.type in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            if info.size > _MAX_EXTENSION:
                raise _Limit
            data = _exact(read, -(-info.size // _BLOCK) * _BLOCK)[:info.size]
            if info.type == tarfile.XHDTYPE:
                pax = _pax(data)
            elif info.type == tarfile.GNUTYPE_LONGNAME:
                long_name = data.rstrip(b"\0").decode("utf-8", "surrogateescape")
            else:
                long_link = data.rstrip(b"\0").decode("utf-8", "surrogateescape")
            continue
        if info.type not in _LAYER_TYPES:
            raise _Unsupported
        reader.entries -= 1
        if reader.entries < 0:
            raise _Limit
        directory = info.type == tarfile.DIRTYPE
        name = _layer_name(pax.get("path", info.name if long_name is None else long_name))
        link = pax.get("linkpath", info.linkname if long_link is None else long_link)
        size = int(pax["size"]) if "size" in pax else info.size
        pax, long_name, long_link = {}, None, None
        if size and info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE):
            raise ValueError("content on a non-regular member")
        if len(link) > _MAX_NAME or "\0" in link:
            raise ValueError("invalid link")
        parts = name.split("/")
        ancestors = ["/".join(parts[:index]) for index in range(1, len(parts))]
        if (name in files or (not directory and (name in names or name in parents))
                or any(parent in files for parent in ancestors)):
            raise ValueError("duplicate member or member below a non-directory")
        if info.type == tarfile.LNKTYPE and _layer_name(link) not in files:
            raise ValueError("hard link to no earlier file")
        names.add(name)
        parents.update(ancestors)
        if not directory:
            files.add(name)
        if observer is not None and observer.capture(name, info.type, size):
            data = _exact(read, size)
            observer.member(name, info.type, link, size, data)
            size = -size % _BLOCK
        else:
            if observer is not None:
                observer.member(name, info.type, link, size, None)
            size = -(-size // _BLOCK) * _BLOCK
        while size:
            size -= len(_exact(read, min(size, _CHUNK)))


class _Decoded:
    """Decoded layer bytes, hashed and counted against the decoded budget as they are read."""

    def __init__(self, stream, reader, sink=None):
        self.stream, self.reader, self.sink = stream, reader, sink
        self.checksum = hashlib.sha256()

    def read(self, size):
        data = b""
        while len(data) < size and (block := self.stream.read(size - len(data))):
            data += block
        self.reader.remaining -= len(data)
        if self.reader.remaining < 0:
            raise _Limit
        self.checksum.update(data)
        if self.sink:
            self.sink.write(data)
        return data


def _layer(reader, layer, diff_id, archive, name, observer=None):
    """Hash stored bytes and the bounded, decoded layer, and validate its members without extracting files."""
    source, digest, expected = layer
    with tempfile.TemporaryFile() as stored:
        with reader.member(source) as (stream, size):
            # A directory blob is reopened after its descriptor was checked and may have grown since. Copy
            # only the validated size, and refuse before writing a byte beyond it or beyond the budget.
            if size != expected:
                raise ValueError("layer size changed")
            reader.stored_remaining -= expected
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
            if reader.members is None and stream.read(1):
                raise ValueError("layer size changed")
            if digest and digest != "sha256:" + checksum.hexdigest():
                raise ValueError("wrong layer digest")
        stored.seek(0)
        magic = stored.read(4)
        stored.seek(0)
        if magic == b"\x28\xb5\x2f\xfd":
            raise _Unsupported
        with ExitStack() as stack:
            if magic.startswith(b"\x1f\x8b"):
                data = stack.enter_context(gzip.GzipFile(fileobj=stored))
                kept = stack.enter_context(tempfile.TemporaryFile()) if archive else None
            else:
                data, kept = stored, None
            decoded = _Decoded(data, reader, kept)
            _check_layer(decoded.read, reader, observer)
            if "sha256:" + decoded.checksum.hexdigest() != diff_id:
                raise ValueError("wrong diff ID")
            if archive:
                kept = kept or stored
                size = kept.tell()
                kept.seek(0)
                _add(archive, name, kept, size)
        return "sha256:" + checksum.hexdigest()


def _is_oci(reader):
    return reader.members is None or "oci-layout" in reader.members or "index.json" in reader.members


def _inspect(reader, selector, output, verify, observer=None):
    oci = _is_oci(reader)
    image, config, raw, ids, layers = _identify(oci, *(_oci if oci else _docker)(reader, selector))
    return _verify(reader, image, config, raw, ids, layers, output, verify, observer)


def _identify(oci, config, raw, digest, tags, layers):
    """The image identity and runtime user from verified metadata. No layer byte is read."""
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
    image = Image(digest, "manifest" if oci else "config", _hash(raw), platform, tags, root, reason, None)
    return image, config, raw, ids, layers


def _verify(reader, image, config, raw, ids, layers, output, verify, observer=None):
    """Verify layer bytes and DiffIDs, and write the private engine export when `output` is given."""
    image.archive = output
    verified = []
    if observer is not None and hasattr(observer, "configure"):
        observer.configure(config)
    history = history_indices(config, len(ids))

    def layer_record(index, stored, diff_id):
        row = {"index": index, "stored_digest": stored, "diff_id": diff_id}
        if index in history:
            row["history_index"] = history[index]
        verified.append(row)

    if output:
        with tarfile.open(output, "x", format=tarfile.USTAR_FORMAT) as archive:
            config_name = image.config_digest[7:] + ".json"
            _add(archive, config_name, io.BytesIO(raw), len(raw))
            names = []
            for index, (layer, diff_id) in enumerate(zip(layers, ids)):
                name = f"{index:064x}/layer.tar"
                if observer is not None:
                    observer.start_layer(index)
                stored = _layer(reader, layer, diff_id, archive, name, observer)
                if observer is not None:
                    observer.end_layer()
                layer_record(index, stored, diff_id)
                names.append(name)
            manifest = json.dumps([{"Config": config_name, "RepoTags": [], "Layers": names}]).encode()
            _add(archive, "manifest.json", io.BytesIO(manifest), len(manifest))
    elif verify or image.kind != "manifest":
        for index, (layer, diff_id) in enumerate(zip(layers, ids)):
            if observer is not None:
                observer.start_layer(index)
            layer_record(index, _layer(reader, layer, diff_id, None, None, observer), diff_id)
            if observer is not None:
                observer.end_layer()
    image.layers = tuple(verified)
    return image


_INVALID = (gzip.BadGzipFile, zlib.error, EOFError, KeyError, ValueError, TypeError, RecursionError, tarfile.TarError)


def _archive_reason(exc):
    """The fixed reason for an exception of the readers, or None for one they never raise on bad input."""
    if isinstance(exc, _Unsupported):
        return "image_archive_unsupported"
    if isinstance(exc, _Limit):
        return "image_archive_limit"
    if isinstance(exc, _INVALID):
        return "image_archive_invalid"
    if isinstance(exc, OSError):
        return "image_archive_unreadable"
    return None


@contextmanager
def _open_reader(path):
    """A reader over a local layout directory or archive file, after the path guards."""
    if network_path(os.fspath(path)):
        raise _Unsupported
    path = Path(path)
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise _Unsupported
    if stat.S_ISDIR(info.st_mode):
        yield _Reader(path)
        return
    with _regular(path, info) as (stream, size):
        yield _Reader(path, stream, size)


def prepare_image(path, *, selector=None, output=None, verify=True, observer=None, attestations=False):
    """Read one target. Never give an engine the original path or unselected members. With `attestations`,
    also collect the BuildKit provenance `index.json` lists for a selected manifest."""
    try:
        with _open_reader(path) as reader:
            image = _inspect(reader, selector, output, verify or observer is not None, observer)
            if attestations and image.kind == "manifest":
                image.attestations = _attestations(reader, array(_oci_root(reader)), image.digest, None)
            return image, None
    except (*_INVALID, OSError) as exc:
        return None, _archive_reason(exc)


class ImageArchiveError(Exception):
    """The archive as a whole cannot be used. `reason` is a fixed identifier; no archive content is kept."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass
class PlatformEntry:
    """What happened to one index entry or one platform request of an archive."""
    platform: str
    status: str | None  # scanned, missing, unknown, unsupported, unavailable, ambiguous, skipped or failed
    requested: str | None = None
    image_digest: str | None = None
    index_digest: str | None = None
    reason: str | None = None
    image: Image | None = field(default=None, repr=False, compare=False)  # scanned entries only; never serialized

    def as_dict(self, ordinal):
        row = {"input": ordinal, "platform": self.platform, "status": self.status}
        for key in ("requested", "image_digest", "index_digest", "reason"):
            if getattr(self, key) is not None:
                row[key] = getattr(self, key)
        return row


@dataclass
class _Child:
    entry: PlatformEntry
    desc: dict | None = None
    tags: frozenset = frozenset()
    os: str | None = None
    identified: tuple | None = None  # (image, config, raw, ids, layers) of a Docker save entry


def _checked_platform(os_name, architecture, variant):
    if (not all(isinstance(v, str) and PLATFORM_PART.fullmatch(v) for v in (os_name, architecture))
            or (variant is not None and not (isinstance(variant, str) and PLATFORM_PART.fullmatch(variant)))):
        raise ValueError("invalid platform")
    return os_name, architecture, variant


def _platform_name(parts):
    return "/".join(part for part in parts if part is not None)


def _descriptor_platform(reader, desc):
    """The child's platform from its descriptor or, when the descriptor has none, from its config."""
    if "platform" in desc:
        platform = _struct(desc["platform"])  # os.version, os.features and other keys are never reported
    else:
        platform = _struct(_manifest_config(reader, desc)[2])
    return _checked_platform(platform.get("os"), platform.get("architecture"), platform.get("variant"))


def _index_children(reader, selector):
    """(index digest or None, [(descriptor, root tags)]) under the documented root rule.

    Without a selector, one root index is expanded, or root entries that are all manifests are the children.
    A selector names one root entry: an index is expanded, a manifest is the only child."""
    order, seen = [], {}
    for raw in array(_oci_root(reader)):
        desc = _struct(raw)
        if not isinstance(desc.get("digest"), str) or not _DIGEST.fullmatch(desc["digest"]):
            raise ValueError("invalid digest")
        key = desc["digest"], desc.get("mediaType")
        if key in seen:
            # The same content listed under several names: one entry with every name.
            first, tags = seen[key]
            if ({k: v for k, v in first.items() if k != "annotations"}
                    != {k: v for k, v in desc.items() if k != "annotations"}):
                raise _Unsupported
            seen[key] = first, tags | _tags(desc)
            continue
        order.append(key)
        seen[key] = desc, frozenset(_tags(desc))
    entries = [seen[key] for key in order]
    if selector:
        entries = [(desc, tags) for desc, tags in entries if desc["digest"] == selector]
    if len(entries) == 1 and entries[0][0].get("mediaType") in _INDEXES:
        root, tags = entries[0]
        name, index_digest, _ = reader.descriptor(root, _INDEXES)
        nested = _struct(reader.metadata(name, index_digest)[0])
        _schema(nested, root["mediaType"])
        children = [(raw, tags) for raw in array(nested.get("manifests"))]
    elif entries and (not selector or len(entries) == 1) and all(
            desc.get("mediaType") in _MANIFESTS for desc, _ in entries):
        index_digest, children = None, entries  # index.json itself is not content-addressed
    else:
        raise _Unsupported
    if len(children) > _MAX_CHILDREN:
        raise _Limit
    return index_digest, children


def _attestation(desc):
    """Whether a descriptor declares platform unknown/unknown and the attestation-manifest annotation."""
    try:
        platform, annotations = _struct(desc.get("platform")), mapping(desc.get("annotations"))
    except ValueError:
        return False
    return ((platform.get("os"), platform.get("architecture"), platform.get("variant")) == ("unknown", "unknown", None)
            and annotations.get("vnd.docker.reference.type") == "attestation-manifest")


def _attestations(reader, listed, digest, parent):
    """Read the BuildKit provenance statements that one index's entries `listed` attach to the manifest
    `digest`: attestation manifests whose reference annotation names it, and their in-toto layers with a SLSA
    predicate type, each digest- and size-verified. At most _MAX_STATEMENTS rows (statements or unreadable
    attestation manifests) and _MAX_STATEMENT_BYTES are read; past that, `incomplete` says so. Never raises
    for bad archive content."""
    found, budget, done = Attestations([parent]), _MAX_STATEMENT_BYTES, set()
    rows = found.statements
    for desc in listed:
        if (not isinstance(desc, dict) or not _attestation(desc)
                or desc["annotations"].get("vnd.docker.reference.digest") != digest):
            continue
        key = desc.get("digest") if isinstance(desc.get("digest"), str) else None
        if key in done:
            continue
        done.add(key)
        if len(rows) == _MAX_STATEMENTS:
            found.incomplete = "attestation_limit"
            break
        try:
            name, key, _ = reader.descriptor(desc, _MANIFESTS)
            manifest = _struct(reader.metadata(name, key)[0])
            _schema(manifest, desc["mediaType"])
            layers = [_struct(layer) for layer in array(manifest.get("layers"))]
            types = [mapping(layer.get("annotations", {})).get("in-toto.io/predicate-type") for layer in layers]
        except (*_INVALID, OSError):
            rows.append((key, "attestation_unreadable"))
            continue
        for layer, predicate in zip(layers, types):
            if layer.get("mediaType") != _INTOTO or not isinstance(predicate, str) or predicate not in SLSA:
                continue  # SBOM and other attestations are never read
            size = layer.get("size")
            if len(rows) == _MAX_STATEMENTS or (type(size) is int and size > min(_MAX_STATEMENT, budget)):
                found.incomplete = "attestation_limit"
                continue
            key = layer.get("digest") if isinstance(layer.get("digest"), str) else None
            try:
                name, key, size = reader.descriptor(layer, (_INTOTO,))
                budget -= size
                with reader.member(name) as (stream, _):
                    raw = _exact(stream.read, size)
                if _hash(raw) != key:
                    raise ValueError("statement integrity mismatch")
                claims = statement(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                                              parse_constant=reject_constant))
                if claims.predicate != SLSA[predicate]:
                    raise ValueError("predicate type mismatch")
            except (*_INVALID, OSError):
                claims = "attestation_unreadable"
            rows.append((key, claims))
    return found


def _classify(reader, raw, tags, index_digest):
    desc = _struct(raw)
    if not isinstance(desc.get("digest"), str) or not _DIGEST.fullmatch(desc["digest"]):
        raise ValueError("invalid digest")
    if type(desc.get("size")) is not int:
        raise ValueError("invalid size")
    child = _Child(PlatformEntry("unknown", None, image_digest=desc["digest"], index_digest=index_digest),
                   desc, frozenset(tags))
    entry = child.entry
    media = desc.get("mediaType")
    if media in _MANIFESTS and _attestation(desc):
        # Checked first: an attestation descriptor may carry artifactType and is never read.
        entry.platform, entry.status, entry.reason = "unknown/unknown", "skipped", "attestation"
        return child
    if media in _INDEXES or media not in _MANIFESTS or desc.keys() & {"urls", "data", "artifactType"}:
        entry.status = "unsupported"
        entry.reason = "image_index_nested" if media in _INDEXES else "image_archive_unsupported"
        if "platform" in desc:
            try:
                entry.platform = _platform_name(_descriptor_platform(reader, desc))
            except _INVALID:
                pass
        return child
    try:
        parts = _descriptor_platform(reader, desc)
    except (_Missing, FileNotFoundError):
        entry.status, entry.reason = "missing", "image_platform_missing"
        return child
    except _INVALID:
        entry.status, entry.reason = "unknown", "image_platform_unknown"
        return child
    entry.platform, child.os = _platform_name(parts), parts[0]
    mapping(desc.get("annotations", {}))
    return child


def _docker_child(reader, selector):
    image, config, raw, ids, layers = _identify(False, *_docker(reader, selector))
    child = _Child(PlatformEntry("unknown", None, image_digest=image.digest),
                   identified=(image, config, raw, ids, layers))
    try:
        parts = _checked_platform(config.get("os"), config.get("architecture"), config.get("variant"))
    except _INVALID:
        child.entry.status, child.entry.reason = "unknown", "image_platform_unknown"
    else:
        child.entry.platform, child.os = _platform_name(parts), parts[0]
    return child


def _match(children, platforms):
    """Mark the selected children; return entries for requests that select none."""
    known = [child for child in children if child.entry.status is None]
    requests = []
    if platforms == ["all"]:
        for child in known:
            if child.os == "linux":
                child.entry.requested = "all"
            else:
                child.entry.status, child.entry.reason = "skipped", "image_platform_unsupported"
        if all(child.entry.status == "skipped" for child in children):
            # No Linux child (an empty, Windows-only or attestation-only index): nothing was scanned and no
            # entry is incomplete, so record the request itself as incomplete rather than pass silently.
            requests.append(PlatformEntry("all", "unavailable", requested="all", reason="image_platform_unavailable"))
        return requests
    for request in platforms:
        hits = [child for child in known if platform_matches(request, child.entry.platform)]
        if len(hits) == 1:
            # A child that several requests select is scanned once, for the first of them.
            hits[0].entry.requested = hits[0].entry.requested or request
        else:
            status = "ambiguous" if hits else "unavailable"
            requests.append(PlatformEntry(request, status, requested=request, reason="image_platform_" + status))
    for child in known:
        if child.entry.requested is None:
            child.entry.status, child.entry.reason = "skipped", "not_requested"
        elif child.os != "linux":
            child.entry.status, child.entry.reason = "unsupported", "image_platform_unsupported"
    return requests


def iter_platforms(path, platforms, *, selector=None, limit=16, child=None, attestations=False):
    """Yield one PlatformEntry per index entry, in index order, then one per request that selected nothing.

    Raises ImageArchiveError before the first yield when the archive as a whole cannot be used. Requests
    are `["all"]` (every Linux child) or `os/arch[/variant]` values; the scanner host is never a default.
    `child(k)` returns `(output path or None, observer or None)` for the k-th selected child. A scanned
    entry carries its verified `image`; the caller must finish with its private export and remove it before
    asking for the next entry, so at most one export and one set of probes exist at a time. At most `limit`
    children are verified, and they share the input's total budget. With `attestations`, a scanned manifest
    also carries the BuildKit provenance its own index lists for it."""
    platforms = list(platforms)
    with ExitStack() as stack:
        try:
            reader = stack.enter_context(_open_reader(path))
            listed = None
            if _is_oci(reader):
                index_digest, descriptors = _index_children(reader, selector)
                children, seen = [], set()
                for raw, tags in descriptors:
                    item = _classify(reader, raw, tags, index_digest)
                    key = item.entry.image_digest, item.entry.platform, item.entry.status
                    if key not in seen:  # an index that lists the same child twice
                        seen.add(key)
                        children.append(item)
                if attestations:
                    listed = [raw for raw, _ in descriptors]
            else:
                index_digest, children = None, [_docker_child(reader, selector)]
            requests = _match(children, platforms)
        except (*_INVALID, OSError) as exc:
            raise ImageArchiveError(_archive_reason(exc)) from None
        count = 0
        for item in children:
            entry = item.entry
            if entry.status is None:
                if count >= limit or reader.exhausted():
                    entry.status, entry.reason = "failed", "image_platform_limit"
                else:
                    count += 1
                    _scan_child(reader, item, index_digest, *(child(count) if child else (None, None)))
                    if listed is not None and entry.status == "scanned":
                        entry.image.attestations = _attestations(reader, listed, entry.image.digest, index_digest)
            yield entry
        for entry in requests:
            entry.index_digest = index_digest
            yield entry


def _scan_child(reader, item, index_digest, output, observer):
    entry = item.entry
    try:
        with reader.child_budget():
            if item.identified:
                image, config, raw, ids, layers = item.identified
            else:
                image, config, raw, ids, layers = _identify(True, *_oci_manifest(reader, item.desc, item.tags))
            image.index_digest = index_digest
            _verify(reader, image, config, raw, ids, layers, output, True, observer)
    except (*_INVALID, OSError) as exc:
        if output:
            output.unlink(missing_ok=True)
        if isinstance(exc, (_Missing, FileNotFoundError)):
            entry.status, entry.reason = "missing", "image_platform_missing"
        elif isinstance(exc, _Limit) and reader.clipped and reader.overspent():
            entry.status, entry.reason = "failed", "image_platform_limit"
        else:
            entry.status, entry.reason = "failed", _archive_reason(exc)
        return
    entry.status, entry.platform, entry.image = "scanned", image.platform, image


def inspect_image(path: str | Path) -> tuple[str | None, bool, str | None]:
    """Compatibility metadata probe. CLI engine handoffs always verify layer bytes."""
    image, error = prepare_image(path, verify=False)
    return (image.digest, image.root, image.reason) if image else (None, False, error)

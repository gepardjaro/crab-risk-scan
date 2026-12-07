"""Synthetic Docker and OCI image exports with deterministic bytes; no daemon or registry involved."""
import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

OCI = "application/vnd.oci.image."
INDEX = OCI + "index.v1+json"
MANIFEST = OCI + "manifest.v1+json"


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def dumps(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def blob(raw):
    return "blobs/sha256/" + digest(raw)[7:]


def layer_tar(entries=(("etc/", None), ("etc/os-release", b"ID=crab\n"))):
    """An uncompressed layer. `data` is bytes for a file, None for a directory, ("symlink" | "hardlink", target)
    for a link or ("fifo",) for a named pipe."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.mtime, info.mode = 0, 0o644
            if data is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
            elif data == ("fifo",):
                info.type = tarfile.FIFOTYPE
                archive.addfile(info)
            elif isinstance(data, tuple):
                info.type = tarfile.SYMTYPE if data[0] == "symlink" else tarfile.LNKTYPE
                info.linkname = data[1]
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class Image:
    """One image: configuration, layers and manifest, with every blob keyed by its layout name."""

    def __init__(self, user="1000", *, os_name="linux", arch="amd64", variant=None, layers=None, compression="gzip",
                 labels=None, diff_ids=None, manifest_extra=None):
        self.layers = list(layers or [layer_tar()])
        self.stored = [gzip.compress(raw, mtime=0) if compression == "gzip" else raw for raw in self.layers]
        config = {"architecture": arch, "os": os_name, "config": {"User": user, "Labels": labels or {}},
                  "rootfs": {"type": "layers", "diff_ids": diff_ids or [digest(raw) for raw in self.layers]}}
        if variant:
            config["variant"] = variant
        self.config = dumps(config)
        suffix = {"gzip": "+gzip", "none": "", "zstd": "+zstd"}[compression]
        manifest = {"schemaVersion": 2, "mediaType": MANIFEST,
                    "config": {"mediaType": OCI + "config.v1+json", "digest": digest(self.config),
                               "size": len(self.config)},
                    "layers": [{"mediaType": OCI + "layer.v1.tar" + suffix, "digest": digest(raw), "size": len(raw)}
                               for raw in self.stored]}
        manifest.update(manifest_extra or {})
        self.manifest = dumps(manifest)
        self.platform = {"os": os_name, "architecture": arch, **({"variant": variant} if variant else {})}

    @property
    def manifest_digest(self):
        return digest(self.manifest)

    @property
    def config_digest(self):
        return digest(self.config)

    def blobs(self):
        return {blob(raw): raw for raw in (self.config, self.manifest, *self.stored)}

    def descriptor(self, *, platform=True, **extra):
        found = {"mediaType": MANIFEST, "digest": self.manifest_digest, "size": len(self.manifest)}
        if platform:
            found["platform"] = self.platform
        found.update(extra)
        return found


def oci_layout(*images, descriptors=None, extra=None):
    """Files of an OCI layout whose index lists `descriptors` (default: one per image)."""
    files = {"oci-layout": dumps({"imageLayoutVersion": "1.0.0"})}
    for image in images:
        files.update(image.blobs())
    files["index.json"] = dumps({"schemaVersion": 2, "mediaType": INDEX,
                                 "manifests": descriptors if descriptors is not None else
                                 [image.descriptor() for image in images]})
    files.update(extra or {})
    return files


def docker_dual(image, tags=("crab/app:1",)):
    """A `docker save` export of Docker 25 and later: an OCI layout plus manifest.json."""
    files = oci_layout(image, descriptors=[image.descriptor(
        annotations={"io.containerd.image.name": tags[0], "org.opencontainers.image.ref.name": "1"})])
    files["manifest.json"] = dumps([{"Config": blob(image.config), "RepoTags": list(tags),
                                     "Layers": [blob(raw) for raw in image.stored]}])
    return files


def docker_legacy(*images_and_tags):
    """A legacy `docker save` export: manifest.json, <id>.json configurations and <id>/layer.tar."""
    files, entries = {}, []
    for image, tags in images_and_tags:
        config = digest(image.config)[7:] + ".json"
        files[config] = image.config
        layers = []
        for raw in image.stored:
            name = digest(raw)[7:] + "/layer.tar"
            files[name] = raw
            layers.append(name)
        entries.append({"Config": config, "RepoTags": list(tags), "Layers": layers})
    files["manifest.json"] = dumps(entries)
    return files


def write_tar(path, files, *, extra=()):
    """An uncompressed outer tar. `extra` holds TarInfo members (links, devices) added after the files."""
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as archive:
        for name, raw in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(raw), 0
            archive.addfile(info, io.BytesIO(raw))
        for info in extra:
            archive.addfile(info)
    return Path(path)


def write_dir(path, files):
    path = Path(path)
    for name, raw in files.items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return path


def link(name, target, kind=tarfile.SYMTYPE):
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, target
    return info

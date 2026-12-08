import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crab_risk_scan.image_config import inspect_image, prepare_image


# Build known raw bytes so tests can independently identify the manifest, not the config or tar.
def _bytes(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def _digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _blob(files, kind, raw):
    digest = _digest(raw)
    files["blobs/sha256/" + digest[7:]] = raw
    return {"mediaType": "application/vnd.oci.image." + kind, "digest": digest, "size": len(raw)}


def _layout(user=None, os_name="linux", *, config_fields=None, manifest_edit=None, index_edit=None):
    files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
    layer = _blob(files, "layer.v1.tar", bytes(1024))  # Empty tar layer
    config = {"os": os_name, "architecture": "amd64", "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}
    if user is not None:
        config["config"] = {"User": user}
    config.update(config_fields or {})
    manifest = {"schemaVersion": 2, "config": _blob(files, "config.v1+json", _bytes(config)), "layers": [layer]}
    if manifest_edit:
        manifest_edit(manifest)
    ref = _blob(files, "manifest.v1+json", _bytes(manifest))
    index = {"schemaVersion": 2, "manifests": [ref]}
    if index_edit:
        index_edit(index)
    files["index.json"] = _bytes(index)
    return files, ref["digest"]


def _tar(path, entries, mode="w"):
    with tarfile.open(path, mode=mode) as archive:
        for name, raw in entries:
            info = name if isinstance(name, tarfile.TarInfo) else tarfile.TarInfo(name)
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))


def write_image_archive(path, user=None, *, os_name="linux"):
    """Write a synthetic, local, single-manifest OCI archive; return its manifest digest."""
    files, digest = _layout(user, os_name)
    _tar(path, files.items())
    return digest


class ImageConfigTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "image.tar"

    def reject(self):
        digest, root, reason = inspect_image(self.path)
        self.assertIsNone(digest)
        self.assertFalse(root)
        self.assertTrue(reason)
        self.assertNotIn("PRIVATE_CANARY", reason)

    def test_linux_effective_user_and_image_identity(self):
        for user, root in ((None, True), ("", True), ("root:root", True), ("root:1234", True), ("0", True),
                           ("000:wheel", True), ("1000", False), ("00123:0", False), ("2000:root", False)):
            with self.subTest(user=user):
                digest = write_image_archive(self.path, user)
                self.assertEqual(inspect_image(self.path), (digest, root, None))

    def test_unresolved_users_and_platforms_are_not_clean_verdicts(self):
        for platform, user in (("linux", "nobody"), ("linux", "PRIVATE_CANARY:0"), ("linux", "$UID"),
                               ("linux", ":0"), ("linux", "1000:1:2"), ("linux", "-1"), ("linux", False),
                               ("linux", "0:99999999999"),
                               ("windows", None), ("windows", "ContainerAdministrator"), ("", "0"), ("other", "root")):
            with self.subTest(platform=platform, user=user):
                digest = write_image_archive(self.path, user, os_name=platform)
                found, root, reason = inspect_image(self.path)
                self.assertEqual((found, root), (digest, False))
                self.assertEqual(reason, "image_user_unknown" if platform == "linux" else "image_platform_unsupported")

    def test_manifest_and_config_hashes_checked_independently_of_sizes(self):
        original, manifest_digest = _layout("1000", manifest_edit=lambda m: m.update(annotations={"comment": "before"}))
        manifest_name = "blobs/sha256/" + manifest_digest[7:]
        manifest = json.loads(original[manifest_name])
        config_name = "blobs/sha256/" + manifest["config"]["digest"][7:]
        for name, old, new in ((manifest_name, b"before", b"forged"),
                               (config_name, b"1000", b"0000")):
            with self.subTest(name=name):
                files = dict(original)
                files[name] = files[name].replace(old, new)
                _tar(self.path, files.items())
                self.reject()

    def test_conflicting_user_spellings_do_not_hide_root(self):
        files, _ = _layout(config_fields={"config": {"User": "1000", "user": "0"}})
        _tar(self.path, files.items())
        self.assertEqual(inspect_image(self.path), (None, False, "image_archive_invalid"))

    def test_layer_data_is_never_read(self):
        digest = write_image_archive(self.path, "1000")
        with tarfile.open(self.path) as archive:
            layer = archive.getmember("blobs/sha256/" + _digest(bytes(1024))[7:])

        class GuardedArchive(io.FileIO):
            def read(self, size=-1):
                pos = self.tell()
                if pos < layer.offset_data + layer.size and (size < 0 or pos + size > layer.offset_data):
                    raise AssertionError("inspector attempted to read layer data")
                return super().read(size)

        with GuardedArchive(self.path, "r") as stream, patch("crab_risk_scan.image_config.open", return_value=stream):
            self.assertEqual(inspect_image(self.path), (digest, False, None))

    def test_unknown_ambiguous_or_external_descriptors_are_rejected(self):
        for edit in (lambda i: i.update(manifests=[]), lambda i: i["manifests"].append(i["manifests"][0]),
                     lambda i: i["manifests"][0].update(mediaType="application/vnd.oci.image.index.v1+json"),
                     lambda i: i["manifests"][0].update(urls=["https://PRIVATE_CANARY.invalid/"]),
                     lambda i: i["manifests"][0].update(digest="../../PRIVATE_CANARY"),
                     lambda i: i["manifests"][0].update(platform={"os": "windows", "architecture": "amd64"})):
            with self.subTest(edit=edit):
                files, _ = _layout("1000", index_edit=edit)
                _tar(self.path, files.items())
                self.reject()
        for edit in (lambda m: m["config"].update(size=-1), lambda m: m["config"].update(size=True),
                     lambda m: m["config"].update(data="PRIVATE_CANARY"), lambda m: m.update(layers=[]),
                     lambda m: m["layers"][0].update(urls=["file:///PRIVATE_CANARY"]),
                     lambda m: m["layers"][0].update(digest="sha256:" + "1" * 64)):
            with self.subTest(edit=edit):
                files, _ = _layout("1000", manifest_edit=edit)
                _tar(self.path, files.items())
                self.reject()

    def test_tar_variants_and_unsafe_members(self):
        files, digest = _layout("0")
        _tar(self.path, reversed(list(("./" + name, raw) for name, raw in files.items())))
        self.assertEqual(inspect_image(self.path), (digest, True, None))
        for name in ("./index.json", "../PRIVATE_CANARY", "/PRIVATE_CANARY", "C:/PRIVATE_CANARY", "a\\PRIVATE_CANARY",
                     "blobs", "index.json/PRIVATE_CANARY"):
            with self.subTest(name=name):
                _tar(self.path, [*files.items(), (name, b"")])
                self.reject()
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                info = tarfile.TarInfo("other")
                info.type = kind
                info.linkname = "../../PRIVATE_CANARY"
                _tar(self.path, [*files.items(), (info, b"")])
                self.assertEqual(inspect_image(self.path), (None, False, "image_archive_unsupported"))
        _tar(self.path, files.items(), "w:gz")
        self.reject()
        _tar(self.path, files.items())
        with self.path.open("ab") as stream:
            stream.write(b"PRIVATE_CANARY")
        self.reject()

    def test_missing_truncated_duplicate_keys_and_resource_limits(self):
        self.assertEqual(inspect_image(self.path), (None, False, "image_archive_unreadable"))
        files, _ = _layout("0")
        for layout_json, reason in ((b'{"imageLayoutVersion":"bad","imageLayoutVersion":"1.0.0"}', "image_archive_invalid"),
                                    (b"PRIVATE_CANARY", "image_archive_invalid"),
                                    (b" " * (1024 * 1024) + files["oci-layout"], "image_archive_limit")):
            with self.subTest(length=len(layout_json)):
                _tar(self.path, (files | {"oci-layout": layout_json}).items())
                self.assertEqual(inspect_image(self.path), (None, False, reason))
        _tar(self.path, files.items())
        with self.path.open("r+b") as stream:
            stream.truncate(700)
        self.reject()
        _tar(self.path, [*files.items(), *((str(i), b"") for i in range(8192))])
        self.assertEqual(inspect_image(self.path), (None, False, "image_archive_limit"))


def vulnerable_image(path):
    """Synthetic package metadata only. No package is installed or executed."""
    import gzip
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        data = b"Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n\n"
        info = tarfile.TarInfo("usr/local/lib/python3.11/site-packages/requests-2.19.0.dist-info/METADATA")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    raw = buffer.getvalue()
    files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
    layer = _blob(files, "layer.v1.tar+gzip", gzip.compress(raw, mtime=0))
    config = _blob(files, "config.v1+json", _bytes({"architecture": "amd64", "os": "linux",
                   "config": {"User": "1002"}, "rootfs": {"type": "layers", "diff_ids": [_digest(raw)]}}))
    manifest = _blob(files, "manifest.v1+json", _bytes({"schemaVersion": 2, "config": config, "layers": [layer]}))
    manifest["annotations"] = {"org.opencontainers.image.ref.name": "app:1"}
    files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [manifest]})
    _tar(path, files.items())
    return manifest["digest"]


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "input.tar"

    def test_layer_hash_and_diff_id_are_independently_verified(self):
        files, _ = _layout("1000")
        files["blobs/sha256/" + _digest(bytes(1024))[7:]] = bytes(1023) + b"X"
        _tar(self.path, files.items())
        self.assertEqual(prepare_image(self.path), (None, "image_archive_invalid"))
        files, _ = _layout("1000", config_fields={"rootfs": {"type": "layers", "diff_ids": [_digest(b"wrong")]}})
        _tar(self.path, files.items())
        self.assertEqual(prepare_image(self.path), (None, "image_archive_invalid"))

    def test_docker_save_traversal_and_layer_tampering(self):
        files, digest = _layout("0")
        config = json.loads(files["blobs/sha256/" + digest[7:]])["config"]["digest"][7:]
        for layer in ("../layer.tar", "/layer.tar", "layer.tar"):
            entry = {"Config": config + ".json", "Layers": [layer]}
            _tar(self.path, [("manifest.json", _bytes([entry])), (entry["Config"], files["blobs/sha256/" + config]),
                             ("layer.tar", b"tampered")])
            self.assertEqual(prepare_image(self.path), (None, "image_archive_invalid"))

    def test_selection_and_private_export(self):
        files, digest = _layout("1000")
        other, _ = _layout("0")
        entries = [json.loads(layout["index.json"])["manifests"][0] for layout in (files, other)]
        files.update(other)
        files["index.json"] = _bytes({"schemaVersion": 2, "manifests": entries})
        files["unrelated"] = b"PRIVATE_CANARY"
        _tar(self.path, files.items())
        self.assertEqual(prepare_image(self.path), (None, "image_archive_unsupported"))
        output = self.path.with_name("verified.tar")
        image, error = prepare_image(self.path, selector=digest, output=output)
        self.assertIsNone(error)
        self.assertFalse(image.root)
        self.assertNotIn(b"PRIVATE_CANARY", output.read_bytes())
        self.assertEqual(prepare_image(output)[0].digest, image.config_digest)

    def test_oci_directory_blob_links_are_rejected(self):
        files, digest = _layout("1000")
        root = self.path.parent / "oci"
        for name, raw in files.items():
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        blob = root / "blobs/sha256" / digest[7:]
        blob.rename(self.path)
        try:
            blob.symlink_to(self.path)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertIsNone(prepare_image(root)[0])

    def test_compressed_layer_limit(self):
        vulnerable_image(self.path)
        from crab_risk_scan.image_config import _Reader, _layer, _Limit
        with self.path.open("rb") as stream:
            reader = _Reader(self.path, stream, self.path.stat().st_size)
            reader.remaining = 100
            name = next(name for name in reader.members if name.startswith("blobs/"))
            with self.assertRaises(_Limit):
                _layer(reader, (name, None), _digest(bytes(1024)), None, None)


if __name__ == "__main__":
    unittest.main()

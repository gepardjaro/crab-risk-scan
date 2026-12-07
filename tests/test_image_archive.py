"""Daemon-free image archive reader: identity, selection, validation, limits and the verified export."""
import gzip
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from crab_risk_scan import image_archive
from crab_risk_scan.image_archive import ArchiveError, Limits, open_archive
from crab_risk_scan.image_config import inspect_image
from image_fixtures import (Image, blob, digest, docker_dual, docker_legacy, dumps, layer_tar, link, oci_layout,
                            write_dir, write_tar)


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def tar(self, files, name="image.tar", **options):
        return write_tar(self.base / name, files, **options)

    def reason(self, path, **options):
        with self.assertRaises(ArchiveError) as caught:
            open_archive(path, **options).close()
        return caught.exception.reason

    def export(self, path, destination="export", **options):
        with open_archive(path, **options) as archive:
            return archive.export(self.base / destination)

    def export_reason(self, path, destination="export", **options):
        with open_archive(path, **options) as archive, self.assertRaises(ArchiveError) as caught:
            archive.export(self.base / destination)
        self.assertFalse((self.base / destination).exists(), "a failed export must leave nothing behind")
        return caught.exception.reason


class IdentityTests(Base):
    def test_equivalent_exports_share_identity(self):
        image = Image("1000")
        exports = {
            "oci-layout": write_dir(self.base / "layout", oci_layout(image)),
            "oci-archive": self.tar(oci_layout(image), "oci.tar"),
            "docker-archive": self.tar(docker_dual(image), "docker.tar"),
        }
        for fmt, path in exports.items():
            with self.subTest(format=fmt), open_archive(path) as archive:
                self.assertEqual(archive.format, fmt)
                self.assertEqual((archive.identity.manifest_digest, archive.identity.config_digest),
                                 (image.manifest_digest, image.config_digest))
                self.assertEqual(str(archive.identity.platform), "linux/amd64")
                self.assertEqual([layer.diff_id for layer in archive.identity.layers], [digest(layer_tar())])
                self.assertEqual(inspect_image(path), (image.manifest_digest, False, None))
        legacy = self.tar(docker_legacy((image, ["crab/app:1"])), "legacy.tar")
        with open_archive(legacy) as archive:
            # Legacy exports carry no manifest: the configuration digest is the identity.
            self.assertEqual((archive.format, archive.identity.manifest_digest, archive.identity.image_digest),
                             ("docker-archive", None, image.config_digest))
            self.assertEqual([layer.diff_id for layer in archive.identity.layers], [digest(layer_tar())])
            self.assertEqual(archive.names, ("crab/app:1",))
        self.assertEqual(inspect_image(legacy), (image.config_digest, False, None))

    def test_exported_layout_reopens_as_the_same_image(self):
        image = Image("0", layers=[layer_tar(), layer_tar([("app/", None), ("app/run", b"#!/bin/sh\n")])])
        for name, files in (("oci", oci_layout(image)), ("legacy", docker_legacy((image, ["a:1"])))):
            with self.subTest(source=name):
                verified = self.export(self.tar(files, name + ".tar"), name)
                with open_archive(verified.path) as copy:
                    self.assertEqual(copy.identity.config_digest, image.config_digest)
                    self.assertEqual([layer.diff_id for layer in copy.identity.layers],
                                     [digest(raw) for raw in image.layers])
                    if name == "oci":
                        self.assertEqual(copy.identity.manifest_digest, image.manifest_digest)
                    copy.export(self.base / (name + "-again"))
                self.assertEqual([layer.digest for layer in verified.layers], [digest(raw) for raw in image.stored])
                entries = [(entry.name, entry.read(64)) for entry in verified.layer_entries(1)]
                self.assertEqual(entries, [("app", b""), ("app/run", b"#!/bin/sh\n")])
                for entry in verified.layer_entries(1):
                    break   # stopping early is safe: only the verified copy is iterated

    def test_layer_entry_reads_are_bounded_to_the_current_member(self):
        image = Image(layers=[layer_tar([("a", b"x" * 5000), ("b", b"y" * 10)])])
        verified = self.export(self.tar(oci_layout(image)))
        entries = verified.layer_entries(0)
        first = next(entries)
        self.assertEqual(first.read(3), b"xxx")
        second = next(entries)
        self.assertEqual((first.read(10), second.read(100)), (b"", b"y" * 10))


class SelectionTests(Base):
    def setUp(self):
        super().setUp()
        self.amd64 = Image("1000")
        self.arm64 = Image("0", arch="arm64", variant="v8")
        attestation = Image("1000", arch="unknown", os_name="unknown")
        self.missing = Image("1000", arch="s390x")
        self.attestation = attestation.descriptor(
            annotations={"vnd.docker.reference.type": "attestation-manifest"}, platform=False)
        nested = dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
            self.amd64.descriptor(annotations={"org.opencontainers.image.ref.name": "app:amd64"}),
            self.arm64.descriptor(), self.attestation, self.missing.descriptor()]})
        self.nested = digest(nested)
        files = oci_layout(self.amd64, self.arm64, attestation, descriptors=[
            {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": self.nested, "size": len(nested),
             "annotations": {"org.opencontainers.image.ref.name": "app:2"}}], extra={blob(nested): nested})
        self.path = self.tar(files)

    def test_multi_platform_index_requires_selection(self):
        with self.assertRaises(ArchiveError) as caught:
            open_archive(self.path)
        self.assertEqual(caught.exception.reason, "image_selection_ambiguous")
        self.assertEqual(caught.exception.format, "oci-archive")
        self.assertEqual({(item.platform, item.disposition) for item in caught.exception.candidates},
                         {("linux/amd64", "not_selected"), ("linux/arm64/v8", "not_selected"),
                          (None, "attestation"), ("linux/s390x", "missing")})
        with open_archive(self.path, platform="linux/arm64") as archive:
            self.assertEqual(archive.identity.manifest_digest, self.arm64.manifest_digest)
            self.assertEqual(archive.identity.index_digest, self.nested)
            self.assertEqual(str(archive.identity.platform), "linux/arm64/v8")
            self.assertEqual(archive.candidates[0].disposition, "selected")
        for ref in (self.amd64.manifest_digest, "app:amd64"):
            with self.subTest(ref=ref), open_archive(self.path, ref=ref) as archive:
                self.assertEqual(archive.identity.manifest_digest, self.amd64.manifest_digest)
        self.assertEqual(self.reason(self.path, platform="linux/ppc64le"), "image_selection_unmatched")
        self.assertEqual(self.reason(self.path, ref="app:2"), "image_selection_ambiguous")
        self.assertEqual(self.reason(self.path, ref="app:2", platform="linux/s390x"), "image_selection_unmatched")

    def test_same_platform_images_are_told_apart_by_digest(self):
        other = Image("0")
        path = self.tar(oci_layout(self.amd64, other), "two.tar")
        with self.assertRaises(ArchiveError) as caught:
            open_archive(path, platform="linux/amd64")
        self.assertEqual(sorted(item.digest for item in caught.exception.candidates),
                         sorted([self.amd64.manifest_digest, other.manifest_digest]))
        with open_archive(path, ref=other.manifest_digest) as archive:
            self.assertEqual(archive.identity.config_digest, other.config_digest)

    def test_legacy_manifest_with_several_images_needs_a_reference(self):
        other = Image("0", arch="arm64")
        path = self.tar(docker_legacy((self.amd64, ["app:1"]), (other, ["app:arm"])), "legacy.tar")
        self.assertEqual(self.reason(path), "image_selection_ambiguous")
        with open_archive(path, ref="app:arm") as archive:
            self.assertEqual(archive.identity.image_digest, other.config_digest)
        with open_archive(path, platform="linux/amd64") as archive:
            self.assertEqual(archive.identity.image_digest, self.amd64.config_digest)

    def test_descriptor_and_configuration_must_agree(self):
        image = Image("1000", arch="arm64", variant="v8")
        for platform, accepted in (({"os": "linux", "architecture": "arm64"}, True),
                                   ({"os": "linux", "architecture": "arm64", "variant": "v8"}, True),
                                   ({"os": "linux", "architecture": "arm64", "variant": "v7"}, False),
                                   ({"os": "linux", "architecture": "amd64"}, False)):
            with self.subTest(platform=platform):
                path = self.tar(oci_layout(image, descriptors=[{**image.descriptor(platform=False),
                                                                "platform": platform}]))
                if accepted:
                    with open_archive(path) as archive:
                        self.assertEqual(archive.identity.manifest_digest, image.manifest_digest)
                else:
                    self.assertEqual(self.reason(path), "image_archive_invalid")


class ValidationTests(Base):
    def setUp(self):
        super().setUp()
        self.image = Image("1000")
        self.files = oci_layout(self.image)

    def test_member_names_and_links(self):
        for name in ("../escape", "/abs", "C:/drive", "a\\b", "blobs/./x", "index.json/child"):
            with self.subTest(name=name):
                self.assertEqual(self.reason(self.tar({**self.files, name: b""})), "image_archive_invalid")
        for target, kind in (("../../outside", tarfile.SYMTYPE), ("/etc/passwd", tarfile.SYMTYPE),
                             ("missing", tarfile.LNKTYPE), ("chain", tarfile.SYMTYPE)):
            with self.subTest(target=target):
                extra = [link("chain", "index.json"), link("other", target, kind)]
                self.assertEqual(self.reason(self.tar(self.files, extra=extra)), "image_archive_invalid")
        device = tarfile.TarInfo("device")
        device.type = tarfile.CHRTYPE
        self.assertEqual(self.reason(self.tar(self.files, extra=[device])), "image_archive_unsupported")

    def test_legacy_layer_links_inside_the_archive_are_followed(self):
        # `docker save` stores a layer shared by two images once and links the second copy to it.
        files = docker_legacy((self.image, ["app:1"]))
        name = next(name for name in files if name.endswith("/layer.tar"))
        files["twin/layer.tar"] = files.pop(name)
        verified = self.export(self.tar(files, extra=[link(name, "../twin/layer.tar")]))
        self.assertEqual([layer.diff_id for layer in verified.layers], [digest(layer_tar())])

    def test_directory_layout_refuses_links(self):
        layout = write_dir(self.base / "layout", self.files)
        name = blob(self.image.manifest)
        moved = self.base / "elsewhere"
        moved.write_bytes(self.files[name])
        (layout / name).unlink()
        try:
            os.symlink(moved, layout / name)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are unavailable")
        self.assertEqual(self.reason(layout), "image_archive_invalid")
        # A linked folder on the way to a blob is refused as well, even when the blob itself is a file.
        other = write_dir(self.base / "other", self.files)
        (other / "blobs").rename(self.base / "moved-blobs")
        os.symlink(self.base / "moved-blobs", other / "blobs", target_is_directory=True)
        self.assertEqual(self.reason(other), "image_archive_invalid")

    @unittest.skipUnless(os.name == "nt", "junctions are a Windows reparse point")
    def test_directory_layout_refuses_junctions(self):
        import _winapi

        layout = write_dir(self.base / "layout", self.files)
        (layout / "blobs").rename(self.base / "moved-blobs")
        _winapi.CreateJunction(str(self.base / "moved-blobs"), str(layout / "blobs"))
        self.assertEqual(self.reason(layout), "image_archive_invalid")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes need POSIX")
    def test_directory_layout_refuses_special_files(self):
        # Opened without blocking and refused before any read: a pipe could never deliver its size.
        layout = write_dir(self.base / "fifo", self.files)
        name = blob(self.image.manifest)
        (layout / name).unlink()
        os.mkfifo(layout / name)
        self.assertEqual(self.reason(layout), "image_archive_invalid")

    def test_network_paths_are_rejected_before_any_access(self):
        with mock.patch.object(image_archive.os, "lstat", side_effect=AssertionError("file system accessed")):
            for path in (r"\\server\share\image.tar", "//server/share/image.tar"):
                with self.subTest(path=path):
                    self.assertEqual(self.reason(path), "image_archive_unsupported")

    def test_digest_mismatches(self):
        manifest = blob(self.image.manifest)
        config = blob(self.image.config)
        for name, raw in ((manifest, self.image.manifest.replace(b"layer", b"LAYER")),
                          (config, self.image.config.replace(b"1000", b"0000"))):
            with self.subTest(name=name):
                self.assertEqual(self.reason(self.tar({**self.files, name: raw})), "image_digest_mismatch")
        legacy = docker_legacy((self.image, ["app:1"]))
        config_name = digest(self.image.config)[7:] + ".json"
        legacy[config_name] = self.image.config.replace(b"1000", b"0000")
        self.assertEqual(self.reason(self.tar(legacy, "legacy.tar")), "image_digest_mismatch")
        layer = blob(self.image.stored[0])
        swapped = bytearray(self.image.stored[0])
        swapped[-9] ^= 1   # same size, different bytes: the stored digest no longer matches
        self.assertEqual(self.export_reason(self.tar({**self.files, layer: bytes(swapped)}, "layer.tar")),
                         "image_digest_mismatch")

    def test_layer_content_must_match_its_diff_id(self):
        # Stored digests match, but the uncompressed content is not the one the configuration names.
        image = Image("1000", layers=[layer_tar([("x", b"other content")])], diff_ids=[digest(layer_tar())])
        self.assertEqual(self.export_reason(self.tar(oci_layout(image))), "image_digest_mismatch")

    def test_dual_archive_entries_must_not_disagree(self):
        files = docker_dual(self.image)
        files["manifest.json"] = dumps([{"Config": blob(self.image.config), "RepoTags": ["app:1"],
                                         "Layers": ["blobs/sha256/" + "0" * 64]}])
        self.assertEqual(self.reason(self.tar(files)), "image_archive_invalid")
        # Sibling platforms of a pulled multi-platform image are listed without blobs: not an error.
        missing = Image("1000", arch="arm64").descriptor()
        files = docker_dual(self.image)
        index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                 "manifests": [self.image.descriptor(), missing]}
        files["index.json"] = dumps(index)
        with open_archive(self.tar(files, "dual.tar")) as archive:
            self.assertEqual({item.disposition for item in archive.candidates}, {"selected", "missing"})

    def test_layer_members_are_validated_on_export(self):
        for entries in ([("../escape", b"x")], [("a", b"x"), ("a", b"y")], [("file", b"x"), ("file/child", b"y")],
                        [("link", ("hardlink", "missing"))]):
            with self.subTest(entries=entries):
                image = Image("1000", layers=[layer_tar(entries)])
                self.assertEqual(self.export_reason(self.tar(oci_layout(image))), "image_archive_invalid")
        # Symbolic links, special files and whiteouts are inert data in a verified copy.
        image = Image("1000", layers=[layer_tar([("etc/", None), ("etc/link", ("symlink", "/etc/shadow")),
                                                 ("etc/.wh.old", b""), ("run/", None), ("run/pipe", ("fifo",))])])
        self.export(self.tar(oci_layout(image)))

    def test_malformed_archives(self):
        path = self.tar(self.files)
        with path.open("ab") as stream:
            stream.write(b"\0" * 512 + b"trailing data hidden behind the end marker".ljust(512, b"\0"))
        self.assertEqual(self.reason(path), "image_archive_invalid")
        path = self.tar(self.files)
        with path.open("r+b") as stream:
            stream.truncate(path.stat().st_size - 3000)
        self.assertEqual(self.reason(path), "image_archive_invalid")
        compressed = self.base / "image.tar.gz"
        compressed.write_bytes(gzip.compress(self.tar(self.files).read_bytes()))
        self.assertEqual(self.reason(compressed), "image_archive_unsupported")
        self.assertEqual(self.reason(self.base / "absent.tar"), "image_archive_unreadable")
        self.assertEqual(self.reason(self.tar({"blobs/x": b""})), "image_archive_unsupported")
        for document in (b"[]", b'{"schemaVersion":2,"manifests":[],"manifests":[]}', b'{"schemaVersion":NaN}'):
            with self.subTest(document=document):
                self.assertEqual(self.reason(self.tar({**self.files, "index.json": document})),
                                 "image_archive_invalid")

    def test_limits(self):
        path = self.tar(self.files)
        for limits in (Limits(members=2), Limits(metadata=64), Limits(metadata_total=600)):
            with self.subTest(limits=limits):
                self.assertEqual(self.reason(path, limits=limits), "image_archive_limit")
        bomb = Image("1000", layers=[layer_tar([("zeros", bytes(4 * 1024 * 1024))])])
        path = self.tar(oci_layout(bomb), "bomb.tar")
        self.assertLess(path.stat().st_size, 64 * 1024)
        for limits in (Limits(layer_size=1024 * 1024), Limits(expanded=1024 * 1024), Limits(stored=1024),
                       Limits(layers=0), Limits(entries=0)):
            with self.subTest(limits=limits):
                self.assertEqual(self.export_reason(path, limits=limits), "image_archive_limit")
        # Several layers that each fit can still exceed the aggregate budget of one export.
        many = Image("1000", layers=[layer_tar([(f"f{i}", bytes(600 * 1024))]) for i in range(3)])
        self.assertEqual(self.export_reason(self.tar(oci_layout(many), "many.tar"),
                                            limits=Limits(expanded=1024 * 1024 + 512 * 1024)), "image_archive_limit")

    def test_unsupported_layers_and_trailing_compressed_data(self):
        zstd = Image("1000", compression="zstd")
        self.assertEqual(self.export_reason(self.tar(oci_layout(zstd), "zstd.tar")), "image_layer_unsupported")
        image = Image("1000")
        stored = image.stored[0] + b"garbage"
        image = Image("1000", manifest_extra={"layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                                                          "digest": digest(stored), "size": len(stored)}]})
        files = {**oci_layout(image), blob(stored): stored}
        self.assertEqual(self.export_reason(self.tar(files, "garbage.tar")), "image_archive_invalid")
        # Multi-member gzip is valid gzip.
        raw = layer_tar([("a", b"1" * 3000)])
        stored = gzip.compress(raw[:1024], mtime=0) + gzip.compress(raw[1024:], mtime=0)
        layers = [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest(stored),
                   "size": len(stored)}]
        image = Image("1000", layers=[raw], manifest_extra={"layers": layers})
        self.export(self.tar({**oci_layout(image), blob(stored): stored}, "members.tar"))


if __name__ == "__main__":
    unittest.main()

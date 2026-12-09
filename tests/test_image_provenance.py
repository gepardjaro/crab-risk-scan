"""Synthetic archive and producer evidence; never real secrets, build commands or runtime execution."""
import copy
import gzip
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from crab_risk_scan.image_config import prepare_image
from crab_risk_scan.image_provenance import base_evidence, classify, evidence, history_indices, merge_evidence
from crab_risk_scan.reporting import collect
from test_image_config import _blob, _bytes, _digest, _tar, _layer_tar, _entry
from test_reports import trivy_row, validate


def image(path, layers, history):
    files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
    config = {"os": "linux", "architecture": "amd64", "config": {"User": "1000"},
              "rootfs": {"type": "layers", "diff_ids": [_digest(layer) for layer in layers]}}
    if history is not None:
        config["history"] = history
    manifest = {"schemaVersion": 2, "config": _blob(files, "config.v1+json", _bytes(config)),
                "layers": [_blob(files, "layer.v1.tar+gzip", gzip.compress(layer, mtime=0)) for layer in layers]}
    descriptor = _blob(files, "manifest.v1+json", _bytes(manifest))
    files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [descriptor]})
    _tar(path, files.items())
    return descriptor["digest"]


class ImageProvenanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.old = _layer_tar(_entry("app/metadata", raw=b"version-one"))
        self.new = _layer_tar(_entry("app/metadata", raw=b"version-two"))
        self.deleted = _layer_tar(_entry("app/.wh.metadata"))
        self.base_path = self.root / "base.tar"
        self.candidate_path = self.root / "candidate.tar"
        self.base_digest = image(self.base_path, [self.old], [{"created_by": "SYNTHETIC_HISTORY_CANARY"}])
        self.candidate_digest = image(self.candidate_path, [self.old, self.new, self.deleted],
                                      [{}, {"empty_layer": True, "created_by": "SYNTHETIC_HISTORY_CANARY"}, {}, {}])
        self.base, error = prepare_image(self.base_path)
        self.assertIsNone(error)
        self.candidate, error = prepare_image(self.candidate_path, output=self.root / "private.tar")
        self.assertIsNone(error)

    def test_verified_layers_distinguish_stored_and_uncompressed_and_skip_empty_history(self):
        self.assertEqual(self.candidate.digest, self.candidate_digest)
        self.assertEqual([layer["diff_id"] for layer in self.candidate.layers],
                         [_digest(self.old), _digest(self.new), _digest(self.deleted)])
        self.assertEqual([layer["history_index"] for layer in self.candidate.layers], [0, 2, 3])
        self.assertNotEqual(self.candidate.layers[0]["stored_digest"], self.candidate.layers[0]["diff_id"])
        self.assertNotIn("SYNTHETIC_HISTORY_CANARY", json.dumps(self.candidate.layers))
        self.assertEqual(history_indices({"history": [{}]}, 2), {})
        self.assertEqual(history_indices({"history": [{"empty_layer": "yes"}]}, 1), {})

    def test_package_upgrade_deleted_layer_and_conflicting_evidence(self):
        a, b, deleted = self.candidate.layers
        verified = evidence(self.candidate, {"DiffID": b["diff_id"], "Digest": b["stored_digest"]}, "os-pkgs")
        self.assertEqual((verified["status"], verified["index"], verified["history_index"]), ("matched", 1, 2))
        self.assertEqual(evidence(self.candidate, {"Digest": deleted["diff_id"]}, "os-pkgs")["index"], 2)
        self.assertEqual(evidence(self.candidate, {"DiffID": a["diff_id"], "Digest": b["stored_digest"]},
                                  "os-pkgs")["status"], "unknown")
        self.assertEqual(evidence(None, {"DiffID": a["diff_id"]}, "os-pkgs")["reason"], "archive_not_verified")
        self.assertEqual(evidence(self.candidate, {}, "os-pkgs")["reason"], "layer_not_reported")
        self.assertEqual(merge_evidence(verified, evidence(self.candidate, {"DiffID": a["diff_id"]}, "os-pkgs"))
                         ["status"], "ambiguous")
        duplicate = SimpleNamespace(platform=self.candidate.platform, layers=(a, dict(a, index=2)))
        self.assertEqual(evidence(duplicate, {"DiffID": a["diff_id"]}, "os-pkgs")["status"], "ambiguous")

    def test_base_prefix_and_owner_roles(self):
        base = base_evidence(self.candidate, self.base, self.base_digest)
        self.assertEqual((base["status"], base["prefix_layers"]), ("verified", 1))
        a, b, _ = self.candidate.layers
        for layer, kind, expected in ((a, "os-pkgs", "inherited"), (b, "os-pkgs", "build_changed"),
                                      (b, "lang-pkgs", "application")):
            row = evidence(self.candidate, {"DiffID": layer["diff_id"]}, kind)
            self.assertEqual(classify(row, base)["status"], expected)
        self.assertEqual(classify({}, base)["status"], "unknown")
        self.assertEqual(classify({}, None)["reason"], "base_not_supplied")
        other = copy.copy(self.base)
        other.platform = "linux/arm64"
        self.assertEqual(base_evidence(self.candidate, other, self.base_digest)["reason"], "base_platform_mismatch")
        other = copy.copy(self.base)
        other.layers = (b,)
        self.assertEqual(base_evidence(self.candidate, other, self.base_digest)["reason"], "base_not_prefix")

    def test_adapter_report_schema_and_independent_origin_gate(self):
        raw = self.root / "trivy.json"
        raw.write_text(json.dumps({"SchemaVersion": 2, "ArtifactType": "container_image",
            "Metadata": {"ImageID": self.candidate.config_digest},
            "Results": [{"Class": "os-pkgs", "Type": "apk",
                         "Vulnerabilities": [trivy_row(Layer={"DiffID": self.candidate.layers[1]["diff_id"]})]}]}))
        row = {"input": 1, "image_digest": self.candidate.digest, "identity": self.candidate.kind,
               "platform": self.candidate.platform, "configuration": "complete", "packages": "skipped",
               "secrets": "unsupported", "sbom": "skipped", "package_input": 1,
               "layers": list(self.candidate.layers), "base": base_evidence(self.candidate, self.base, self.base_digest)}
        report = validate(collect({"files_scanned": 0, "findings": [], "errors": [], "image_archives": [row]},
            root=self.root, inputs=[("trivy-image", raw, {"origin": "engine", "status": "complete",
                                                         "archive": self.candidate})],
            policy={"version": 1, "fail_on": "none", "gates": {"image_origin": {"build_changed": "high"}}}))
        hit, = report["findings"]
        self.assertIsNone(hit["path"])
        self.assertEqual(hit["image_origin"]["status"], "build_changed")
        self.assertEqual(hit["image_layer"]["index"], 1)
        self.assertEqual(report["policy"]["violations"], [{"gate": "image_origin:build_changed", "count": 1}])
        self.assertNotIn("SYNTHETIC_HISTORY_CANARY", json.dumps(report))

    def test_squashed_archive_cannot_inherit_base_attribution(self):
        path = self.root / "squashed.tar"
        merged = _layer_tar(_entry("app/metadata", raw=b"version-two"))
        image(path, [merged], [{}])
        candidate, error = prepare_image(path)
        self.assertIsNone(error)
        base = base_evidence(candidate, self.base, self.base_digest)
        self.assertEqual(base["reason"], "base_not_prefix")
        matched = evidence(candidate, {"DiffID": candidate.layers[0]["diff_id"]}, "os-pkgs")
        self.assertEqual(classify(matched, base)["status"], "unknown")

    def test_wrong_base_digest_cannot_assign_owner(self):
        base = base_evidence(self.candidate, self.base, "sha256:" + "0" * 64)
        self.assertEqual(base["reason"], "base_identity_mismatch")
        layer = evidence(self.candidate, {"DiffID": self.candidate.layers[0]["diff_id"]}, "os-pkgs")
        self.assertEqual(classify(layer, base)["suggested_owner"], "unassigned")

    def test_copy_from_other_stage_does_not_prove_inheritance(self):
        # A final-stage archive with a copied file has no base layer prefix.
        copied = _layer_tar(_entry("app/copied-metadata", raw=b"version-one"))
        path = self.root / "copied.tar"
        image(path, [copied], [{}])
        candidate, error = prepare_image(path)
        self.assertIsNone(error)
        base = base_evidence(candidate, self.base, self.base_digest)
        self.assertEqual(base["reason"], "base_not_prefix")
        layer = evidence(candidate, {"DiffID": _digest(copied)}, "lang-pkgs")
        self.assertEqual(classify(layer, base)["status"], "unknown")

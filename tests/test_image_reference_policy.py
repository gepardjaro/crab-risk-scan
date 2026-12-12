import json
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan import image_reference_policy as policy
from crab_risk_scan.pipeline import ScanOptions, execute
from test_reports import validate


class ImageReferencePolicyTests(unittest.TestCase):
    def test_reference_forms_and_boundary(self):
        digest = "sha256:" + "a" * 64
        for ref, form in (("alpine", "implicit-latest"), ("alpine:latest", "explicit-latest"),
                          ("alpine:3", "tag"), ("alpine@" + digest, "digest"),
                          ("alpine:3@" + digest, "tag-digest")):
            self.assertEqual(policy.classify(ref), ("docker.io", "docker.io/library/alpine", form))
        self.assertIsNone(policy.classify("alpine@sha256:bad"))
        self.assertEqual(policy.classify("index.docker.io/alpine")[1], "docker.io/library/alpine")
        settings = policy.parse({"version": 1, "registries": ["registry.example"],
                                 "namespaces": ["registry.example/team"], "require_digest": False})
        local = {"findings": [], "errors": [], "container_coverage": {}}
        policy.assess([{"reference": ref, "sources": [{"path": "Dockerfile", "line": i, "stage": i}]}
                       for i, ref in enumerate(("registry.example/team/app", "registry.example/team2/app",
                                               "registry.example.evil/team/app", None), 1)], settings, local)
        self.assertEqual([f["line"] for f in local["findings"]], [2, 3, 3, 4])
        self.assertEqual(local["container_coverage"]["image-references"]["status"], "partial")

    def test_scan_defaults_alias_and_scratch(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root / "Dockerfile"
            path.write_text("ARG BASE=alpine:3\nFROM $BASE AS build\nFROM scratch\nCOPY --from=build /x /x\n")
            config = root.parent / "policy.json"
            config.write_text(json.dumps({"version": 1, "images": ["alpine"]}))
            report = validate(execute(ScanOptions(root, engines="none", image_reference_policy=config)).report)
            hits = [f for f in report["findings"] if f["rule"].startswith("CRAB-IMGREF-")]
            self.assertEqual([(h["rule"], h["line"]) for h in hits], [("CRAB-IMGREF-001", 2)])
            self.assertEqual(hits[0]["image_reference"]["form"], "tag")
            self.assertEqual(report["container_coverage"]["image-references"]["status"], "complete")
            self.assertEqual(report["container_coverage"]["dockerfile"]["reasons"], ["dockerfile_user_inherited"])
            self.assertEqual(report["errors"], [])


    def test_arg_default_change_requires_new_exception_review(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "repo"
            root.mkdir()
            path = root / "Dockerfile"
            config = root.parent / "images.json"
            config.write_text(json.dumps({"version": 1, "require_digest": False,
                                          "registries": ["registry.example"]}))
            exceptions = root.parent / "exceptions.json"
            path.write_text("ARG BASE=one.example/app:1\nFROM $BASE\nUSER 1000\n")
            options = ScanOptions(root, engines="none", image_reference_policy=config)
            initial = execute(options)
            first, = initial.report["findings"]
            self.assertEqual(first["rule"], "CRAB-IMGREF-002")
            self.assertEqual(initial.exit_code, 1)
            exceptions.write_text(json.dumps({"version": 2, "exceptions": [{
                "fingerprint": first["fingerprint"], "status": "accepted",
                "reason": "Reviewed first image", "reviewer": "test"}]}))
            options.exceptions = exceptions
            reviewed = execute(options)
            self.assertEqual(reviewed.exit_code, 0)
            self.assertTrue(reviewed.report["findings"][0]["suppressed"])
            path.write_text("ARG BASE=two.example/different:2\nFROM $BASE\nUSER 1000\n")
            changed = execute(options)
            hit, = validate(changed.report)["findings"]
            self.assertEqual(changed.exit_code, 1)
            self.assertFalse(hit["suppressed"])
            self.assertNotEqual(first["fingerprint"], hit["fingerprint"])
            self.assertNotIn("resolved_reference", hit)

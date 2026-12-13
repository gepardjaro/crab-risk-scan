"""Offline image signature and provenance policy (#89). Synthetic Sigstore instance and OCI layouts only."""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_image_config import _bytes, _tar
from test_image_platforms import CONFIG, INDEX, MANIFEST, _put, image, packages_layer, write_layout

from crab_risk_scan import image_config, image_trust, pipeline, policy, sigstore_verify
from crab_risk_scan.pipeline import ScanOptions

try:
    from test_reports import validate
except (ImportError, OSError):
    def validate(report):
        return report

if sigstore_verify.available():
    import sigstore_fixtures as fx

ROOT = Path(__file__).resolve().parents[1]
CANARY = "CANARY-7f3e"
BUILDER = "https://github.com/actions/runner/github-hosted"
BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
BUILD_IDENTITY = "https://github.com/acme/app/.github/workflows/build.yml@refs/heads/main"
INTOTO = "application/vnd.in-toto+json"
ATTESTATION = "attestation-manifest"


def attestation(files, digest, statements, *, predicate_types=None):
    """A BuildKit attestation manifest for `digest` holding one in-toto layer per statement; its descriptor."""
    layers = []
    for doc, kind in zip(statements, predicate_types or [doc.get("predicateType") for doc in statements]):
        layer = _put(files, INTOTO, doc if isinstance(doc, bytes) else _bytes(doc))
        layer["annotations"] = {"in-toto.io/predicate-type": kind}
        layers.append(layer)
    config = _put(files, CONFIG["oci"], _bytes({"architecture": "unknown", "os": "unknown", "config": {},
                                                "rootfs": {"type": "layers", "diff_ids": []}}))
    desc = _put(files, MANIFEST["oci"], _bytes({"schemaVersion": 2, "mediaType": MANIFEST["oci"], "config": config,
                                                "layers": layers}))
    desc["platform"] = {"architecture": "unknown", "os": "unknown"}
    desc["annotations"] = {"vnd.docker.reference.type": ATTESTATION, "vnd.docker.reference.digest": digest}
    return desc


def layout(path, *, statements=(), arches=("amd64",), predicate_types=None, attest=True):
    """An index of Linux children (the amd64 one is the image under test) and, optionally, BuildKit provenance
    for it. Returns (child digest, index digest)."""
    files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
    children = [image(files, "oci", arch, [packages_layer(("widget", "1.0.0"))]) for arch in arches]
    if attest and statements:
        children.append(attestation(files, children[0]["digest"], list(statements), predicate_types=predicate_types))
    root = _put(files, INDEX["oci"], _bytes({"schemaVersion": 2, "mediaType": INDEX["oci"], "manifests": children}))
    files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [root]})
    write_layout(path, files)
    return children[0]["digest"], root["digest"]


def hexof(digest):
    return digest.split(":", 1)[1]


@unittest.skipUnless(sigstore_verify.available(), "the image-trust extra is not installed")
class TrustFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._trust = tempfile.TemporaryDirectory()
        cls.trust_dir = Path(cls._trust.name)
        cls.instance = fx.Instance(cls.trust_dir)
        cls.key_path = cls.trust_dir / "release.pub"
        cls.private_key = cls.instance.write_key(cls.key_path)

    @classmethod
    def tearDownClass(cls):
        cls._trust.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        (self.base / "cache").mkdir()
        self.archive = self.base / "index.tar"
        self.files = 0

    # Inputs ---------------------------------------------------------------------------------------------------
    def policy_doc(self, signature=True, provenance=False, **extra):
        doc = {"version": 1, "trusted_root": str(self.instance.trusted_root)}
        if signature:
            doc["signature"] = {"required": True, "signers": [{"issuer": fx.ISSUER, "identity": fx.IDENTITY}]}
        if provenance:
            doc["provenance"] = {"required": True, "signers": [{"issuer": fx.ISSUER, "identity": BUILD_IDENTITY}],
                                 "builder_ids": [BUILDER], "build_types": [BUILD_TYPE]}
        doc.update(extra)
        return doc

    def write(self, doc, name=None, folder=None):
        self.files += 1
        path = (folder or self.base) / (name or f"input-{self.files}.json")
        path.write_bytes(doc if isinstance(doc, bytes) else json.dumps(doc).encode())
        return path

    def load(self, doc):
        return image_trust.load(self.write(doc), self.repo)

    def signed(self, digest, **kwargs):
        stmt = fx.statement(hexof(digest), *fx.cosign_sign_predicate())
        return self.write(self.instance.keyless_dsse(stmt, **kwargs))

    def provenance(self, digest, builder=BUILDER, **kwargs):
        stmt = fx.statement(hexof(digest), *fx.slsa_v1(builder, BUILD_TYPE))
        kwargs.setdefault("identity", BUILD_IDENTITY)
        return self.write(self.instance.keyless_dsse(stmt, **kwargs))

    def scan(self, doc, bundles=(), archives=None, platforms=("linux/amd64",), **options):
        options.setdefault("engines", "none")
        archives = archives or [self.archive]
        result = pipeline.execute(ScanOptions(self.repo, image_archive=list(archives),
                                              image_platforms=list(platforms), cache_dir=self.base / "cache",
                                              image_trust_policy=self.load(doc),
                                              image_trust_bundles=list(bundles), **options))
        validate(result.report)
        return result

    def trust(self, result, index=0):
        return result.report["image_archives"][index]["trust"]

    def rules(self, result):
        return sorted(f["rule"] for f in result.report["findings"] if f["rule"].startswith("CRAB-IMGTRUST-"))


class SignatureTests(TrustFixture):
    def test_valid_keyless_signature_satisfies_the_policy(self):
        digest, _ = layout(self.archive)
        result = self.scan(self.policy_doc(), [self.signed(digest)])
        trust = self.trust(result)
        self.assertEqual(trust["verdict"], "satisfied")
        self.assertEqual(trust["signature"], {"required": True, "outcome": "verified"})
        self.assertEqual(trust["evidence"], [{"source": "bundle-1", "kind": "dsse", "status": "verified",
                                              "reason": None, "predicate": "cosign-sign-v1",
                                              "signer": {"policy_index": 0}, "bound": "manifest"}])
        self.assertEqual(len(trust["policy_sha256"]), 64)
        self.assertEqual(result.report["container_coverage"]["image-trust"],
                         {"status": "complete", "targets": 1, "findings": 0, "reasons": [], "unbound": 0})
        self.assertEqual(self.rules(result), [])
        self.assertEqual(result.exit_code, 0)

    def test_valid_key_signature_and_message_signature(self):
        digest, _ = layout(self.archive)
        doc = self.policy_doc(signature=False)
        doc["signature"] = {"required": True, "signers": [{"key": str(self.key_path)}]}
        fingerprint = sigstore_verify.Trust.load(None, [self.key_path.resolve()]).key_sha256(self.key_path.resolve())
        for raw in (self.instance.keyed_message(hexof(digest), self.private_key),
                    self.instance.keyed_dsse(fx.statement(hexof(digest), *fx.cosign_sign_predicate()),
                                             self.private_key)):
            with self.subTest(kind=json.loads(raw).keys()):
                result = self.scan(doc, [self.write(raw)])
                item, = self.trust(result)["evidence"]
                self.assertEqual((item["status"], item["signer"]), ("verified", {"key_sha256": fingerprint}))
                self.assertEqual(self.trust(result)["verdict"], "satisfied")
                self.assertEqual(result.exit_code, 0)

    def test_key_hint_mismatch_is_invalid(self):
        digest, _ = layout(self.archive)
        doc = self.policy_doc(signature=False)
        doc["signature"] = {"required": True, "signers": [{"key": str(self.key_path)}]}
        raw = self.instance.keyed_message(hexof(digest), self.private_key, hint="0" * 64)
        result = self.scan(doc, [self.write(raw)])
        self.assertEqual(self.trust(result)["signature"]["reason"], "signature_invalid")
        self.assertEqual(self.rules(result), ["CRAB-IMGTRUST-002"])

    def test_wrong_digest_is_unbound_and_missing(self):
        digest, _ = layout(self.archive)
        result = self.scan(self.policy_doc(), [self.signed("sha256:" + "ab" * 32)])
        trust = self.trust(result)
        self.assertEqual((trust["verdict"], trust["signature"]["reason"], trust["evidence"]),
                         ("not_satisfied", "missing", []))
        self.assertEqual(result.report["container_coverage"]["image-trust"]["unbound"], 1)
        hit, = [f for f in result.report["findings"] if f["rule"].startswith("CRAB-IMGTRUST-")]
        self.assertEqual((hit["rule"], hit["severity"], hit["cwe"], hit["category"], hit["image_digest"]),
                         ("CRAB-IMGTRUST-001", "medium", ["CWE-345"], "container", digest))
        self.assertEqual(hit["image_trust"], {"check": "signature", "outcome": "not_satisfied", "reason": "missing"})

    def test_missing_bundle_is_a_finding_not_an_error(self):
        layout(self.archive)
        result = self.scan(self.policy_doc())
        self.assertEqual(self.rules(result), ["CRAB-IMGTRUST-001"])
        self.assertFalse(result.report["errors"])
        self.assertEqual(result.exit_code, 1)

    def test_untrusted_signers(self):
        digest, _ = layout(self.archive)
        cases = {"identity": (dict(identity="https://github.com/evil/app/.github/workflows/x.yml@refs/heads/main"),
                              "signer_not_allowed"),
                 "issuer": (dict(issuer="https://accounts.google.com"), "signer_not_allowed"),
                 "ca": (dict(rogue=True), "verification_failed")}
        for name, (kwargs, reason) in cases.items():
            with self.subTest(name):
                result = self.scan(self.policy_doc(), [self.signed(digest, **kwargs)])
                item, = self.trust(result)["evidence"]
                self.assertEqual((item["status"], item["reason"], item["signer"]), ("invalid", reason, None))
                self.assertEqual(self.rules(result), ["CRAB-IMGTRUST-002"])
                hit = next(f for f in result.report["findings"] if f["rule"] == "CRAB-IMGTRUST-002")
                self.assertEqual((hit["severity"], hit["cwe"]), ("high", ["CWE-347"]))

    def test_tampering_is_invalid(self):
        digest, _ = layout(self.archive)
        stmt = fx.statement(hexof(digest), *fx.cosign_sign_predicate())
        raw = self.instance.keyless_dsse(stmt)
        donor = self.instance.keyless_dsse(stmt)

        def predicate(document):
            import base64
            payload = json.loads(base64.b64decode(document["dsseEnvelope"]["payload"]))
            payload["predicate"] = {"tampered": True}
            document["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
        variants = {"payload": fx.edit(raw, predicate), "signature": fx.tamper_signature(raw),
                    "certificate": fx.swap_certificate(raw, donor), "log body": fx.transplant_tlog(raw, donor),
                    "inclusion proof": fx.tamper_inclusion_proof(raw), "checkpoint": fx.tamper_checkpoint(raw),
                    "set": fx.tamper_set(raw), "tlog body": fx.tamper_tlog_body(raw)}
        for name, tampered in variants.items():
            with self.subTest(name):
                result = self.scan(self.policy_doc(), [self.write(tampered)])
                item, = self.trust(result)["evidence"]
                self.assertEqual(item["status"], "invalid")
                self.assertEqual(self.rules(result), ["CRAB-IMGTRUST-002"])
                self.assertEqual(result.exit_code, 1)

    def test_missing_trust_data_is_undetermined(self):
        digest, _ = layout(self.archive)
        no_root = self.policy_doc()
        del no_root["trusted_root"]
        log_absent = self.policy_doc(trusted_root=str(self.instance.write_trusted_root(
            self.trust_dir / "no-log.json", tlog=False)))
        for doc, reason in ((no_root, "trusted_root_missing"), (log_absent, "trust_material_missing")):
            with self.subTest(reason):
                result = self.scan(doc, [self.signed(digest)])
                trust = self.trust(result)
                self.assertEqual((trust["verdict"], trust["signature"]),
                                 ("undetermined", {"required": True, "outcome": "undetermined", "reason": reason}))
                self.assertIn({"producer": "crab", "reason": "image_trust_undetermined." + reason},
                              result.report["errors"])
                self.assertEqual(result.report["container_coverage"]["image-trust"]["status"], "partial")
                self.assertEqual(self.rules(result), [])
                self.assertEqual(result.exit_code, 2)

    def test_unattributable_and_unsupported_bundles(self):
        digest, _ = layout(self.archive)
        legacy = self.write(self.instance.keyless_dsse(fx.statement(hexof(digest), *fx.cosign_sign_predicate()),
                                                       version="0.1"))
        result = self.scan(self.policy_doc(), [legacy])
        self.assertIn({"producer": "crab", "reason": "image_trust_undetermined.bundle_version_unsupported"},
                      result.report["errors"])
        self.assertEqual(result.report["container_coverage"]["image-trust"]["unbound"], 1)
        self.assertEqual(result.exit_code, 2)
        other = self.write(self.instance.keyless_dsse(fx.statement(hexof(digest), "https://example.invalid/sbom")))
        result = self.scan(self.policy_doc(), [other])
        self.assertEqual((self.trust(result)["evidence"], self.rules(result)), ([], ["CRAB-IMGTRUST-001"]))
        self.assertEqual(result.report["container_coverage"]["image-trust"]["unbound"], 1)
        self.assertFalse(result.report["errors"])

    def test_not_required_checks_are_recorded_not_enforced(self):
        layout(self.archive)
        doc = self.policy_doc()
        doc["signature"]["required"] = False
        result = self.scan(doc)
        trust = self.trust(result)
        self.assertEqual((trust["verdict"], trust["signature"]["outcome"]), ("satisfied", "not_satisfied"))
        self.assertEqual((self.rules(result), result.exit_code), ([], 0))


class ProvenanceTests(TrustFixture):
    def statement(self, digest, builder=BUILDER, slsa=None):
        return fx.statement(hexof(digest), *(slsa or fx.slsa_v1)(builder, BUILD_TYPE))

    def test_valid_signed_provenance(self):
        digest, _ = layout(self.archive)
        for slsa in (fx.slsa_v1, fx.slsa_v02):
            with self.subTest(slsa.__name__):
                raw = self.instance.keyless_dsse(self.statement(digest, slsa=slsa), identity=BUILD_IDENTITY)
                result = self.scan(self.policy_doc(signature=False, provenance=True), [self.write(raw)])
                item, = self.trust(result)["evidence"]
                self.assertEqual((item["status"], item["subject"], item["builder"], item["signer"]),
                                 ("verified", "matched", "allowed", {"policy_index": 0}))
                self.assertEqual(self.trust(result)["verdict"], "satisfied")
                self.assertEqual(result.exit_code, 0)

    def test_unsigned_buildkit_provenance_is_not_satisfied_with_axes(self):
        layout(self.archive, statements=[self.statement(self.child_digest())])
        result = self.scan(self.policy_doc(signature=False, provenance=True))
        trust = self.trust(result)
        self.assertEqual(trust["provenance"], {"required": True, "outcome": "not_satisfied", "reason": "unsigned_only"})
        self.assertEqual(trust["evidence"], [{"source": "archive", "kind": "statement", "status": "unsigned",
                                              "reason": None, "predicate": "slsa-v1", "signer": None,
                                              "bound": "manifest", "subject": "matched", "builder": "allowed"}])
        self.assertEqual(self.rules(result), ["CRAB-IMGTRUST-003"])
        self.assertEqual(result.exit_code, 1)

    def test_attestation_subject_mismatch_and_unreadable(self):
        other = "sha256:" + "cd" * 32
        layout(self.archive, statements=[self.statement(other)])
        item, = self.trust(self.scan(self.policy_doc(signature=False, provenance=True)))["evidence"]
        self.assertEqual((item["status"], item["subject"]), ("unsigned", "mismatch"))
        layout(self.archive, statements=[b'{"_type": 1, "_type": 2}'], predicate_types=["https://slsa.dev/provenance/v1"])
        result = self.scan(self.policy_doc(signature=False, provenance=True))
        self.assertEqual(self.trust(result)["provenance"]["reason"], "attestation_unreadable")
        self.assertEqual(result.exit_code, 2)

    def test_denied_builder_on_a_valid_signed_statement(self):
        digest, _ = layout(self.archive)
        bundle = self.provenance(digest, builder="https://builder.invalid/" + CANARY)
        result = self.scan(self.policy_doc(signature=False, provenance=True), [bundle])
        item, = self.trust(result)["evidence"]
        self.assertEqual((item["status"], item["reason"], item["builder"], item["subject"]),
                         ("invalid", "builder_denied", "denied", "matched"))
        self.assertEqual(self.rules(result), ["CRAB-IMGTRUST-004"])

    def test_unconstrained_builder(self):
        digest, _ = layout(self.archive)
        doc = self.policy_doc(signature=False, provenance=True)
        del doc["provenance"]["builder_ids"], doc["provenance"]["build_types"]
        result = self.scan(doc, [self.provenance(digest, builder="https://other.invalid/builder")])
        item, = self.trust(result)["evidence"]
        self.assertEqual((item["status"], item["builder"]), ("verified", "unconstrained"))

    def test_attestation_limits(self):
        digest = self.child_digest()
        statements = [self.statement(digest) for _ in range(9)]
        layout(self.archive, statements=statements)
        result = self.scan(self.policy_doc(signature=False, provenance=True))
        self.assertEqual(len(self.trust(result)["evidence"]), 8)
        self.assertEqual(self.trust(result)["provenance"]["reason"], "attestation_limit")
        self.assertIn({"producer": "crab", "reason": "image_trust_undetermined.attestation_limit"},
                      result.report["errors"])
        # A verified bundle still satisfies the check: the cut statements could only have been unsigned.
        result = self.scan(self.policy_doc(signature=False, provenance=True), [self.provenance(digest)])
        self.assertEqual(self.trust(result)["provenance"]["outcome"], "verified")
        with mock.patch.object(image_config, "_MAX_STATEMENT", 64):
            layout(self.archive, statements=[self.statement(digest)])
            self.assertEqual(self.trust(self.scan(self.policy_doc(signature=False, provenance=True)))
                             ["provenance"]["reason"], "attestation_limit")

    def child_digest(self):
        return layout(self.base / "probe.tar")[0]


class BindingTests(TrustFixture):
    def test_index_signature_needs_accept_index_and_never_binds_provenance(self):
        digest, index = layout(self.archive, arches=("amd64", "arm64"))
        bundles = [self.signed(index), self.provenance(index)]
        result = self.scan(self.policy_doc(provenance=True), bundles)
        trust = self.trust(result)
        self.assertEqual((trust["signature"]["reason"], trust["provenance"]["reason"]), ("missing", "missing"))
        self.assertEqual(result.report["container_coverage"]["image-trust"]["unbound"], 2)
        doc = self.policy_doc(provenance=True)
        doc["signature"]["accept_index"] = True
        result = self.scan(doc, bundles)
        trust = self.trust(result)
        self.assertEqual(trust["signature"]["outcome"], "verified")
        self.assertEqual(trust["evidence"][0]["bound"], "index")
        self.assertEqual(trust["provenance"]["reason"], "missing")
        self.assertEqual(result.report["container_coverage"]["image-trust"]["unbound"], 1)

    def test_same_child_in_two_parents_in_both_orders(self):
        first, second = self.base / "a.tar", self.base / "b.tar"
        digest, index_a = layout(first, statements=[fx.statement(
            hexof(layout(self.base / "probe.tar")[0]), *fx.slsa_v1(BUILDER, BUILD_TYPE))])
        same, index_b = layout(second, arches=("amd64", "arm64"))
        self.assertEqual(digest, same)
        doc = self.policy_doc(provenance=True)
        doc["signature"]["accept_index"] = True
        doc["provenance"]["required"] = False
        rows = []
        for archives in ([first, second], [second, first]):
            with self.subTest(order=[p.name for p in archives]):
                result = self.scan(doc, [self.signed(index_b)], archives=archives)
                trust, = [row["trust"] for row in result.report["image_archives"] if row["image_digest"] == digest]
                self.assertEqual(trust["signature"]["outcome"], "verified")
                self.assertEqual([item["source"] for item in trust["evidence"]], ["bundle-1", "archive"])
                rows.append(trust)
        self.assertEqual(rows[0], rows[1])

    def test_single_image_root_attestation(self):
        files = {"oci-layout": _bytes({"imageLayoutVersion": "1.0.0"})}
        child = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))])
        stmt = fx.statement(hexof(child["digest"]), *fx.slsa_v02(BUILDER, BUILD_TYPE))
        files["index.json"] = _bytes({"schemaVersion": 2, "manifests": [child, attestation(files, child["digest"], [stmt])]})
        write_layout(self.archive, files)
        result = self.scan(self.policy_doc(signature=False, provenance=True), platforms=(),
                           image_select=child["digest"])
        item, = self.trust(result)["evidence"]
        self.assertEqual((item["predicate"], item["status"]), ("slsa-v0.2", "unsigned"))

    def test_docker_save_is_undetermined(self):
        files = {"oci-layout": b""}
        child = image(files, "oci", "amd64", [packages_layer(("widget", "1.0.0"))])
        manifest = json.loads(files["blobs/sha256/" + hexof(child["digest"])])
        config = hexof(manifest["config"]["digest"])
        layer = hexof(manifest["layers"][0]["digest"])
        _tar(self.archive, [("manifest.json", _bytes([{"Config": config + ".json", "RepoTags": [],
                                                      "Layers": [layer + "/layer.tar"]}])),
                            (config + ".json", files["blobs/sha256/" + config]),
                            (layer + "/layer.tar", files["blobs/sha256/" + layer])])
        result = self.scan(self.policy_doc(), [self.signed(child["digest"])], platforms=())
        trust = self.trust(result)
        self.assertEqual((trust["verdict"], trust["signature"]["reason"], trust["evidence"]),
                         ("undetermined", "manifest_digest_unavailable", []))
        self.assertIn({"producer": "crab", "reason": "image_trust_undetermined.manifest_digest_unavailable"},
                      result.report["errors"])
        self.assertEqual(result.exit_code, 2)


class PolicyTests(TrustFixture):
    def test_policy_and_bundle_inputs(self):
        cases = {"inside": lambda: self.write(self.policy_doc(), folder=self.repo),
                 "duplicate key": lambda: self.write(b'{"version": 1, "version": 1, "signature": {}}'),
                 "unknown key": lambda: self.write(self.policy_doc(extra=1)),
                 "large": lambda: self.write(json.dumps(self.policy_doc()).encode() + b" " * 65536),
                 "relative key": lambda: self.write(self.policy_doc(signature=False) | {
                     "signature": {"required": True, "signers": [{"key": "release.pub"}]}}),
                 "no check": lambda: self.write({"version": 1}),
                 "nan": lambda: self.write(b'{"version": NaN, "signature": {}}')}
        for name, make in cases.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, "^invalid image trust policy"):
                image_trust.load(make(), self.repo)
        with self.assertRaisesRegex(ValueError, "^invalid image trust material"):
            self.load(self.policy_doc(trusted_root=str(self.trust_dir / "absent.json")))
        bundle = self.write(b"{}")
        with self.assertRaisesRegex(ValueError, "at most 32"):
            image_trust.read_bundles([bundle] * 33)
        for path in (self.write(b" " * (1024 * 1024 + 1)), self.base / "absent.json", self.base):
            with self.subTest(path=path.name), self.assertRaisesRegex(ValueError, "^--image-trust-bundle expects"):
                image_trust.read_bundles([path])

    def test_policy_schema_matches_the_loader(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema is not installed")
        schema = json.loads((ROOT / "crab_risk_scan/schemas/image-trust-policy-v1.schema.json").read_text("utf-8"))
        check = jsonschema.Draft202012Validator(schema)
        doc = self.policy_doc(provenance=True)
        doc["signature"]["signers"].append({"key": str(self.key_path)})
        check.validate(doc)
        self.load(doc)
        for bad in ({"version": 1}, self.policy_doc(extra=1), self.policy_doc() | {"version": 2}):
            self.assertFalse(check.is_valid(bad))
            with self.assertRaises(ValueError):
                self.load(bad)

    def test_option_validation(self):
        parser = argparse.ArgumentParser()
        pipeline.add_scan_arguments(parser)
        policy_path = self.write(self.policy_doc())
        layout(self.archive)

        def options(*extra):
            return pipeline.options_from_args(parser.parse_args([str(self.repo), *map(str, extra)]))
        with self.assertRaisesRegex(ValueError, "requires at least one local image archive"):
            options("--image-trust-policy", policy_path)
        with self.assertRaisesRegex(ValueError, "--image-trust-bundle requires --image-trust-policy"):
            options("--image-archive", self.archive, "--image-trust-bundle", policy_path)
        with mock.patch.object(sigstore_verify, "available", return_value=False), \
                self.assertRaisesRegex(ValueError, "^--image-trust-policy requires the image-trust extra$"):
            options("--image-archive", self.archive, "--image-trust-policy", policy_path)
        loaded = options("--image-archive", self.archive, "--image-trust-policy", policy_path,
                         "--image-trust-bundle", policy_path)
        self.assertIsInstance(loaded.image_trust_policy, image_trust.Policy)
        self.assertEqual(loaded.image_trust_bundles, [policy_path])
        with self.assertRaisesRegex(ValueError, "requires at least one local image archive"):
            pipeline.execute(ScanOptions(self.repo, image_trust_policy=loaded.image_trust_policy))
        with self.assertRaisesRegex(ValueError, "--image-trust-bundle requires"):
            pipeline.execute(ScanOptions(self.repo, image_archive=[self.archive], image_trust_bundles=[policy_path]))

    def test_gate_is_independent_of_fail_on_exceptions_and_disabled_rules(self):
        digest, _ = layout(self.archive)
        gate = self.write({"version": 1, "fail_on": "none", "gates": {"image_trust": True},
                           "rules": {"disabled": ["crab/CRAB-IMGTRUST-001"]}})
        result = self.scan(self.policy_doc(), policy=gate)
        self.assertEqual(self.rules(result), [])
        self.assertEqual(result.report["policy"]["violations"], [{"gate": "image_trust", "count": 1}])
        self.assertEqual(result.exit_code, 1)
        fingerprint = next(f["fingerprint"] for f in self.scan(self.policy_doc()).report["findings"]
                           if f["rule"] == "CRAB-IMGTRUST-001")
        exceptions = self.write({"version": 2, "exceptions": [{"fingerprint": fingerprint, "status": "accepted",
                                                               "reason": "reviewed", "reviewer": "ops",
                                                               "expires": "2099-01-01"}]})
        gated = self.write({"version": 1, "gates": {"image_trust": True}})
        result = self.scan(self.policy_doc(), policy=gated, exceptions=exceptions)
        self.assertTrue(all(f["suppressed"] for f in result.report["findings"] if f["rule"].startswith("CRAB-IMGTRUST")))
        self.assertEqual(result.report["policy"]["violations"], [{"gate": "image_trust", "count": 1}])
        result = self.scan(self.policy_doc(), [self.signed(digest)], policy=gated)
        self.assertEqual((result.report["policy"]["violations"], result.exit_code), ([], 0))
        # Without trust coverage the gate cannot pass.
        report = pipeline.execute(ScanOptions(self.repo, image_archive=[self.archive], engines="none",
                                              image_platforms=["linux/amd64"], cache_dir=self.base / "cache",
                                              policy=gated)).report
        self.assertIn({"reason": "image_trust_coverage_missing"}, validate(report)["errors"])
        again = policy.reevaluate(report, policy=gated)
        self.assertEqual(again["errors"].count({"reason": "image_trust_coverage_missing"}), 1)

    def test_default_output_unchanged(self):
        layout(self.archive, statements=[fx.statement("ab" * 32, *fx.slsa_v1(BUILDER, BUILD_TYPE))])
        with mock.patch.object(image_config, "_attestations", side_effect=AssertionError("attestations read")):
            report = pipeline.execute(ScanOptions(self.repo, image_archive=[self.archive], engines="none",
                                                  image_platforms=["linux/amd64"],
                                                  cache_dir=self.base / "cache")).report
        validate(report)
        self.assertNotIn("image-trust", report["container_coverage"])
        self.assertTrue(all("trust" not in row for row in report["image_archives"]))
        self.assertNotIn("image_trust", json.dumps(report))

    def test_network_is_never_used(self):
        digest, _ = layout(self.archive, statements=[fx.statement("ab" * 32, *fx.slsa_v1(BUILDER, BUILD_TYPE))])
        empty = self.base / "home"
        empty.mkdir()
        denied = AssertionError("network access")
        environ = {"HOME": str(empty), "USERPROFILE": str(empty), "XDG_CACHE_HOME": str(empty),
                   "XDG_DATA_HOME": str(empty), "LOCALAPPDATA": str(empty), "APPDATA": str(empty)}
        with mock.patch.dict(os.environ, environ), \
                mock.patch.object(socket.socket, "connect", side_effect=denied), \
                mock.patch.object(socket, "create_connection", side_effect=denied), \
                mock.patch.object(socket, "getaddrinfo", side_effect=denied):
            result = self.scan(self.policy_doc(provenance=True), [self.signed(digest), self.provenance(digest)])
        self.assertEqual(self.trust(result)["verdict"], "satisfied")


class CommandLineTests(TrustFixture):
    """`scan` and `ci` as subprocesses: exit codes, schema and that no identity or builder text leaks."""

    def run_cli(self, *args, env=None):
        environ = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "RUNNER_"))}
        environ.update(env or {})
        return subprocess.run([sys.executable, "-m", "crab_risk_scan", *map(str, args)], capture_output=True,
                              text=True, cwd=ROOT, env=environ)

    def canary_policy(self):
        identity = f"https://github.com/acme/{CANARY}/.github/workflows/release.yml@refs/heads/main"
        doc = self.policy_doc(provenance=True)
        doc["signature"]["signers"] = [{"issuer": fx.ISSUER, "identity": identity}]
        doc["provenance"]["builder_ids"] = [f"https://builder.invalid/{CANARY}/allowed"]
        # Outside the CI workspace (self.base), like an operator's mounted policy.
        return identity, self.write(doc, name=f"policy-{self.id().rsplit('.', 1)[1]}.json", folder=self.trust_dir)

    def test_scan_and_ci_end_to_end_without_leaks(self):
        digest, _ = layout(self.archive)
        identity, policy_path = self.canary_policy()
        signature = self.signed(digest, identity=identity)
        provenance = self.provenance(digest, builder=f"https://builder.invalid/{CANARY}/denied")
        out = self.base / "out"
        scan = self.run_cli("scan", self.repo, "--engines", "none", "--image-archive", self.archive,
                            "--image-platform", "linux/amd64", "--image-trust-policy", policy_path,
                            "--image-trust-bundle", signature, "--image-trust-bundle", provenance,
                            "--cache-dir", self.base / "cache", "--output-dir", out)
        self.assertEqual(scan.returncode, 1, scan.stderr)
        report = validate(json.loads((out / "report.json").read_text(encoding="utf-8")))
        trust = report["image_archives"][0]["trust"]
        self.assertEqual((trust["signature"]["outcome"], trust["provenance"]["reason"]),
                         ("verified", "builder_denied"))
        self.assertEqual(sorted(f["rule"] for f in report["findings"]), ["CRAB-IMGTRUST-004"])
        workspace = self.base
        results = self.base / "results"
        ci = self.run_cli("ci", self.repo, "--engines", "none", "--image-archive", self.archive,
                          "--image-platform", "linux/amd64", "--image-trust-policy", policy_path,
                          "--image-trust-bundle", signature, "--image-trust-bundle", provenance,
                          "--cache-dir", self.base / "cache", "--output-dir", results,
                          env={"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(workspace),
                               "GITHUB_SHA": "abc1234", "GITHUB_REPOSITORY": "acme/app",
                               "GITHUB_SERVER_URL": "https://github.com"})
        self.assertEqual(ci.returncode, 1, ci.stderr)
        self.assertIn("Image trust: not_satisfied; signature verified, provenance not_satisfied (builder_denied)",
                      ci.stdout)
        outputs = [scan.stdout, scan.stderr, ci.stdout, ci.stderr]
        outputs += [path.read_text(encoding="utf-8", errors="replace") for folder in (out, results)
                    for path in folder.iterdir()]
        for text in outputs:
            for secret in (CANARY, fx.ISSUER, "workflows/", BUILD_TYPE, "builder.invalid"):
                self.assertNotIn(secret, text)
        sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
        self.assertEqual([r["ruleId"] for r in sarif["runs"][0]["results"]], ["crab/CRAB-IMGTRUST-004"])

    def test_policy_errors_exit_2(self):
        layout(self.archive)
        absent = self.write(self.policy_doc(trusted_root=str(self.trust_dir / "absent.json")))
        inside = self.write(self.policy_doc(), folder=self.repo)
        for path, message in ((absent, "invalid image trust material"), (inside, "invalid image trust policy")):
            run = self.run_cli("scan", self.repo, "--engines", "none", "--image-archive", self.archive,
                               "--image-trust-policy", path)
            self.assertEqual(run.returncode, 2)
            self.assertIn(message, run.stderr)
        # In CI the whole workspace is untrusted, not only the scanned directory.
        workspace_policy = self.write(self.policy_doc(), folder=self.base)
        run = self.run_cli("ci", self.repo, "--engines", "none", "--image-archive", self.archive,
                           "--image-trust-policy", workspace_policy, "--output-dir", self.base / "results",
                           env={"GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": str(self.base)})
        self.assertEqual(run.returncode, 2)
        self.assertIn("invalid image trust policy", run.stderr)


if __name__ == "__main__":
    unittest.main()

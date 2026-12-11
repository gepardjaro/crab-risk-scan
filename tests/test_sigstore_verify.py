import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crab_risk_scan import sigstore_verify as sv
from crab_risk_scan.sigstore_verify import IdentitySigner, KeySigner, Trust, TrustError, verify

if sv.available():
    import sigstore_fixtures as fx

DIGEST = "ab" * 32
OTHER = "https://github.com/acme/app/.github/workflows/other.yml@refs/heads/main"
ROOT = Path(__file__).resolve().parents[1]


class Offline(unittest.TestCase):
    """Every test runs with outbound connections and name resolution failing and empty home/cache folders; any
    attempt is recorded, because `verify` turns exceptions into results and would otherwise hide it."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls._tmp.name)
        cls.instance = fx.Instance(cls.folder / "sigstore")
        cls.p256 = cls.instance.write_key(cls.folder / "release.pub")
        cls.p384 = cls.instance.write_key(cls.folder / "p384.pub", "P-384")
        cls.trust = Trust.load(cls.instance.trusted_root, [cls.folder / "release.pub", cls.folder / "p384.pub"])

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        self.attempts = []

        def deny(name):
            def blocked(*args, **kwargs):
                self.attempts.append(name)
                raise OSError("network denied in tests")
            return blocked

        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        empty = {name: home.name for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CACHE_HOME",
                                             "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME")}
        for patcher in (patch.object(socket.socket, "connect", deny("connect")),
                        patch.object(socket, "create_connection", deny("create_connection")),
                        patch.object(socket, "getaddrinfo", deny("getaddrinfo")),
                        patch.dict(os.environ, empty)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(lambda: self.assertEqual(self.attempts, []))
        self.addCleanup(lambda: self.assertEqual(os.listdir(home.name), []))

    def check(self, raw, status, reason=None, trust=None):
        result = verify(raw, trust or self.trust)
        self.assertEqual((result.status, result.reason), (status, reason))
        return result

    def dsse(self, predicate=None, **options):
        return self.instance.keyless_dsse(fx.statement(DIGEST, *(predicate or fx.cosign_sign_predicate())), **options)


@unittest.skipUnless(sv.available(), "image-trust extra not installed")
class KeylessTests(Offline):
    def test_dsse_predicates_verify_with_claims(self):
        cases = [(fx.cosign_sign_predicate(), "v1", "cosign-sign-v1"),
                 (fx.slsa_v1("https://builder.invalid/b", "https://build.invalid/t"), "v1", "slsa-v1"),
                 (fx.slsa_v02("https://builder.invalid/b", "https://build.invalid/t"), "v0.1", "slsa-v0.2")]
        for predicate, version, token in cases:
            with self.subTest(token):
                statement = fx.statement(DIGEST, *predicate, version=version)
                result = self.check(self.instance.keyless_dsse(statement), "verified")
                self.assertEqual((result.kind, result.material, result.predicate, result.key_sha256),
                                 ("dsse", "certificate", token, None))
                self.assertEqual(result.subjects, ("sha256:" + DIGEST,))
                self.assertEqual(result.statement, statement)

    def test_bundle_media_types(self):
        for version in ("0.2", "0.3", "0.3-legacy"):
            with self.subTest(version):
                self.check(self.dsse(version=version), "verified")

    def test_message_signature(self):
        result = self.check(self.instance.keyless_message("cd" * 32), "verified")
        self.assertEqual((result.kind, result.predicate, result.subjects, result.statement),
                         ("message", "message-signature", ("sha256:" + "cd" * 32,), None))
        self.assertEqual(result.matches([IdentitySigner(4, fx.ISSUER, fx.IDENTITY)]), 4)

    def test_signer_identity_and_issuer_must_both_match_the_verified_leaf(self):
        result = self.check(self.dsse(), "verified")
        self.assertIsNone(result.matches([IdentitySigner(0, fx.ISSUER, OTHER)]))
        self.assertIsNone(result.matches([IdentitySigner(0, "https://issuer.invalid", fx.IDENTITY)]))
        self.assertIsNone(result.matches([IdentitySigner(0, fx.ISSUER, fx.IDENTITY.upper())]))
        self.assertIsNone(result.matches([KeySigner(0, self.trust.key_sha256(self.folder / "release.pub"))]))
        signers = [IdentitySigner(0, fx.ISSUER, OTHER), IdentitySigner(1, fx.ISSUER, fx.IDENTITY),
                   IdentitySigner(2, fx.ISSUER, fx.IDENTITY)]
        self.assertEqual(result.matches(signers), 1)
        email = self.check(self.dsse(identity="release@acme.invalid", issuer="https://accounts.invalid"), "verified")
        self.assertEqual(email.matches([IdentitySigner(7, "https://accounts.invalid", "release@acme.invalid")]), 7)
        with self.assertRaises(ValueError):
            IdentitySigner(0, "", fx.IDENTITY)

    def test_leaf_from_a_ca_absent_from_the_trusted_root_is_invalid(self):
        result = self.check(self.dsse(rogue=True), "invalid", "verification_failed")
        self.assertIsNone(result.matches([IdentitySigner(0, fx.ISSUER, fx.IDENTITY)]))
        self.check(self.dsse(), "invalid", "verification_failed",
                   Trust.load(self.instance.write_trusted_root(self.folder / "rogue-ca.json", ca=False), []))

    def test_tampering_is_invalid(self):
        dsse, message = self.dsse(), self.instance.keyless_message("cd" * 32)
        cases = {
            "payload": fx.tamper_payload(dsse),
            "dsse signature": fx.tamper_signature(dsse),
            "message signature": fx.tamper_signature(message),
            "certificate swap": fx.swap_certificate(dsse, self.dsse()),
            "dsse log entry of another signing act": fx.transplant_tlog(dsse, self.dsse()),
            "hashedrekord entry of another signing act": fx.transplant_tlog(
                message, self.instance.keyless_message("cd" * 32)),
            "log body": fx.tamper_tlog_body(dsse),
            "inclusion proof": fx.tamper_inclusion_proof(dsse),
            "checkpoint signature": fx.tamper_checkpoint(message),
            "signed entry timestamp": fx.tamper_set(dsse),
        }
        for name, raw in cases.items():
            with self.subTest(name):
                result = self.check(raw, "invalid", "verification_failed")
                self.assertIsNone(result.matches([IdentitySigner(0, fx.ISSUER, fx.IDENTITY)]))

    def test_each_tampering_reaches_its_own_check(self):
        """Guards the fixtures: each tampered bundle fails at the step it targets, not at an earlier one."""
        from sigstore.hashes import Hashed
        from sigstore.models import Bundle
        from sigstore_models.common.v1 import HashAlgorithm

        def error(raw):
            bundle = Bundle.from_json(raw)
            try:
                if bundle._dsse_envelope:
                    self.trust.verifier().verify_dsse(bundle, sv._CryptoOnly())
                else:
                    self.trust.verifier().verify_artifact(
                        Hashed(algorithm=HashAlgorithm.SHA2_256, digest=bytes.fromhex("cd" * 32)), bundle,
                        sv._CryptoOnly())
            except Exception as exc:
                return str(exc)
            return None

        dsse, message = self.dsse(), self.instance.keyless_message("cd" * 32)
        self.assertIsNone(error(dsse))
        self.assertIsNone(error(message))
        cases = [(fx.tamper_payload(dsse), "DSSE: invalid signature"),
                 (fx.tamper_signature(message), "Signature is invalid for input"),
                 (fx.swap_certificate(dsse, self.dsse()), "DSSE: invalid signature"),
                 (fx.transplant_tlog(dsse, self.dsse()), "log entry signatures do not match bundle"),
                 (fx.transplant_tlog(message, self.instance.keyless_message("cd" * 32)),
                  "transparency log entry is inconsistent"),
                 (fx.tamper_inclusion_proof(dsse), "inclusion proof contains invalid root hash"),
                 (fx.tamper_checkpoint(dsse), "checkpoint: invalid signature"),
                 (fx.tamper_set(dsse), "SET: invalid inclusion promise"),
                 (self.dsse(rogue=True), "failed to build timestamp certificate chain")]
        for raw, expected in cases:
            with self.subTest(expected):
                self.assertIn(expected, error(raw) or "")

    def test_missing_trust_material_is_unverifiable(self):
        dsse = self.dsse()
        self.check(dsse, "unverifiable", "trusted_root_missing", Trust.load(None, [self.folder / "release.pub"]))
        for name, part in (("log", {"tlog": False}), ("ct", {"ctlog": False})):
            with self.subTest(name):
                path = self.instance.write_trusted_root(self.folder / f"without-{name}.json", **part)
                self.check(dsse, "unverifiable", "trust_material_missing", Trust.load(path, []))
        for field in ("tlogs", "certificateAuthorities"):
            with self.subTest(field):
                document = json.loads(self.instance.trusted_root.read_text(encoding="utf-8"))
                document[field] = []
                path = self.folder / f"empty-{field}.json"
                path.write_text(json.dumps(document), encoding="utf-8")
                self.check(dsse, "unverifiable", "trust_material_missing", Trust.load(path, []))
        timestamped = fx.edit(dsse, lambda d: d["verificationMaterial"].update(
            timestampVerificationData={"rfc3161Timestamps": [{"signedTimestamp": "MAA="}]}))
        self.check(timestamped, "unverifiable", "trust_material_missing")

    def test_log_entry_kinds(self):
        def kind(value):
            return lambda d: d["verificationMaterial"]["tlogEntries"][0]["kindVersion"].update(kind=value)
        self.check(fx.edit(self.dsse(), kind("intoto")), "unverifiable", "tlog_kind_unsupported")
        self.check(fx.edit(self.dsse(), lambda d: d["verificationMaterial"]["tlogEntries"][0]["kindVersion"].update(
            version="0.0.9")), "unverifiable", "tlog_kind_unsupported")
        self.check(fx.edit(self.dsse(), lambda d: d["verificationMaterial"].update(tlogEntries=[])),
                   "invalid", "bundle_invalid")

    def test_unsupported_predicate_keeps_cryptographic_status(self):
        predicate = ("https://example.invalid/custom/v1", {"note": "x"})
        result = self.check(self.dsse(predicate), "verified")
        self.assertIsNone(result.predicate)
        self.assertEqual(result.subjects, ("sha256:" + DIGEST,))
        tampered = self.check(fx.tamper_payload(self.dsse(predicate)), "invalid", "verification_failed")
        self.assertIsNone(tampered.predicate)

    def test_payload_type_and_statement(self):
        self.check(self.dsse(payload_type="application/json"), "unverifiable", "payload_type_unsupported")
        bad = [{"_type": "https://in-toto.io/Statement/v2"},
               {"subject": []},
               {"subject": [{"digest": {"sha256": DIGEST.upper()}}]},
               {"subject": [{"name": "x"}]},
               {"predicateType": 1},
               {"predicate": []}]
        for change in bad:
            with self.subTest(change):
                statement = fx.statement(DIGEST, *fx.cosign_sign_predicate()) | change
                self.check(self.instance.keyless_dsse(statement), "invalid", "statement_invalid")
        statement = fx.statement(DIGEST, *fx.cosign_sign_predicate())
        statement["subject"].append({"name": "other", "digest": {"sha512": "00" * 64}})
        self.assertEqual(self.check(self.instance.keyless_dsse(statement), "verified").subjects, ("sha256:" + DIGEST,))

        def duplicate(document):
            payload = base64.b64decode(document["dsseEnvelope"]["payload"])
            document["dsseEnvelope"]["payload"] = base64.b64encode(b'{"_type": "x", ' + payload[1:]).decode()
        self.check(fx.edit(self.dsse(), duplicate), "invalid", "statement_invalid")


@unittest.skipUnless(sv.available(), "image-trust extra not installed")
class KeyTests(Offline):
    def test_key_bundles_verify_with_and_without_hint(self):
        fingerprint = self.trust.key_sha256(self.folder / "release.pub")
        statement = fx.statement(DIGEST, *fx.slsa_v1("https://builder.invalid/b", "https://build.invalid/t"))
        for hint in (True, False, fingerprint):
            with self.subTest(hint=hint):
                result = self.check(self.instance.keyed_dsse(statement, self.p256, hint=hint), "verified")
                self.assertEqual((result.material, result.kind, result.predicate, result.key_sha256),
                                 ("key", "dsse", "slsa-v1", fingerprint))
                self.assertEqual(result.matches([IdentitySigner(0, fx.ISSUER, fx.IDENTITY), KeySigner(1, fingerprint)]),
                                 1)
                self.assertIsNone(result.matches([KeySigner(0, "00" * 32)]))
        p384 = self.check(self.instance.keyed_dsse(statement, self.p384), "verified")
        self.assertEqual(p384.key_sha256, self.trust.key_sha256(self.folder / "p384.pub"))
        message = self.check(self.instance.keyed_message("cd" * 32, self.p256), "verified")
        self.assertEqual((message.kind, message.subjects), ("message", ("sha256:" + "cd" * 32,)))

    def test_fingerprint_is_sha256_of_der_spki(self):
        from cryptography.hazmat.primitives import serialization
        spki = self.p256.public_key().public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(self.trust.key_sha256(str(self.folder / "release.pub")), hashlib.sha256(spki).hexdigest())

    def test_hint_selects_keys_and_never_overrides_signature(self):
        statement = fx.statement(DIGEST, *fx.cosign_sign_predicate())
        other_hint = base64.b64encode(bytes.fromhex(self.trust.key_sha256(self.folder / "p384.pub"))).decode()
        self.check(self.instance.keyed_dsse(statement, self.p256, hint=other_hint), "invalid", "signature_invalid")
        self.check(self.instance.keyed_dsse(statement, self.p256, hint="unknown"), "invalid", "signature_invalid")
        stranger = self.instance.write_key(self.folder / "stranger.pub")
        self.check(self.instance.keyed_dsse(statement, stranger), "invalid", "signature_invalid")
        self.check(fx.tamper_signature(self.instance.keyed_dsse(statement, self.p256)), "invalid", "signature_invalid")
        self.check(fx.tamper_payload(self.instance.keyed_dsse(statement, self.p256)), "invalid", "signature_invalid")
        self.check(self.instance.keyed_dsse(statement, self.p256), "invalid", "signature_invalid", Trust.load(None, []))

    def test_log_entries_of_key_bundles_are_not_needed(self):
        keyed = self.instance.keyed_dsse(fx.statement(DIGEST, *fx.cosign_sign_predicate()), self.p256)
        self.check(keyed, "verified", trust=Trust.load(None, [self.folder / "release.pub"]))

    def test_unsupported_key_algorithms_are_unverifiable(self):
        statement = fx.statement(DIGEST, *fx.cosign_sign_predicate())
        for curve in ("Ed25519", "P-521"):
            with self.subTest(curve):
                path = self.folder / f"{curve}.pub"
                key = self.instance.write_key(path, curve)
                self.check(self.instance.keyed_dsse(statement, key), "unverifiable", "algorithm_unsupported",
                           Trust.load(None, [path]))
        self.check(self.instance.keyed_message("cd" * 32, self.p384), "unverifiable", "algorithm_unsupported")
        sha384 = fx.edit(self.instance.keyless_message("cd" * 32),
                         lambda d: d["messageSignature"]["messageDigest"].update(algorithm="SHA2_384"))
        self.check(sha384, "unverifiable", "algorithm_unsupported")


@unittest.skipUnless(sv.available(), "image-trust extra not installed")
class BundleShapeTests(Offline):
    def test_media_types(self):
        self.check(self.dsse(version="0.1"), "unverifiable", "bundle_version_unsupported")
        future = fx.edit(self.dsse(), lambda d: d.update(mediaType="application/vnd.dev.sigstore.bundle.v0.4+json"))
        self.check(future, "unverifiable", "bundle_version_unsupported")
        self.check(fx.edit(self.dsse(), lambda d: d.update(mediaType="application/json")), "invalid", "bundle_invalid")
        self.check(fx.edit(self.dsse(), lambda d: d.pop("mediaType")), "invalid", "bundle_invalid")

    def test_malformed_bundles(self):
        raw = self.dsse()
        envelope = json.loads(raw)["dsseEnvelope"]
        cases = {
            "duplicate key": b'{"mediaType": "application/json", ' + raw[1:],
            "oversize": raw + b" " * (sv.BUNDLE_LIMIT + 1 - len(raw)),
            "constant": raw[:-1] + b', "x": NaN}',
            "not utf-8": b"\xff" + raw,
            "not an object": b"[]",
            "deep nesting": b"[" * 100000 + b"]" * 100000,
            "two signatures": fx.edit(raw, lambda d: d["dsseEnvelope"]["signatures"].append(
                envelope["signatures"][0])),
            "no signature": fx.edit(raw, lambda d: d["dsseEnvelope"].update(signatures=[])),
            "both contents": fx.edit(raw, lambda d: d.update(messageSignature={"signature": "AA=="})),
            "no content": fx.edit(raw, lambda d: d.pop("dsseEnvelope")),
            "two materials": fx.edit(raw, lambda d: d["verificationMaterial"].update(publicKey={})),
            "unknown field": fx.edit(raw, lambda d: d.update(extra=1)),
            "bad base64": fx.edit(raw, lambda d: d["dsseEnvelope"].update(payload="%%%")),
            "v0.3 with chain": fx.edit(self.dsse(version="0.2"), lambda d: d.update(mediaType=fx.MEDIA["0.3"][0])),
            "missing digest": fx.edit(self.instance.keyless_message("cd" * 32),
                                      lambda d: d["messageSignature"].pop("messageDigest")),
            "bad leaf": fx.edit(raw, lambda d: d["verificationMaterial"].update(certificate={"rawBytes": "AAAA"})),
        }
        self.assertEqual(len(cases["oversize"]), sv.BUNDLE_LIMIT + 1)
        for name, value in cases.items():
            with self.subTest(name):
                self.check(value, "invalid", "bundle_invalid")

    def test_truncated_and_retyped_bundles_never_raise(self):
        for raw in (self.dsse(), self.instance.keyless_message("cd" * 32),
                    self.instance.keyed_dsse(fx.statement(DIGEST, *fx.cosign_sign_predicate()), self.p256)):
            for end in range(0, len(raw), 61):
                self.assertNotEqual(verify(raw[:end], self.trust).status, "verified")
            document = json.loads(raw)
            for path in _paths(document):
                for value in (None, 0, "x", [], {}):
                    changed = fx.edit(raw, lambda d: _set(d, path, value))
                    result = verify(changed, self.trust)
                    self.assertIn(result.status, {"verified", "invalid", "unverifiable"})

    def test_failures_still_report_claims(self):
        result = self.check(fx.tamper_signature(self.dsse()), "invalid", "verification_failed")
        self.assertEqual((result.kind, result.material, result.predicate, result.subjects),
                         ("dsse", "certificate", "cosign-sign-v1", ("sha256:" + DIGEST,)))
        self.assertIsNone(result.matches([IdentitySigner(0, fx.ISSUER, fx.IDENTITY)]))


@unittest.skipUnless(sv.available(), "image-trust extra not installed")
class TrustTests(Offline):
    def test_load_rejects_unusable_material_with_fixed_text(self):
        root = json.loads(self.instance.trusted_root.read_text(encoding="utf-8"))
        secret = "canary-7f3a"
        cases = {
            "missing": None,
            "oversize": b" " * (sv.TRUSTED_ROOT_LIMIT + 1),
            "duplicate": b'{"mediaType": "' + secret.encode() + b'", ' + json.dumps(root).encode()[1:],
            "media type": json.dumps(root | {"mediaType": secret}).encode(),
            "bad ca": json.dumps(root | {"certificateAuthorities": [
                root["certificateAuthorities"][0] | {"certChain": {"certificates": [{"rawBytes": "AAAA"}]}}]}).encode(),
            "not json": secret.encode(),
        }
        for name, content in cases.items():
            with self.subTest(name):
                path = self.folder / f"root-{name}.json"
                if content is not None:
                    path.write_bytes(content)
                with self.assertRaises(TrustError) as caught:
                    Trust.load(path, [])
                self.assertNotIn(secret, str(caught.exception))
                self.assertNotIn(str(self.folder), str(caught.exception))
        pem = (self.folder / "release.pub").read_bytes()
        keys = {"missing": None, "private": b"-----BEGIN PRIVATE KEY-----\n" + secret.encode() + b"\n",
                "two blocks": pem + pem, "garbage": b"-----BEGIN PUBLIC KEY-----\n" + secret.encode() + b"\n",
                "oversize": pem + b" " * sv.KEY_LIMIT}
        for name, content in keys.items():
            with self.subTest(key=name):
                path = self.folder / f"key-{name}.pub"
                if content is not None:
                    path.write_bytes(content)
                with self.assertRaises(TrustError) as caught:
                    Trust.load(None, [path])
                self.assertNotIn(secret, str(caught.exception))

    def test_import_without_extra_does_not_load_sigstore(self):
        code = ("import sys, crab_risk_scan.sigstore_verify as m; "
                "print(any(n.split('.')[0] in ('sigstore', 'cryptography') for n in sys.modules))")
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True,
                             env=os.environ | {"PYTHONPATH": str(ROOT)})
        self.assertEqual(out.stdout.strip(), "False")


def _paths(value, prefix=()):
    """Every key/index path in a JSON document."""
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list):
        items = enumerate(value)
    else:
        return
    for key, child in items:
        yield prefix + (key,)
        yield from _paths(child, prefix + (key,))


def _set(document, path, value):
    for key in path[:-1]:
        document = document[key]
    document[path[-1]] = value


if __name__ == "__main__":
    unittest.main()

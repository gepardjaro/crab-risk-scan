"""Interoperability of the synthetic Sigstore fixtures with cosign; set CRAB_TEST_COSIGN to a cosign v3 binary.

cosign verifies the same bundles that `sigstore_verify.verify` accepts, offline against the fixture trusted root, and
rejects a tampered one. Network access fails through an unreachable proxy and an empty home folder.
"""
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from crab_risk_scan import sigstore_verify as sv

COSIGN = os.environ.get("CRAB_TEST_COSIGN")

if sv.available():
    import sigstore_fixtures as fx


@unittest.skipUnless(COSIGN and sv.available(), "set CRAB_TEST_COSIGN and install the image-trust extra")
class LiveCosignTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.instance = fx.Instance(self.folder / "sigstore")
        self.blob = self.folder / "artifact.bin"
        self.blob.write_bytes(b"crab synthetic artifact\n")
        self.digest = hashlib.sha256(self.blob.read_bytes()).hexdigest()
        self.home = self.folder / "home"
        self.home.mkdir()

    def cosign(self, command, raw, *arguments):
        bundle = self.folder / "bundle.json"
        bundle.write_bytes(raw)
        unreachable = "http://127.0.0.1:9"
        env = os.environ | {"HOME": str(self.home), "USERPROFILE": str(self.home), "HTTPS_PROXY": unreachable,
                            "HTTP_PROXY": unreachable, "NO_PROXY": "", "TUF_ROOT": str(self.home / "tuf")}
        return subprocess.run([COSIGN, command, "--bundle", str(bundle), *arguments], env=env, capture_output=True,
                              text=True, timeout=120)

    def keyless(self, command, raw, *arguments):
        return self.cosign(command, raw, "--trusted-root", str(self.instance.trusted_root), "--certificate-identity",
                           fx.IDENTITY, "--certificate-oidc-issuer", fx.ISSUER, *arguments)

    def assertBoth(self, raw, completed, trust, verified):
        self.assertEqual(completed.returncode == 0, verified, completed.stderr[-2000:])
        self.assertEqual(sv.verify(raw, trust).status == "verified", verified)

    def test_keyless_attestation_and_message_signature(self):
        trust = sv.Trust.load(self.instance.trusted_root, [])
        slsa = fx.slsa_v1("https://builder.invalid/b", "https://build.invalid/t")
        for predicate in (slsa, fx.cosign_sign_predicate()):
            with self.subTest(predicate[0]):
                raw = self.instance.keyless_dsse(fx.statement(self.digest, *predicate))
                arguments = ("--type", predicate[0], str(self.blob))
                self.assertBoth(raw, self.keyless("verify-blob-attestation", raw, *arguments), trust, True)
                tampered = fx.tamper_set(raw)
                self.assertBoth(tampered, self.keyless("verify-blob-attestation", tampered, *arguments), trust, False)
        message = self.instance.keyless_message(self.digest)
        self.assertBoth(message, self.keyless("verify-blob", message, str(self.blob)), trust, True)
        tampered = fx.tamper_checkpoint(message)
        self.assertBoth(tampered, self.keyless("verify-blob", tampered, str(self.blob)), trust, False)

    def test_pinned_key_attestation(self):
        key = self.folder / "release.pub"
        private = self.instance.write_key(key)
        trust = sv.Trust.load(None, [key])
        raw = self.instance.keyed_dsse(fx.statement(self.digest, *fx.cosign_sign_predicate()), private)
        arguments = ("--key", str(key), "--insecure-ignore-tlog", "--type", "https://sigstore.dev/cosign/sign/v1",
                     str(self.blob))
        self.assertBoth(raw, self.cosign("verify-blob-attestation", raw, *arguments), trust, True)
        tampered = fx.tamper_signature(raw)
        self.assertBoth(tampered, self.cosign("verify-blob-attestation", tampered, *arguments), trust, False)


if __name__ == "__main__":
    unittest.main()

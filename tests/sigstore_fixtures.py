"""Synthetic offline Sigstore instance for image-trust tests (requires the `image-trust` extra).

Builds, with `cryptography` only, a root and intermediate CA, Fulcio-style leaves (SAN URI or email, OIDC issuer
extensions 1.3.6.1.4.1.57264.1.1 and .1.8, EKU codeSigning, one embedded SCT signed by a test CT log over the
precertificate), Rekor v1 `dsse`/`hashedrekord` 0.0.1 entries with a signed entry timestamp, a Merkle inclusion proof
and a signed checkpoint, and the matching `trusted_root.json`. Keys derive from fixed labels and every timestamp is
fixed, so bundles are reproducible and never expire. Nothing here touches the network.
"""
import base64
import copy
import hashlib
import json
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

MEDIA = {
    "0.1": ("application/vnd.dev.sigstore.bundle+json;version=0.1", "x509CertificateChain"),
    "0.2": ("application/vnd.dev.sigstore.bundle+json;version=0.2", "x509CertificateChain"),
    "0.3": ("application/vnd.dev.sigstore.bundle.v0.3+json", "certificate"),
    "0.3-legacy": ("application/vnd.dev.sigstore.bundle+json;version=0.3", "certificate"),
}
IN_TOTO = "application/vnd.in-toto+json"
STATEMENT = {"v1": "https://in-toto.io/Statement/v1", "v0.1": "https://in-toto.io/Statement/v0.1"}
ISSUER = "https://token.actions.githubusercontent.com"
IDENTITY = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"
SIGNED_AT = datetime(2024, 6, 1, 12, 0, tzinfo=UTC)
_EPOCH = datetime(2020, 1, 1, tzinfo=UTC)
_CA_END = datetime(2040, 1, 1, tzinfo=UTC)
_SCT_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
_ISSUER_V1 = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
_ISSUER_V2 = ObjectIdentifier("1.3.6.1.4.1.57264.1.8")
_CURVES = {"P-256": (ec.SECP256R1, hashes.SHA256), "P-384": (ec.SECP384R1, hashes.SHA384),
           "P-521": (ec.SECP521R1, hashes.SHA512)}
_LOG_INDEX, _TREE_SIZE = 2, 5
_ORIGIN = "rekor.crab.invalid - 1193050959916656506"


def _b64(raw):
    return base64.b64encode(raw).decode()


def _key(label, curve="P-256"):
    seed = hashlib.sha256(b"crab-sigstore-fixture:" + label.encode()).digest()
    if curve == "Ed25519":
        return ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    return ec.derive_private_key(int.from_bytes(seed, "big") % 2 ** 255 + 1, _CURVES[curve][0]())


def _spki(public_key):
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def key_id(public_key):
    """RFC 6962 key ID: SHA-256 of the DER SubjectPublicKeyInfo."""
    return hashlib.sha256(_spki(public_key)).digest()


def _sign(private_key, data, algorithm=None):
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return private_key.sign(data)
    algorithm = algorithm or _CURVES[{"secp256r1": "P-256", "secp384r1": "P-384",
                                      "secp521r1": "P-521"}[private_key.curve.name]][1]()
    return private_key.sign(data, ec.ECDSA(algorithm, deterministic_signing=True))


def _der(tag, body):
    size = len(body)
    length = bytes([size]) if size < 0x80 else bytes([0x80 | (size.bit_length() + 7) // 8]) + size.to_bytes(
        (size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + body


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "crab-test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _ca(label, issuer=None, serial=1):
    """Self-signed root when `issuer` is None, else an intermediate (path length 0) issued by `issuer`."""
    key = _key(label)
    subject = _name(label)
    builder = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key()).serial_number(serial)
               .not_valid_before(_EPOCH).not_valid_after(_CA_END)
               .add_extension(x509.BasicConstraints(ca=True, path_length=None if issuer is None else 0), True)
               .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
    if issuer is not None:
        builder = (builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer[0].public_key()), False))
    signer, issuer_name = (key, subject) if issuer is None else (issuer[0], issuer[1].subject)
    return key, builder.issuer_name(issuer_name).sign(signer, hashes.SHA256(), ecdsa_deterministic=True)


def _merkle(leaves):
    """RFC 6962 tree hash and the audit path (lowest level first) of leaf `_LOG_INDEX`."""
    def node(left, right):
        return hashlib.sha256(b"\x01" + left + right).digest()

    def root(items):
        if len(items) == 1:
            return hashlib.sha256(b"\x00" + items[0]).digest()
        split = 1 << (len(items) - 1).bit_length() - 1
        return node(root(items[:split]), root(items[split:]))

    def path(index, items):
        if len(items) == 1:
            return []
        split = 1 << (len(items) - 1).bit_length() - 1
        if index < split:
            return path(index, items[:split]) + [root(items[split:])]
        return path(index - split, items[split:]) + [root(items[:split])]

    return root(leaves), path(_LOG_INDEX, leaves)


def statement(digest_hex, predicate_type, predicate=None, *, version="v1"):
    """In-toto statement with one subject; `version` is "v1" or "v0.1"."""
    return {"_type": STATEMENT[version],
            "subject": [{"name": "registry.invalid/acme/app", "digest": {"sha256": digest_hex}}],
            "predicateType": predicate_type, "predicate": {} if predicate is None else predicate}


def cosign_sign_predicate():
    return "https://sigstore.dev/cosign/sign/v1", {}


def slsa_v1(builder_id, build_type):
    return "https://slsa.dev/provenance/v1", {
        "buildDefinition": {"buildType": build_type, "externalParameters": {}, "resolvedDependencies": []},
        "runDetails": {"builder": {"id": builder_id}, "metadata": {"invocationId": "1"}}}


def slsa_v02(builder_id, build_type):
    return "https://slsa.dev/provenance/v0.2", {"builder": {"id": builder_id}, "buildType": build_type,
                                                 "invocation": {}, "materials": []}


def pae(payload_type, payload):
    """DSSE pre-authentication encoding."""
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type.encode(), len(payload), payload)


class Instance:
    """A Sigstore instance: CA, CT log and Rekor log, with `trusted_root.json` written into `folder`."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.root_key, self.root = _ca("crab-test-root")
        self.intermediate_key, self.intermediate = _ca("crab-test-intermediate", (self.root_key, self.root), 2)
        rogue = _ca("crab-rogue-root")
        self.rogue_intermediate_key, self.rogue_intermediate = _ca("crab-rogue-intermediate", rogue, 3)
        self.rogue_root = rogue[1]
        self.ct_key = _key("ct-log")
        self.rekor_key = _key("rekor-log")
        self._serial = 100
        self.trusted_root = self.write_trusted_root(self.folder / "trusted_root.json")

    # Trust material ---------------------------------------------------------------------------------------------
    def write_trusted_root(self, path, *, tlog=True, ctlog=True, ca=True):
        """Write a trusted root; a False part is replaced by an unrelated key or CA so the bundle's is absent."""
        def log(private_key, url):
            public = private_key.public_key()
            return {"baseUrl": url, "hashAlgorithm": "SHA2_256",
                    "publicKey": {"rawBytes": _b64(_spki(public)), "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                                  "validFor": {"start": "2020-01-01T00:00:00Z"}},
                    "logId": {"keyId": _b64(key_id(public))}}

        chain = [self.intermediate, self.root] if ca else [self.rogue_intermediate, self.rogue_root]
        document = {
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [log(self.rekor_key if tlog else _key("unrelated-rekor"), "https://rekor.crab.invalid")],
            "certificateAuthorities": [{
                "subject": {"organization": "crab-test", "commonName": "crab-test-root"},
                "uri": "https://fulcio.crab.invalid",
                "certChain": {"certificates": [{"rawBytes": _b64(cert.public_bytes(serialization.Encoding.DER))}
                                               for cert in chain]},
                "validFor": {"start": "2020-01-01T00:00:00Z"}}],
            "ctlogs": [log(self.ct_key if ctlog else _key("unrelated-ct"), "https://ctfe.crab.invalid/test")],
            "timestampAuthorities": []}
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, indent=2), encoding="utf-8")
        return path

    def write_key(self, path, curve="P-256"):
        """Write the PEM SubjectPublicKeyInfo of a fixed key ("P-256", "P-384", "P-521", "Ed25519"); return its
        private key."""
        private_key = _key(f"pinned:{Path(path).name}:{curve}", curve)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        return private_key

    # Keyless ----------------------------------------------------------------------------------------------------
    def leaf(self, *, identity, issuer, rogue=False, label=None):
        """Fulcio-style leaf valid around `SIGNED_AT`; return (private key, certificate)."""
        self._serial += 1
        key = _key(label or f"leaf:{self._serial}")
        ca_key, ca = (self.rogue_intermediate_key, self.rogue_intermediate) if rogue else (
            self.intermediate_key, self.intermediate)
        san = x509.RFC822Name(identity) if "@" in identity and "://" not in identity else \
            x509.UniformResourceIdentifier(identity)
        builder = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(ca.subject)
                   .public_key(key.public_key()).serial_number(self._serial)
                   .not_valid_before(SIGNED_AT - timedelta(seconds=30))
                   .not_valid_after(SIGNED_AT + timedelta(minutes=10))
                   .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), False)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                   .add_extension(x509.SubjectAlternativeName([san]), True)
                   .add_extension(x509.UnrecognizedExtension(_ISSUER_V1, issuer.encode()), False)
                   .add_extension(x509.UnrecognizedExtension(_ISSUER_V2, _der(0x0C, issuer.encode())), False))
        tbs = builder.sign(ca_key, hashes.SHA256(), ecdsa_deterministic=True).tbs_certificate_bytes
        timestamp = int(SIGNED_AT.timestamp() * 1000)
        signed = struct.pack("!BBQH32s", 0, 0, timestamp, 1, key_id(ca_key.public_key())) + \
            len(tbs).to_bytes(3, "big") + tbs + b"\x00\x00"
        signature = _sign(self.ct_key, signed, hashes.SHA256())
        sct = struct.pack("!B32sQH", 0, key_id(self.ct_key.public_key()), timestamp, 0) + \
            struct.pack("!BBH", 4, 3, len(signature)) + signature
        sct_list = struct.pack("!HH", len(sct) + 2, len(sct)) + sct
        cert = builder.add_extension(x509.UnrecognizedExtension(_SCT_OID, _der(0x04, sct_list)), False).sign(
            ca_key, hashes.SHA256(), ecdsa_deterministic=True)
        assert cert.tbs_precertificate_bytes == tbs
        return key, cert

    def log_entry(self, kind, spec, *, log_key=None):
        """Rekor v1 entry for a canonical body, at index 2 of a five-leaf tree, with SET and signed checkpoint."""
        log_key = log_key or self.rekor_key
        body = json.dumps({"apiVersion": "0.0.1", "kind": kind, "spec": spec}, sort_keys=True,
                          separators=(",", ":")).encode()
        leaves = [b"crab-filler-%d" % index for index in range(_TREE_SIZE)]
        leaves[_LOG_INDEX] = body
        root_hash, proof = _merkle(leaves)
        log_id = key_id(log_key.public_key())
        integrated = int((SIGNED_AT + timedelta(seconds=5)).timestamp())
        promise = json.dumps({"body": _b64(body), "integratedTime": integrated, "logID": log_id.hex(),
                              "logIndex": _LOG_INDEX}, sort_keys=True, separators=(",", ":")).encode()
        note = f"{_ORIGIN}\n{_TREE_SIZE}\n{_b64(root_hash)}\n"
        note_signature = _b64(log_id[:4] + _sign(log_key, note.encode(), hashes.SHA256()))
        return {"logIndex": str(_LOG_INDEX), "logId": {"keyId": _b64(log_id)},
                "kindVersion": {"kind": kind, "version": "0.0.1"}, "integratedTime": str(integrated),
                "inclusionPromise": {"signedEntryTimestamp": _b64(_sign(log_key, promise, hashes.SHA256()))},
                "inclusionProof": {"logIndex": str(_LOG_INDEX), "rootHash": _b64(root_hash),
                                   "treeSize": str(_TREE_SIZE), "hashes": [_b64(item) for item in proof],
                                   "checkpoint": {"envelope": f"{note}\n\u2014 rekor.crab.invalid {note_signature}\n"}},
                "canonicalizedBody": _b64(body)}

    def _material(self, version, cert, entry):
        media, field = MEDIA[version]
        der = {"rawBytes": _b64(cert.public_bytes(serialization.Encoding.DER))}
        return media, {field: der if field == "certificate" else {"certificates": [der]}, "tlogEntries": [entry]}

    def keyless_dsse(self, statement, *, identity=IDENTITY, issuer=ISSUER, version="0.3", rogue=False,
                     payload_type=IN_TOTO):
        """Keyless DSSE bundle (`dsse` 0.0.1 log entry) over the JSON statement."""
        key, cert = self.leaf(identity=identity, issuer=issuer, rogue=rogue)
        payload = json.dumps(statement, sort_keys=True).encode()
        signature = _sign(key, pae(payload_type, payload))
        pem = _b64(cert.public_bytes(serialization.Encoding.PEM))
        entry = self.log_entry("dsse", {
            "envelopeHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
            "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
            "signatures": [{"signature": _b64(signature), "verifier": pem}]})
        media, material = self._material(version, cert, entry)
        return _dump({"mediaType": media, "verificationMaterial": material,
                      "dsseEnvelope": {"payload": _b64(payload), "payloadType": payload_type,
                                       "signatures": [{"sig": _b64(signature), "keyid": ""}]}})

    def keyless_message(self, digest_hex, *, identity=IDENTITY, issuer=ISSUER, version="0.3", rogue=False):
        """Keyless message-signature bundle (`hashedrekord` 0.0.1 log entry) over a SHA-256 digest."""
        key, cert = self.leaf(identity=identity, issuer=issuer, rogue=rogue)
        digest = bytes.fromhex(digest_hex)
        signature = key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()), deterministic_signing=True))
        entry = self.log_entry("hashedrekord", {
            "data": {"hash": {"algorithm": "sha256", "value": digest_hex}},
            "signature": {"content": _b64(signature),
                          "publicKey": {"content": _b64(cert.public_bytes(serialization.Encoding.PEM))}}})
        media, material = self._material(version, cert, entry)
        return _dump({"mediaType": media, "verificationMaterial": material,
                      "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": _b64(digest)},
                                           "signature": _b64(signature)}})

    # Pinned keys --------------------------------------------------------------------------------------------------
    def keyed_dsse(self, statement, private_key, *, hint=True, payload_type=IN_TOTO):
        """Key-signed DSSE bundle without log entries. `hint`: True = cosign hint (base64 SHA-256 of the SPKI),
        False = no hint, str = that hint."""
        payload = json.dumps(statement, sort_keys=True).encode()
        signature = _sign(private_key, pae(payload_type, payload))
        return _dump({"mediaType": MEDIA["0.3"][0], "verificationMaterial": _key_material(private_key, hint),
                      "dsseEnvelope": {"payload": _b64(payload), "payloadType": payload_type,
                                       "signatures": [{"sig": _b64(signature), "keyid": ""}]}})

    def keyed_message(self, digest_hex, private_key, *, hint=True):
        """Key-signed message-signature bundle over a SHA-256 digest, without log entries."""
        digest = bytes.fromhex(digest_hex)
        signature = private_key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()), deterministic_signing=True))
        return _dump({"mediaType": MEDIA["0.3"][0], "verificationMaterial": _key_material(private_key, hint),
                      "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": _b64(digest)},
                                           "signature": _b64(signature)}})


def _key_material(private_key, hint):
    if hint is True:
        hint = _b64(key_id(private_key.public_key()))
    return {"publicKey": {"hint": hint} if hint else {}, "tlogEntries": []}


def _dump(document):
    return json.dumps(document, indent=2).encode()


# Tampering: each returns modified bundle bytes. -------------------------------------------------------------------
def edit(raw, change):
    """Apply `change(document)` to a parsed copy of the bundle and serialize it again."""
    document = json.loads(raw)
    change(document)
    return _dump(document)


def _flip(value):
    data = bytearray(base64.b64decode(value))
    data[-1] ^= 0x01
    return _b64(bytes(data))


def _entry(document):
    return document["verificationMaterial"]["tlogEntries"][0]


def tamper_payload(raw):
    """Claim another subject digest in the signed statement (DSSE)."""
    def change(document):
        envelope = document["dsseEnvelope"]
        payload = json.loads(base64.b64decode(envelope["payload"]))
        digest = payload["subject"][0]["digest"]["sha256"]
        payload["subject"][0]["digest"]["sha256"] = digest[:-1] + ("0" if digest[-1] != "0" else "1")
        envelope["payload"] = _b64(json.dumps(payload, sort_keys=True).encode())
    return edit(raw, change)


def tamper_signature(raw):
    """Flip one bit of the DSSE or message signature."""
    def change(document):
        if "dsseEnvelope" in document:
            signature = document["dsseEnvelope"]["signatures"][0]
            signature["sig"] = _flip(signature["sig"])
        else:
            document["messageSignature"]["signature"] = _flip(document["messageSignature"]["signature"])
    return edit(raw, change)


def swap_certificate(raw, donor):
    """Replace the signing certificate by the donor bundle's (a valid leaf for another key)."""
    material = json.loads(donor)["verificationMaterial"]

    def change(document):
        for field in ("certificate", "x509CertificateChain"):
            if field in material:
                document["verificationMaterial"][field] = material[field]
    return edit(raw, change)


def transplant_tlog(raw, donor):
    """Replace the log entry by the donor bundle's (validly logged, but for another signing act)."""
    entry = _entry(json.loads(donor))

    def change(document):
        document["verificationMaterial"]["tlogEntries"] = [entry]
    return edit(raw, change)


def tamper_inclusion_proof(raw):
    """Flip one bit of the first inclusion-proof hash."""
    def change(document):
        proof = _entry(document)["inclusionProof"]
        proof["hashes"][0] = _flip(proof["hashes"][0])
    return edit(raw, change)


def tamper_checkpoint(raw):
    """Flip one bit of the checkpoint's note signature."""
    def change(document):
        checkpoint = _entry(document)["inclusionProof"]["checkpoint"]
        note, signature = checkpoint["envelope"].rstrip("\n").rsplit(" ", 1)
        checkpoint["envelope"] = f"{note} {_flip(signature)}\n"
    return edit(raw, change)


def tamper_set(raw):
    """Flip one bit of the signed entry timestamp (inclusion promise)."""
    def change(document):
        promise = _entry(document)["inclusionPromise"]
        promise["signedEntryTimestamp"] = _flip(promise["signedEntryTimestamp"])
    return edit(raw, change)


def tamper_tlog_body(raw):
    """Replace the body of the log entry by a different (re-hashed) body, breaking the inclusion proof and SET."""
    def change(document):
        entry = _entry(document)
        body = json.loads(base64.b64decode(entry["canonicalizedBody"]))
        body["spec"] = copy.deepcopy(body["spec"])
        if "payloadHash" in body["spec"]:
            body["spec"]["payloadHash"]["value"] = "0" * 64
        else:
            body["spec"]["data"]["hash"]["value"] = "0" * 64
        entry["canonicalizedBody"] = _b64(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    return edit(raw, change)

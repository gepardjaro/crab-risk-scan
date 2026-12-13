"""Offline Sigstore bundle verification for image trust (#89); needs the `image-trust` extra (sigstore-python 4.6.0).

`verify` answers one question: is the bundle cryptographically valid under the operator's trust material? Signer
policy is applied afterwards by `Result.matches`; binding to images is the caller's job.

- Certificate bundles are verified by sigstore-python against the operator's `trusted_root.json` only: certificate
  chain at the log or TSA time, embedded SCT, inclusion proof with signed checkpoint, signed entry timestamp or
  RFC 3161 timestamp, log body binding and the signature. No TUF refresh, Rekor lookup or other network access.
- Public-key bundles are verified with the configured keys (ECDSA P-256/SHA-256 and P-384/SHA-384; message
  signatures P-256 only). Their transparency-log entries are NOT verified: a key bundle proves that a configured key
  signed the content, not that the signature was logged.

Only bundle media types v0.2 and v0.3 are accepted. Reasons are fixed tokens; bundle contents never reach messages.
sigstore and cryptography are imported lazily, so the core stays standard-library only.
"""
import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from .enrich import read_bounded
from .evidence import reject_constant

BUNDLE_LIMIT = 1024 * 1024
TRUSTED_ROOT_LIMIT = 1024 * 1024
KEY_LIMIT = 64 * 1024
MEDIA_TYPES = {"application/vnd.dev.sigstore.bundle+json;version=0.2",
               "application/vnd.dev.sigstore.bundle+json;version=0.3",
               "application/vnd.dev.sigstore.bundle.v0.3+json"}
IN_TOTO = "application/vnd.in-toto+json"
STATEMENT_TYPES = ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
PREDICATES = {"https://sigstore.dev/cosign/sign/v1": "cosign-sign-v1",
              "https://slsa.dev/provenance/v1": "slsa-v1",
              "https://slsa.dev/provenance/v0.2": "slsa-v0.2"}
UNVERIFIABLE = {"trusted_root_missing", "trust_material_missing", "bundle_version_unsupported",
                "algorithm_unsupported", "tlog_kind_unsupported", "payload_type_unsupported"}
_MEDIA_PREFIX = "application/vnd.dev.sigstore.bundle"
_LOG_KINDS = (("dsse", "0.0.1"), ("hashedrekord", "0.0.1"), ("hashedrekord", "0.0.2"))
_SOURCES = {"publicKey", "x509CertificateChain", "certificate"}
_HEX64 = re.compile(r"[0-9a-f]{64}")
_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1"
_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"


class TrustError(ValueError):
    """Unusable operator trust material; the message is fixed text."""


class _Reject(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@cache
def available():
    """True when sigstore-python and cryptography import (the `image-trust` extra is installed)."""
    try:
        import cryptography.x509  # noqa: F401
        import sigstore.models  # noqa: F401
        import sigstore.verify  # noqa: F401
    except ImportError:
        return False
    return True


def _unique(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError("duplicate key")
        document[key] = value
    return document


def _json(raw):
    """Strict JSON: UTF-8, no duplicate keys, no NaN/Infinity."""
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=reject_constant)


def _read(path, limit, what):
    try:
        return read_bounded(path, limit)
    except (OSError, ValueError):
        raise TrustError(f"{what} is unreadable") from None


class Trust:
    """Operator trust material: an optional Sigstore trusted root and pinned PEM SPKI public keys, read once."""

    def __init__(self, root=None, document=None, keys=()):
        self._root = root               # sigstore.models.TrustedRoot built from `document`
        self._keys = tuple(keys)        # (path, public key, SHA-256 of the DER SPKI)
        self._fingerprints = {path: digest.hex() for path, _, digest in self._keys}
        self._verifier = None
        self._tlog_ids = {log.log_id.key_id for log in document.tlogs} if document else set()
        self._ct_ids = {log.log_id.key_id for log in document.ctlogs} if document else set()
        self._has_ca = bool(document and document.certificate_authorities)
        self._has_tsa = bool(document and document.timestamp_authorities)

    @classmethod
    def load(cls, trusted_root, key_paths):
        """Load `trusted_root` (Path or None) and `key_paths` with bounded reads; raise TrustError when unusable.
        Keys of any algorithm load; unsupported ones make matching key bundles `algorithm_unsupported`."""
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from sigstore.errors import Error
        from sigstore.models import TrustedRoot
        from sigstore_models.trustroot.v1 import TrustedRoot as TrustedRootDocument

        root = document = None
        if trusted_root is not None:
            raw = _read(trusted_root, TRUSTED_ROOT_LIMIT, "trusted root")
            try:
                _json(raw)
                # TrustedRoot.from_file, applied to the bytes already read within the limit.
                document = TrustedRootDocument.from_json(raw)
                root = TrustedRoot(document)
                if document.certificate_authorities:
                    root.get_fulcio_certs()
                root.get_timestamp_authorities()
            except (ValueError, RecursionError, Error):
                raise TrustError("trusted root is invalid") from None
        keys = []
        for path in key_paths:
            raw = _read(path, KEY_LIMIT, "public key")
            if raw.count(b"-----BEGIN ") != 1 or not raw.lstrip().startswith(b"-----BEGIN PUBLIC KEY-----"):
                raise TrustError("public key is not a PEM SubjectPublicKeyInfo")
            try:
                key = serialization.load_pem_public_key(raw)
            except (ValueError, UnsupportedAlgorithm):
                raise TrustError("public key is invalid") from None
            spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            keys.append((Path(path), key, hashlib.sha256(spki).digest()))
        return cls(root, document, keys)

    def key_sha256(self, path):
        """Hex SHA-256 of the configured key's DER SubjectPublicKeyInfo; KeyError for a path not loaded."""
        return self._fingerprints[Path(path)]

    def verifier(self):
        """sigstore Verifier over the trusted root, built once (no network: it only records the log URL)."""
        from sigstore.verify import Verifier
        if self._verifier is None:
            self._verifier = Verifier(trusted_root=self._root)
        return self._verifier


@dataclass(frozen=True)
class IdentitySigner:
    """Keyless signer: exact certificate SAN identity and OIDC issuer; `index` is the policy position."""
    index: int
    issuer: str
    identity: str

    def __post_init__(self):
        if not self.issuer or not self.identity:
            raise ValueError("issuer and identity are required")


@dataclass(frozen=True)
class KeySigner:
    """Pinned key signer by SHA-256 of its DER SubjectPublicKeyInfo (hex); `index` is the policy position."""
    index: int
    key_sha256: str


@dataclass
class Result:
    """Cryptographic validity of one bundle under the trust material, plus its claims.

    `status`: verified | invalid | unverifiable; `reason`: fixed token or None when verified. `kind`, `material` and
    `predicate` are None when the bundle is too malformed to tell. `subjects` and `statement` are claims: authenticated
    only when `status == "verified"`. `key_sha256` names the configured key that verified a key bundle."""
    status: str = "invalid"
    reason: str | None = "bundle_invalid"
    kind: str | None = None
    predicate: str | None = None
    subjects: tuple = ()
    statement: dict | None = None
    material: str | None = None
    key_sha256: str | None = None
    _leaf: object = field(default=None, repr=False, compare=False)

    def matches(self, signers):
        """Policy index of the first signer that the verified signature satisfies, else None. Identity signers are
        checked on the same leaf certificate that verified; key signers by the verifying key's fingerprint."""
        if self.status != "verified":
            return None
        for signer in signers:
            if isinstance(signer, KeySigner):
                if self.material == "key" and signer.key_sha256 == self.key_sha256:
                    return signer.index
            elif self.material == "certificate" and _identity_matches(self._leaf, signer):
                return signer.index
        return None


def _identity_matches(leaf, signer):
    """SAN equals `identity`, and every OIDC issuer extension present (v1 raw, v2 DER UTF8String; at least one)
    equals `issuer`."""
    from cryptography.x509 import ExtensionNotFound
    from sigstore.errors import VerificationError
    from sigstore.verify.policy import Identity, OIDCIssuerV2

    try:
        present = {extension.oid.dotted_string for extension in leaf.extensions}
        Identity(identity=signer.identity, issuer=signer.issuer if _ISSUER_V1 in present else None).verify(leaf)
        if _ISSUER_V2 in present or _ISSUER_V1 not in present:
            OIDCIssuerV2(signer.issuer).verify(leaf)
    except (VerificationError, ExtensionNotFound, ValueError):
        return False
    return True


def verify(raw, trust):
    """Verify one Sigstore bundle (`raw` bytes) offline. Never raises for bad input; never touches the network."""
    result = Result()
    try:
        _verify(raw, trust, result)
    except _Reject as exc:
        result.status = "unverifiable" if exc.reason in UNVERIFIABLE else "invalid"
        result.reason = exc.reason
    else:
        result.status, result.reason = "verified", None
    return result


def _object(value, allowed, required=()):
    if not isinstance(value, dict) or not value.keys() <= allowed or not value.keys() >= set(required):
        raise _Reject("bundle_invalid")
    return value


def _bytes(value):
    if not isinstance(value, str):
        raise _Reject("bundle_invalid")
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error:
        raise _Reject("bundle_invalid") from None


def _verify(raw, trust, result):
    if len(raw) > BUNDLE_LIMIT:
        raise _Reject("bundle_invalid")
    try:
        document = _json(raw)
    except (ValueError, RecursionError):
        raise _Reject("bundle_invalid") from None
    _object(document, {"mediaType", "verificationMaterial", "messageSignature", "dsseEnvelope"},
            ("mediaType", "verificationMaterial"))
    media = document["mediaType"]
    if not isinstance(media, str) or media not in MEDIA_TYPES:
        unsupported = isinstance(media, str) and media.startswith(_MEDIA_PREFIX)
        raise _Reject("bundle_version_unsupported" if unsupported else "bundle_invalid")
    material = _object(document["verificationMaterial"], _SOURCES | {"tlogEntries", "timestampVerificationData"})
    sources = material.keys() & _SOURCES
    contents = document.keys() & {"messageSignature", "dsseEnvelope"}
    if len(sources) != 1 or len(contents) != 1 or not isinstance(material.get("tlogEntries", []), list):
        raise _Reject("bundle_invalid")
    result.kind = "dsse" if "dsseEnvelope" in contents else "message"
    result.material = "key" if "publicKey" in sources else "certificate"

    if result.kind == "dsse":
        envelope = _object(document["dsseEnvelope"], {"payload", "payloadType", "signatures"},
                           ("payload", "payloadType", "signatures"))
        signatures = envelope["signatures"]
        if not isinstance(signatures, list) or len(signatures) != 1 or not isinstance(envelope["payloadType"], str):
            raise _Reject("bundle_invalid")
        signature = _bytes(_object(signatures[0], {"sig", "keyid"}, ("sig",))["sig"])
        payload = _bytes(envelope["payload"])
        if envelope["payloadType"] != IN_TOTO:
            raise _Reject("payload_type_unsupported")
        result.statement, result.subjects, result.predicate = _statement(payload)
        signed = payload
    else:
        message = _object(document["messageSignature"], {"messageDigest", "signature"}, ("messageDigest", "signature"))
        digest = _object(message["messageDigest"], {"algorithm", "digest"}, ("algorithm", "digest"))
        if not isinstance(digest["algorithm"], str):
            raise _Reject("bundle_invalid")
        if digest["algorithm"] != "SHA2_256":
            raise _Reject("algorithm_unsupported")
        signed, signature = _bytes(digest["digest"]), _bytes(message["signature"])
        if len(signed) != 32:
            raise _Reject("bundle_invalid")
        result.subjects, result.predicate = ("sha256:" + signed.hex(),), "message-signature"

    if result.material == "key":
        hint = _object(material["publicKey"], {"hint"}).get("hint")
        if hint is not None and not isinstance(hint, str):
            raise _Reject("bundle_invalid")
        result.key_sha256 = _verify_key(trust, result.kind, hint, signed, signature)
    else:
        result._leaf = _verify_certificate(raw, trust, document, material, result.kind, signed)


def _statement(payload):
    """(statement, claimed sha256 subjects, predicate token) of an in-toto v0.1/v1 statement."""
    try:
        statement = _json(payload)
    except (ValueError, RecursionError):
        raise _Reject("statement_invalid") from None
    if not isinstance(statement, dict) or statement.get("_type") not in STATEMENT_TYPES:
        raise _Reject("statement_invalid")
    subjects, predicate_type = statement.get("subject"), statement.get("predicateType")
    if (not isinstance(subjects, list) or not subjects or not isinstance(predicate_type, str)
            or not isinstance(statement.get("predicate", {}), dict)):
        raise _Reject("statement_invalid")
    claimed = []
    for subject in subjects:
        digests = subject.get("digest") if isinstance(subject, dict) else None
        if not isinstance(digests, dict):
            raise _Reject("statement_invalid")
        if "sha256" in digests:
            if not isinstance(digests["sha256"], str) or not _HEX64.fullmatch(digests["sha256"]):
                raise _Reject("statement_invalid")
            claimed.append("sha256:" + digests["sha256"])
    return statement, tuple(dict.fromkeys(claimed)), PREDICATES.get(predicate_type)


def _verify_key(trust, kind, hint, signed, signature):
    """Hex fingerprint of the first configured key that verifies. A hint (base64 as cosign writes it, or hex SHA-256
    of the DER SPKI) only selects keys; it is never trusted. When none verifies: `algorithm_unsupported` if a selected
    key has an unsupported algorithm (it might be the signer), else `signature_invalid`."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

    if kind == "dsse":
        data = b"DSSEv1 %d %s %d %s" % (len(IN_TOTO), IN_TOTO.encode(), len(signed), signed)
        algorithms = {"secp256r1": hashes.SHA256, "secp384r1": hashes.SHA384}
    else:
        data, algorithms = signed, {"secp256r1": lambda: Prehashed(hashes.SHA256())}
    unsupported = False
    for _, key, digest in trust._keys:
        if hint and hint not in (digest.hex(), base64.b64encode(digest).decode()):
            continue
        algorithm = algorithms.get(key.curve.name) if isinstance(key, ec.EllipticCurvePublicKey) else None
        if algorithm is None:
            unsupported = True
            continue
        try:
            key.verify(signature, data, ec.ECDSA(algorithm()))
        except InvalidSignature:
            continue
        return digest.hex()
    raise _Reject("algorithm_unsupported" if unsupported else "signature_invalid")


class _CryptoOnly:
    """Verification policy that accepts any identity, like sigstore's UnsafeNoOp but without its warning: signer
    identities are checked afterwards on the same leaf by `Result.matches`."""

    def verify(self, cert):
        pass


def _verify_certificate(raw, trust, document, material, kind, signed):
    """Keyless verification; returns the verified leaf. Missing trust material is detected before sigstore runs so
    that it is reported as unverifiable rather than invalid."""
    from cryptography import x509
    from sigstore.errors import MetadataError
    from sigstore.hashes import Hashed
    from sigstore.models import Bundle
    from sigstore_models.common.v1 import HashAlgorithm

    if trust._root is None:
        raise _Reject("trusted_root_missing")
    entries = material.get("tlogEntries", [])
    if len(entries) != 1 or not isinstance(entries[0], dict):
        raise _Reject("bundle_invalid")
    kind_version, log_id = entries[0].get("kindVersion"), entries[0].get("logId")
    if not isinstance(kind_version, dict) or not isinstance(log_id, dict):
        raise _Reject("bundle_invalid")
    if (kind_version.get("kind"), kind_version.get("version")) not in _LOG_KINDS:
        raise _Reject("tlog_kind_unsupported")
    if _bytes(log_id.get("keyId")) not in trust._tlog_ids or not trust._has_ca:
        raise _Reject("trust_material_missing")
    v3 = document["mediaType"] != "application/vnd.dev.sigstore.bundle+json;version=0.2"
    if v3 != ("certificate" in material):
        raise _Reject("bundle_invalid")
    holder = material["certificate"] if v3 else _first(_object(material["x509CertificateChain"], {"certificates"},
                                                               ("certificates",))["certificates"])
    try:
        leaf = x509.load_der_x509_certificate(_bytes(_object(holder, {"rawBytes"}, ("rawBytes",))["rawBytes"]))
        scts = leaf.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps).value
    except x509.ExtensionNotFound:
        scts = []
    except ValueError:
        raise _Reject("bundle_invalid") from None
    if any(sct.log_id not in trust._ct_ids for sct in scts):
        raise _Reject("trust_material_missing")
    timestamps = material.get("timestampVerificationData")
    if isinstance(timestamps, dict) and timestamps.get("rfc3161Timestamps") and not trust._has_tsa:
        raise _Reject("trust_material_missing")
    try:
        bundle = Bundle.from_json(raw)
    except Exception:  # sigstore's parser raises several types for hostile input; all mean malformed
        raise _Reject("bundle_invalid") from None
    try:
        verifier = trust.verifier()
        if kind == "dsse":  # claims came from our parser; the verified payload must be the same bytes
            consistent = verifier.verify_dsse(bundle, _CryptoOnly()) == (IN_TOTO, signed)
        else:  # the claimed digest is the verified input
            verifier.verify_artifact(Hashed(algorithm=HashAlgorithm.SHA2_256, digest=signed), bundle, _CryptoOnly())
            consistent = True
    except MetadataError:
        raise _Reject("trust_material_missing") from None
    except Exception:  # every other failure of chain, SCT, log proof, binding or signature is a failed verification
        raise _Reject("verification_failed") from None
    if not consistent:
        raise _Reject("verification_failed")
    return bundle.signing_certificate


def _first(certificates):
    if not isinstance(certificates, list) or not certificates:
        raise _Reject("bundle_invalid")
    return certificates[0]

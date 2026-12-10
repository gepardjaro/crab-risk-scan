"""Verification of the OpenID Connect ID token returned by the Sign in with ChatGPT token endpoint.

The token arrives directly from the TLS-authenticated token endpoint (OpenID Connect Core 3.1.3.7 would accept TLS
server validation instead of the signature for that channel); the signature check follows OpenAI's guidance as
defence in depth. RS256 only (RSASSA-PKCS1-v1_5 with SHA-256): the signature is compared as the complete encoded
message, never parsed, so malformed paddings cannot be accepted. Keys come only from the fixed JWKS URL that the
caller fetches; an unknown `kid` triggers one refetch (key rotation). Claims follow OpenAI's examples: issuer,
audience and authorized party, expiry with 5 seconds of leeway, nonce and subject. Standard library only.
"""
import base64
import hashlib
import hmac
import json
import math
import re

ISSUER = "https://auth.openai.com"
LEEWAY = 5
TOKEN_LIMIT = 16 * 1024
# DER prefix of DigestInfo(SHA-256) in EMSA-PKCS1-v1_5 (RFC 8017 section 9.2, note 1).
DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_SEGMENT = re.compile(r"[A-Za-z0-9_-]*")


class InvalidToken(Exception):
    """The ID token is not acceptable. `reason` is a fixed token."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _decode(segment):
    if not _SEGMENT.fullmatch(segment) or len(segment) % 4 == 1:
        raise InvalidToken("malformed")
    raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:
        raise InvalidToken("malformed")  # non-canonical trailing bits
    return raw


def _unique(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise InvalidToken("malformed")
        document[key] = value
    return document


def _no_constant(name):
    raise InvalidToken("malformed")  # NaN and Infinity are not JSON


def _object(raw):
    """The JSON object of a token segment. Errors are raised outside the except block, so no exception context
    keeps the token's text."""
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        document = None
    if not isinstance(document, dict):
        raise InvalidToken("malformed")
    return document


def _integer(value):
    if not isinstance(value, str) or not value:
        raise InvalidToken("invalid_key")
    return int.from_bytes(_decode(value), "big")


def _select(jwks, kid):
    """The RSA public numbers of the single key named `kid`, None when absent; ambiguous or unusable keys fail."""
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise InvalidToken("invalid_key_set")
    matches = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
    if not matches:
        return None
    if len(matches) > 1:
        raise InvalidToken("ambiguous_key")
    key = matches[0]
    if key.get("kty") != "RSA" or key.get("use", "sig") != "sig" or key.get("alg", "RS256") != "RS256":
        raise InvalidToken("invalid_key")
    if "key_ops" in key and (not isinstance(key["key_ops"], list) or "verify" not in key["key_ops"]):
        raise InvalidToken("invalid_key")
    modulus, exponent = _integer(key.get("n")), _integer(key.get("e"))
    if not 2048 <= modulus.bit_length() <= 8192 or modulus % 2 == 0:
        raise InvalidToken("invalid_key")
    if not 3 <= exponent < 2 ** 32 or exponent % 2 == 0:
        raise InvalidToken("invalid_key")
    return modulus, exponent


def _signature_valid(message, signature, modulus, exponent):
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    encoded = pow(value, exponent, modulus).to_bytes(size, "big")
    digest = DIGEST_INFO + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
    return hmac.compare_digest(encoded, expected)


def _time(claims, name, required):
    value = claims.get(name)
    if value is None and not required:
        return None
    if type(value) not in (int, float) or not math.isfinite(value):
        raise InvalidToken(f"invalid_{name}")
    return value


def verify(token, *, keys, client_id, nonce, now, issuer=ISSUER):
    """The verified claims of `token`. `keys(force)` returns the JWKS document (force=True refetches)."""
    if not isinstance(token, str) or len(token) > TOKEN_LIMIT or token.count(".") != 2:
        raise InvalidToken("malformed")
    header_segment, payload_segment, signature_segment = token.split(".")
    header = _object(_decode(header_segment))
    if header.get("alg") != "RS256" or "crit" in header or "jku" in header or "jwk" in header or "x5u" in header:
        raise InvalidToken("unsupported_header")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid or len(kid) > 256:
        raise InvalidToken("unsupported_header")
    numbers = _select(keys(False), kid)
    if numbers is None:
        numbers = _select(keys(True), kid)
    if numbers is None:
        raise InvalidToken("unknown_key")
    if not _signature_valid(f"{header_segment}.{payload_segment}".encode("ascii"), _decode(signature_segment),
                            *numbers):
        raise InvalidToken("bad_signature")

    claims = _object(_decode(payload_segment))
    if claims.get("iss") != issuer:
        raise InvalidToken("invalid_iss")
    audience = claims.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience
    if not isinstance(audiences, list) or not audiences or not all(isinstance(a, str) for a in audiences) or \
            client_id not in audiences:
        raise InvalidToken("invalid_aud")
    if ("azp" in claims or len(audiences) > 1) and claims.get("azp") != client_id:
        raise InvalidToken("invalid_azp")
    expires, issued = _time(claims, "exp", True), _time(claims, "iat", True)
    not_before = _time(claims, "nbf", False)
    if expires <= now - LEEWAY:
        raise InvalidToken("expired")
    if issued > now + LEEWAY or (not_before is not None and not_before > now + LEEWAY):
        raise InvalidToken("not_yet_valid")
    expected = nonce.encode("utf-8")
    received = claims.get("nonce")
    if not isinstance(received, str) or not hmac.compare_digest(received.encode("utf-8"), expected):
        raise InvalidToken("invalid_nonce")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 512:
        raise InvalidToken("invalid_sub")
    if "sid" in claims and (not isinstance(claims["sid"], str) or not claims["sid"].strip()):
        raise InvalidToken("invalid_sid")
    return claims

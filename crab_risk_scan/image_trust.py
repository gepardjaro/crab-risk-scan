"""Opt-in, offline image signature and build provenance policy.

A trusted operator policy names Sigstore trust material and the signers, builders and build types it accepts.
Local Sigstore bundles and the BuildKit provenance an archive lists are untrusted evidence: each bundle is
verified once (`sigstore_verify`), then bound to each scanned image by its manifest digest, or, for signatures
the policy allows it for, by the digest of the content-addressed index that listed the image. Reports carry
fixed tokens, policy positions and key fingerprints only; never identities, builder strings, certificates,
statements or bundle bytes."""
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from . import sigstore_verify
from .evidence import network_path, reject_constant
from .image_config import SLSA, Statement, statement

MESSAGE = "invalid image trust policy (use a trusted file outside the checkout)"
TRUST_MESSAGE = ("invalid image trust material (use a Sigstore trusted root and ECDSA P-256 or P-384 PEM public "
                 "keys outside the checkout)")
BUNDLE_MESSAGE = "--image-trust-bundle expects local regular files of at most 1 MiB"
EXTRA_MESSAGE = "--image-trust-policy requires the image-trust extra"
POLICY_LIMIT = 64 * 1024
BUNDLE_LIMIT = sigstore_verify.BUNDLE_LIMIT
MAX_BUNDLES = 32
MAX_SIGNERS = 16  # per check
MAX_KEYS = 16
MAX_BUILDERS = 64  # builder_ids and build_types each
MAX_TEXT = 1024
CHECKS = ("signature", "provenance")
PREDICATES = {"signature": frozenset({"cosign-sign-v1", "message-signature"}),
              "provenance": frozenset(SLSA.values())}
# (check, evidence invalid) -> rule, severity and fixed message of the finding for a not_satisfied required check.
RULES = {
    ("signature", False): ("CRAB-IMGTRUST-001", "medium",
                           "No signature the image trust policy accepts covers this image digest. Sign the digest "
                           "with an allowed signer and supply the bundle."),
    ("signature", True): ("CRAB-IMGTRUST-002", "high",
                          "Signature evidence for this image failed verification or names a signer the image "
                          "trust policy does not allow. Re-sign the digest with an allowed signer."),
    ("provenance", False): ("CRAB-IMGTRUST-003", "medium",
                            "No authenticated build provenance the image trust policy accepts covers this image "
                            "digest. Publish signed SLSA provenance for the digest and supply the bundle."),
    ("provenance", True): ("CRAB-IMGTRUST-004", "high",
                           "Build provenance for this image failed verification, names a signer the image trust "
                           "policy does not allow or a builder it denies. Rebuild with an allowed builder."),
}


@dataclass(frozen=True)
class Check:
    required: bool
    signers: tuple  # sigstore_verify signers; their index is the position here and in `labels`
    labels: tuple  # report signer of each: {"policy_index": n} or {"key_sha256": hex}
    accept_index: bool = False
    builder_ids: frozenset | None = None
    build_types: frozenset | None = None


@dataclass(frozen=True)
class Policy:
    sha256: str  # of the policy file bytes
    trust: object  # sigstore_verify.Trust
    checks: dict  # check name -> Check, for the configured checks
    files: tuple  # resolved policy, trusted root and key paths

    def inside(self, folder):
        """True when the policy or trust material it names resolves inside `folder` (the ci workspace check)."""
        try:
            folder = Path(folder).resolve()
            return any(path.is_relative_to(folder) for path in self.files)
        except (OSError, ValueError, RuntimeError):
            return True


def available():
    """Whether the image-trust extra is installed. Never imports it."""
    return sigstore_verify.available()


def _read(path, limit):
    """Bytes of a local regular file of at most `limit` bytes. Raises OSError or ValueError."""
    if network_path(os.fspath(path)):
        raise ValueError("network path")
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("expected regular file")
    flags = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with open(path, "rb", opener=lambda p, f: os.open(p, f | flags)) as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("file replaced after inspection")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file size limit")
    return raw


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _object(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise ValueError("invalid image trust policy")
    return value


def _text(value):
    if (not isinstance(value, str) or not 0 < len(value) <= MAX_TEXT
            or any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in value)):
        raise ValueError("invalid image trust policy")
    return value


def _strings(value):
    if not isinstance(value, list) or not 0 < len(value) <= MAX_BUILDERS or len(set(map(_text, value))) != len(value):
        raise ValueError("invalid image trust policy")
    return frozenset(value)


def _trusted_path(value, root):
    """An absolute local path outside the scanned directory, resolved."""
    if not isinstance(value, str) or len(value) > 4096 or network_path(value) or not Path(value).is_absolute():
        raise ValueError("invalid image trust policy")
    path = Path(value).resolve()
    if path.is_relative_to(Path(root).resolve()):
        raise ValueError("invalid image trust policy")
    return path


def parse(doc, root):
    """(trusted root path or None, key paths, {check: (document, signers)}) of a policy document. Paths are
    resolved and outside `root`. Raises ValueError."""
    _object(doc, ("version",), ("trusted_root", *CHECKS))
    if type(doc["version"]) is not int or doc["version"] != 1 or not doc.keys() & set(CHECKS):
        raise ValueError("invalid image trust policy")
    trusted_root = _trusted_path(doc["trusted_root"], root) if "trusted_root" in doc else None
    keys, checks = [], {}
    for name in CHECKS:
        if name not in doc:
            continue
        optional = ("accept_index",) if name == "signature" else ("builder_ids", "build_types")
        check = _object(doc[name], ("required", "signers"), optional)
        if type(check["required"]) is not bool or type(check.get("accept_index", False)) is not bool:
            raise ValueError("invalid image trust policy")
        signers = check["signers"]
        if not isinstance(signers, list) or not 0 < len(signers) <= MAX_SIGNERS:
            raise ValueError("invalid image trust policy")
        parsed = []
        for signer in signers:
            if isinstance(signer, dict) and "key" in signer:
                parsed.append(_trusted_path(_object(signer, ("key",))["key"], root))
                keys.append(parsed[-1])
            else:
                parsed.append((_text(_object(signer, ("issuer", "identity"))["issuer"]), _text(signer["identity"])))
        if len(parsed) != len(set(parsed)):
            raise ValueError("invalid image trust policy")
        for key in ("builder_ids", "build_types"):
            if key in check:
                _strings(check[key])
        checks[name] = check, parsed
    keys = list(dict.fromkeys(keys))
    if len(keys) > MAX_KEYS:
        raise ValueError("invalid image trust policy")
    return trusted_root, keys, checks


def load(path, root):
    """The policy from a trusted local file outside the scanned directory `root`, with its trust material.
    Raises ValueError with a fixed message; never one naming a path or file content."""
    try:
        if network_path(os.fspath(path)):
            raise ValueError()
        resolved = Path(path).resolve()
        if resolved.is_relative_to(Path(root).resolve()):
            raise ValueError()
        raw = _read(path, POLICY_LIMIT)
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=reject_constant)
        trusted_root, keys, checks = parse(doc, root)
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        raise ValueError(MESSAGE) from None
    try:
        trust = sigstore_verify.Trust.load(trusted_root, keys)
    except (sigstore_verify.TrustError, OSError, ValueError):
        raise ValueError(TRUST_MESSAGE) from None
    configured = {}
    for name, (check, parsed) in checks.items():
        signers, labels = [], []
        for index, signer in enumerate(parsed):
            if isinstance(signer, Path):
                fingerprint = trust.key_sha256(signer)
                signers.append(sigstore_verify.KeySigner(index, fingerprint))
                labels.append({"key_sha256": fingerprint})
            else:
                signers.append(sigstore_verify.IdentitySigner(index, *signer))
                labels.append({"policy_index": index})
        configured[name] = Check(check["required"], tuple(signers), tuple(labels), check.get("accept_index", False),
                                 *(frozenset(check[k]) if k in check else None for k in ("builder_ids", "build_types")))
    return Policy(hashlib.sha256(raw).hexdigest(), trust, configured,
                  (resolved, *([trusted_root] if trusted_root else []), *keys))


def read_bundles(paths):
    """The bytes of each --image-trust-bundle file, in order. Bundles are untrusted evidence; they may live
    anywhere local. Raises ValueError with a fixed message."""
    if len(paths) > MAX_BUNDLES:
        raise ValueError(f"at most {MAX_BUNDLES} image trust bundles are supported")
    try:
        return [_read(path, BUNDLE_LIMIT) for path in paths]
    except (OSError, ValueError):
        raise ValueError(BUNDLE_MESSAGE) from None


@dataclass
class Evidence:
    """A loaded policy and its bundles, each verified once per scan."""
    policy: Policy
    results: list  # sigstore_verify.Result of each bundle, in flag order

    @classmethod
    def verify(cls, policy, bundles):
        return cls(policy, [sigstore_verify.verify(raw, policy.trust) for raw in bundles])


def _builder(check, claims):
    if check.builder_ids is None and check.build_types is None:
        return "unconstrained"
    allowed = isinstance(claims, Statement) and all(
        accepted is None or value in accepted
        for accepted, value in ((check.builder_ids, claims.builder_id), (check.build_types, claims.build_type)))
    return "allowed" if allowed else "denied"


def _check_of(result):
    """The check a bundle is evidence for, or None (another predicate type, or content too malformed to tell)."""
    return next((name for name, predicates in PREDICATES.items() if result.predicate in predicates), None)


def _bundle_item(ordinal, result, name, check, digest, parents):
    """The evidence row of one bundle for an image, or None when the bundle is not evidence for it."""
    subjects = set(result.subjects)
    if digest in subjects:
        bound = "manifest"
    elif name == "signature" and check.accept_index and subjects & parents:
        bound = "index"  # signature only: an index-level claim never establishes who built a child
    else:
        return None
    item = {"source": f"bundle-{ordinal}", "kind": result.kind, "status": result.status, "reason": result.reason,
            "predicate": result.predicate, "signer": None, "bound": bound}
    if result.key_sha256 is not None:
        item["signer"] = {"key_sha256": result.key_sha256}
    if name == "provenance":
        item["subject"] = "matched"
        if result.statement is not None:
            try:
                claims = statement(result.statement)
            except ValueError:
                claims = None
            item["builder"] = _builder(check, claims)
    if result.status == "verified":
        index = result.matches(check.signers)
        if index is None:
            item.update(status="invalid", reason="signer_not_allowed")
        else:
            item["signer"] = dict(check.labels[index])
            if name == "provenance" and item.get("builder") not in ("allowed", "unconstrained"):
                item.update(status="invalid", reason="builder_denied")
    return item


def _archive_items(check, digest, attestations):
    items = []
    for _, claims in attestations.statements:
        item = {"source": "archive", "kind": "statement", "status": "unverifiable", "reason": claims,
                "predicate": None, "signer": None, "bound": "manifest"}
        if isinstance(claims, Statement):
            item.update(status="unsigned", reason=None, predicate=claims.predicate,
                        subject="matched" if digest in claims.subjects else "mismatch",
                        builder=_builder(check, claims))
        items.append(item)
    return items


def _outcome(items, incomplete):
    """(outcome, reason) of one check over its bound evidence."""
    if any(item["status"] == "verified" for item in items):
        return "verified", None
    unverifiable = [item["reason"] for item in items if item["status"] == "unverifiable"]
    if unverifiable or incomplete:
        return "undetermined", unverifiable[0] if unverifiable else incomplete
    invalid = [item["reason"] for item in items if item["status"] == "invalid"]
    if invalid:
        return "not_satisfied", invalid[0]
    return "not_satisfied", "unsigned_only" if items else "missing"


def _image(evidence, image):
    """(trust row, findings, undetermined reasons of required checks, bound bundle ordinals) of one image."""
    policy = evidence.policy
    manifest = image.kind == "manifest" and image.attestations is not None
    parents = set()
    if manifest:
        parents = {parent for parent in image.attestations.parents if parent} | (
            {image.index_digest} if image.index_digest else set())
    row = {"verdict": "satisfied", "policy_sha256": policy.sha256}
    rows, findings, undetermined, bound = [], [], [], set()
    for name, check in policy.checks.items():
        items, incomplete = [], None
        if manifest:
            for ordinal, result in enumerate(evidence.results, 1):
                if _check_of(result) == name and result.subjects:
                    item = _bundle_item(ordinal, result, name, check, image.digest, parents)
                    if item is not None:
                        items.append(item)
                        bound.add(ordinal)
            if name == "provenance":
                items += _archive_items(check, image.digest, image.attestations)
                incomplete = image.attestations.incomplete
            outcome, reason = _outcome(items, incomplete)
        else:
            # A Docker save archive has no manifest digest; a config digest never stands in for one.
            outcome, reason = "undetermined", "manifest_digest_unavailable"
        row[name] = {"required": check.required, "outcome": outcome} | ({"reason": reason} if reason else {})
        rows += items
        if not check.required or outcome == "verified":
            continue
        if outcome == "undetermined":
            undetermined.append(reason)
            continue
        invalid = reason not in ("missing", "unsigned_only")
        rule, severity, message = RULES[name, invalid]
        findings.append({"rule": rule, "severity": severity, "message": message, "path": None, "line": None,
                         "image_digest": image.digest,
                         "image_trust": {"check": name, "outcome": outcome, "reason": reason}})
    outcomes = [row[name]["outcome"] for name, check in policy.checks.items() if check.required]
    row["verdict"] = ("not_satisfied" if "not_satisfied" in outcomes
                      else "undetermined" if "undetermined" in outcomes else "satisfied")
    row["evidence"] = rows
    return row, findings, undetermined, bound


def assess(evidence, images, local):
    """Record trust for each (report row, verified image) pair: `row["trust"]`, findings, errors for required
    checks that stay undetermined and the `container_coverage["image-trust"]` scope.

    Call after every archive was read, so the image carries the evidence of every occurrence of its digest."""
    scope = {"status": "skipped", "targets": 0, "findings": 0, "reasons": ["not_applicable"], "unbound": 0}
    reasons, used = set(), set()
    for row, image in images:
        row["trust"], findings, undetermined, bound = _image(evidence, image)
        local["findings"].extend(findings)
        scope["targets"] += 1
        scope["findings"] += len(findings)
        reasons.update(undetermined)
        used |= bound
    for ordinal, result in enumerate(evidence.results, 1):
        if ordinal not in used and result.status == "unverifiable" and (_check_of(result) is None
                                                                         or not result.subjects):
            # Evidence CRAB cannot attribute to an image: the scan cannot rule out that it was the proof.
            reasons.add(result.reason)
    scope["unbound"] = len(evidence.results) - len(used)
    if images or reasons:
        scope.update(status="partial" if reasons else "complete", reasons=sorted(reasons))
    local["container_coverage"]["image-trust"] = scope
    local["errors"].extend({"producer": "crab", "reason": "image_trust_undetermined." + reason}
                           for reason in sorted(reasons))

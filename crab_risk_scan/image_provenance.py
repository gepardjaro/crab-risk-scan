"""Layer evidence from verified local archives, never build commands or guessed source locations."""
import re

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ORIGINS = ("inherited", "build_changed", "application", "unknown")


def history_indices(config, count):
    """OCI history can include metadata-only entries; map only an exact nonempty-layer count."""
    history = config.get("history")
    if not isinstance(history, list) or len(history) > 4096:
        return {}
    indices = []
    for index, row in enumerate(history):
        if not isinstance(row, dict) or any(
                k.casefold() == "empty_layer" and k != "empty_layer" for k in row):
            return {}
        empty = row.get("empty_layer", False)
        if type(empty) is not bool:
            return {}
        if not empty:
            indices.append(index)
    return dict(enumerate(indices)) if len(indices) == count else {}


def evidence(archive, reported, package_kind):
    """Match Trivy's layer identifier(s) to one verified layer. The private export is uncompressed,
    so a reported Digest can equal the DiffID as well as the original stored digest.
    Never retain an unverified producer digest, file name, build command or history text."""
    result = {"status": "unknown", "package_kind": package_kind}
    if archive is None:
        return dict(result, reason="archive_not_verified")
    result["platform"] = archive.platform
    if not isinstance(reported, dict) or not any(reported.get(k) for k in ("Digest", "DiffID")):
        return dict(result, reason="layer_not_reported")
    candidates = list(archive.layers)
    methods = []
    for field in ("DiffID", "Digest"):
        value = reported.get(field)
        if value in (None, ""):
            continue
        if not isinstance(value, str) or not DIGEST.fullmatch(value):
            return dict(result, reason="layer_invalid")
        if field == "DiffID":
            candidates = [layer for layer in candidates if layer["diff_id"] == value]
            methods.append("diff_id")
        else:
            candidates = [layer for layer in candidates if value in (layer["stored_digest"], layer["diff_id"])]
            methods.append("digest")
    if not candidates:
        return dict(result, reason="layer_mismatch")
    if len(candidates) != 1:
        return dict(result, status="ambiguous", reason="layer_ambiguous")
    return dict(result, status="matched", **candidates[0], evidence=methods)


def merge_evidence(a, b):
    """A deduplicated observation must not pretend to have a unique origin if inputs disagree."""
    if a == b:
        return a
    row = {"status": "ambiguous", "reason": "layer_conflict", "package_kind": "unknown"}
    if a and b:
        if a.get("package_kind") == b.get("package_kind"):
            row["package_kind"] = a["package_kind"]
        if a.get("platform") and a.get("platform") == b.get("platform"):
            row["platform"] = a["platform"]
    return row


def base_evidence(candidate, base, expected):
    """The operator pins the base archive by digest. A verified ordered DiffID prefix is required.
    A same-platform nonprefix (including a multi-stage copy or squashed build) proves no inheritance."""
    row = {"status": "unverified", "expected_digest": expected}
    if base is None or base.digest != expected:
        return dict(row, reason="base_identity_mismatch")
    row.update(image_digest=base.digest, identity=base.kind, platform=base.platform)
    if base.platform != candidate.platform or not base.platform.startswith("linux/"):
        return dict(row, reason="base_platform_mismatch")
    old = [layer["diff_id"] for layer in base.layers]
    new = [layer["diff_id"] for layer in candidate.layers]
    if new[:len(old)] != old:
        return dict(row, reason="base_not_prefix")
    return dict(row, status="verified", prefix_layers=len(old))


def classify(layer, base):
    """Suggest remediation responsibility, not an actual CODEOWNER or proof of a package's build command."""
    if not base:
        return {"status": "unknown", "reason": "base_not_supplied", "suggested_owner": "unassigned"}
    if base.get("status") != "verified":
        return {"status": "unknown", "reason": base.get("reason", "base_unverified"),
                "suggested_owner": "unassigned"}
    if not layer or layer.get("status") != "matched" or layer.get("platform") != base.get("platform"):
        return {"status": "unknown", "reason": "layer_unverified", "suggested_owner": "unassigned"}
    if layer["index"] < base["prefix_layers"]:
        status, owner = "inherited", "base-image-maintainer"
    elif layer["package_kind"] == "lang-pkgs":
        status, owner = "application", "application-maintainer"
    elif layer["package_kind"] == "os-pkgs":
        status, owner = "build_changed", "image-maintainer"
    else:
        return {"status": "unknown", "reason": "package_kind_unknown", "suggested_owner": "unassigned"}
    return {"status": status, "base_digest": base["image_digest"], "suggested_owner": owner}


def labels(finding):
    """Only fixed labels, verified digests and integer indices; never history commands."""
    result = []
    layer = finding.get("image_layer")
    if layer:
        if layer["status"] == "matched":
            result.append(f"Layer {layer['index']} (DiffID {layer['diff_id']}; stored {layer['stored_digest']})")
            if "history_index" in layer:
                result.append(f"OCI history index {layer['history_index']}")
        else:
            result.append(f"Layer {layer['status']} ({layer.get('reason', 'unknown')})")
    origin = finding.get("image_origin")
    if origin:
        result.append(f"Origin {origin['status']}; suggested owner {origin['suggested_owner']}"
                      + (f"; base {origin['base_digest']}" if "base_digest" in origin else "")
                      + (f"; {origin['reason']}" if "reason" in origin else ""))
    return result

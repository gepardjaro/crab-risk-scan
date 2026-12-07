"""Inspect the configured runtime user of an image without unpacking layers."""
import re
from pathlib import Path

from .image_archive import ArchiveError, _struct, open_archive


def runtime_user(config):
    """(configured root, incomplete reason) from a verified image configuration. Raises ArchiveError when a
    field name is ambiguous."""
    if config.get("os") != "linux":
        return False, "image_platform_unsupported"
    user = _struct(config.get("config", {})).get("User", "")
    if user == "":
        return True, None
    if isinstance(user, str) and len(user) <= 256:
        uid, separator, group = user.partition(":")
        if not separator or (re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", group) and
                             (not group.isdecimal() or int(group) < 2**31)):
            if uid == "root":
                return True, None
            if re.fullmatch(r"[0-9]+", uid):
                number = int(uid)
                if number < 2**31:
                    return number == 0, None
    # Non-root *names* may alias UID 0. No account or environment resolution.
    return False, "image_user_unknown"


def inspect_image(path: str | Path, *, platform=None, ref=None) -> tuple[str | None, bool, str | None]:
    """Return (verified image digest, configured root, incomplete reason).

    A false root flag is a non-root verdict only when the reason is None. Supports the Docker and OCI image
    archives that `image_archive.open_archive` reads; layers are never read.
    """
    try:
        with open_archive(path, platform=platform, ref=ref) as archive:
            root, reason = runtime_user(archive.config)
            return archive.identity.image_digest, root, reason
    except ArchiveError as exc:
        return None, False, exc.reason

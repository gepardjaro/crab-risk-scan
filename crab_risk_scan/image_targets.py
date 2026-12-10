"""Static image inventory. No shell, daemon, registry or ambient variable lookup."""
import re

_REFERENCE = re.compile(
    r"(?:(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::[0-9]+)?/)?"
    r"[a-z0-9]+(?:[._/-]+[a-z0-9]+)*(?::[\w][\w.-]{0,127})?(?:@sha256:[a-f0-9]{64})?", re.ASCII)
_VARIABLE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:(:-|-)([^{}$]*))?\})", re.ASCII)
PLATFORM_PART = re.compile(r"[a-z0-9_.-]{1,32}")
_PLATFORM = re.compile("{0}/{0}(?:/{0})?".format(PLATFORM_PART.pattern))
_LIMIT = 4096


def parse_platform(value):
    """`all` or a canonical `os/arch[/variant]` request. Raises ValueError with a fixed message."""
    if value == "all":
        return value
    parts = value.split("/") if isinstance(value, str) else []
    if len(parts) not in (2, 3) or not all(PLATFORM_PART.fullmatch(part) for part in parts):
        raise ValueError("invalid image platform")
    return value


def platform_key(os_name, architecture, variant=None):
    """Comparable platform. The only equivalence is arm64 without a variant = arm64/v8 (no host aliases)."""
    if architecture == "arm64" and variant is None:
        variant = "v8"
    return os_name, architecture, variant


def _platform_parts(value):
    try:
        parse_platform(value)
    except ValueError:
        return None
    if value == "all":
        return None
    parts = value.split("/")
    return parts[0], parts[1], parts[2] if len(parts) == 3 else None


def platform_matches(request, candidate):
    """Whether a requested `os/arch[/variant]` selects a candidate platform. A request without a variant
    matches every variant; any other value (for example the legacy `unsupported`) matches only itself."""
    wanted, offered = _platform_parts(request), _platform_parts(candidate)
    if wanted is None or offered is None:
        return request == candidate
    if wanted[:2] != offered[:2]:
        return False
    return wanted[2] is None or platform_key(*wanted) == platform_key(*offered)


def reference(value):
    if (isinstance(value, str) and 0 < len(value) <= 512 and "//" not in value
            and "/../" not in value and "/./" not in value and _REFERENCE.fullmatch(value)):
        return value
    return None


def _expand(value, defaults):
    """Resolve only literal defaults, with bounded expansion."""
    if len(value) > 512:
        return None
    parts, end, size = [], 0, 0
    for match in _VARIABLE.finditer(value):
        name, braced, operator, fallback = match.groups()
        replacement = defaults.get(name or braced)
        if replacement is None or (operator == ":-" and not replacement):
            replacement = fallback
        if replacement is None:
            return None
        size += len(replacement)
        if size > 512:
            return None
        parts.extend((value[end:match.start()], replacement))
        end = match.end()
    result = "".join(parts) + value[end:]
    return result if "$" not in result and len(result) <= 512 else None


def _tag_key(ref):
    parts = ref.split("/")
    if len(parts) == 1 or (parts[0] != "localhost" and not any(c in parts[0] for c in ".:")):
        parts.insert(0, "docker.io")
    if parts[0] == "docker.io" and len(parts) == 2:
        parts.insert(1, "library")
    if ":" not in parts[-1]:
        parts[-1] += ":latest"
    return "/".join(parts)


class Inventory:
    def __init__(self):
        self.targets = {}
        self.count = 0
        self.truncated = False

    def add(self, value, path, line, platform=None, **context):
        if self.count >= _LIMIT:
            self.truncated = True
            return
        self.count += 1
        ref = reference(value)
        if platform is not None and not _PLATFORM.fullmatch(platform):
            platform = "unknown"
        key = (ref, platform, None if ref else self.count)
        row = self.targets.setdefault(key, {
            "reference": ref, "platform": platform, "sources": [],
            "status": "unavailable" if ref and platform != "unknown" else "unresolved",
        })
        row["sources"].append(dict(path=path, line=line, **context))

    def compose(self, path, service, node, platform):
        """Record a service reference; False means a declared field is not a YAML string scalar."""
        def string_scalar(value):
            return (value.id == "scalar" and value.tag == "tag:yaml.org,2002:str"
                    and isinstance(value.value, str))

        valid_image = string_scalar(node)
        valid_platform = platform is None or string_scalar(platform)
        raw = node.value if valid_image else ""
        arch = None if platform is None else platform.value if valid_platform else "unknown"
        self.add(_expand(raw, {}), path, node.start_mark.line + 1, arch, service=service)
        return valid_image and valid_platform

    def dockerfile(self, path, source):
        defaults, aliases = {}, set()
        stage, escape, pending, platform = -1, "\\", [], None
        for number, raw in enumerate(source.splitlines(), 1):
            text = raw.strip()
            if not text or text.startswith("#"):
                if stage < 0 and re.fullmatch(r"#\s*escape\s*=\s*`", text, re.I):
                    escape = "`"
                continue
            if not pending:
                line = number
            if text.endswith(escape):
                pending.append(text[:-1])
                continue
            instruction, pending = "".join(pending) + text, []
            if "<<" in instruction:
                self.add(None, path, line, stage=max(stage, 0))
                return
            fields = instruction.split()
            keyword = fields.pop(0).upper()
            if keyword == "ARG" and stage < 0 and fields:
                name, sep, value = fields[0].partition("=")
                if sep:
                    defaults[name] = _expand(value.strip("\"'"), defaults) if len(fields) == 1 else None
            elif keyword == "FROM":
                stage += 1
                platform = None
                if fields and fields[0].lower().startswith("--platform="):
                    platform = _expand(fields.pop(0).split("=", 1)[1], defaults) or "unknown"
                base = _expand(fields[0], defaults) if fields else None
                if (base or "").lower() != "scratch" and (base or "").lower() not in aliases:
                    self.add(base, path, line, platform, stage=stage)
                if len(fields) == 3 and fields[1].lower() == "as":
                    aliases.add(fields[2].lower())
            elif keyword == "COPY":
                for flag in fields:
                    if not flag.startswith("--"):
                        break
                    if flag.lower().startswith("--from="):
                        value = flag.split("=", 1)[1]
                        if value.lower() not in aliases and not value.isdecimal():
                            self.add(value, path, line, platform, stage=max(0, stage))
                        break
        if pending:
            self.add(None, path, line, stage=max(stage, 0))

    def resolve(self, images, partial=()):
        """Match references to scanned images. `partial` holds the digests of indexes with a Linux or
        unidentified child that was not scanned: a reference without a platform may run that child, so it is
        `ambiguous` unless it names the scanned manifest itself."""
        by_digest, by_tag = {}, {}
        images = list(images)
        for image in images:
            if image.kind == "manifest":
                by_digest[image.digest] = [image]
        for image in images:
            # A reference to an index digest resolves to the scanned child of the requested platform.
            if getattr(image, "index_digest", None):
                by_digest.setdefault(image.index_digest, []).append(image)
            for tag in {_tag_key(t) for t in image.tags if "@" not in t}:
                by_tag.setdefault(tag, []).append(image)
        for row in self.targets.values():
            ref = row["reference"]
            if not ref or row["status"] == "unresolved":
                continue
            matches = by_digest.get(ref.split("@")[1], []) if "@" in ref else by_tag.get(_tag_key(ref), [])
            matches = [i for i in matches if not row["platform"] or platform_matches(row["platform"], i.platform)]
            if (len(matches) == 1 and not row["platform"] and not ref.endswith("@" + matches[0].digest)
                    and getattr(matches[0], "index_digest", None) in partial):
                row["status"] = "ambiguous"
            elif len(matches) == 1:
                image = matches[0]
                row.update(status="matched", image_digest=image.digest, platform=image.platform)
            elif len(matches) > 1:
                row["status"] = "ambiguous"
        return list(self.targets.values())

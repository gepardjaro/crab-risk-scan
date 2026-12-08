import sys
import unittest
from unittest.mock import patch

from crab_risk_scan.compose import (ComposeSettings, inspect_compose, is_compose, parse_admin_ports,
                                    parse_hardening, unevaluated_rules)
from crab_risk_scan.image_targets import Inventory

ALL = ComposeSettings(hardening=parse_hardening("all"))


def line_of(source, marker):
    return next(number for number, text in enumerate(source.splitlines(), 1) if marker in text)


def evidence(source, path="compose.yml", settings=None):
    hits, reasons = inspect_compose(source, path, settings)
    return sorted((h.rule, h.resource, h.line) for h in hits), reasons


def expected(source, *rows):
    return sorted((f"CRAB-COMPOSE-{rule}", service, marker if isinstance(marker, int) else line_of(source, marker))
                  for rule, service, marker in rows)


class ComposeTests(unittest.TestCase):
    def test_discovery(self):
        for path in ("demo/compose.yml", "compose.ci.yaml", "docker-compose.yaml", "docker-compose.override.yml"):
            self.assertTrue(is_compose(path), path)
        for path in ("compose.yml.txt", "compose/.yaml", "docker.yaml", "infrastructure.yml", "composed.yaml"):
            self.assertFalse(is_compose(path), path)

    def test_service_evidence_and_corrections(self):
        unsafe = """services:
  web:
    privileged: true
    volumes:
      - /var/run/docker.sock:/api.sock:ro
    network_mode: host
    cap_add: [NET_BIND_SERVICE, CAP_SYS_ADMIN]
  worker:
    volumes:
      - type: bind
        source: /run/docker.sock
        target: /api
        read_only: true
    pid: host
    cap_add:
      - SYS_PTRACE
"""
        hits, reasons = inspect_compose(unsafe, "compose.yml")
        self.assertEqual(reasons, [])
        self.assertEqual([(h.rule, h.resource, h.line) for h in hits], [
            ("CRAB-COMPOSE-001", "web", 3), ("CRAB-COMPOSE-002", "web", 5),
            ("CRAB-COMPOSE-003", "web", 6), ("CRAB-COMPOSE-004", "web", 7),
            ("CRAB-COMPOSE-002", "worker", 11), ("CRAB-COMPOSE-003", "worker", 14),
            ("CRAB-COMPOSE-004", "worker", 16),
        ])
        safe = """services:
  web:
    privileged: false
    volumes:
      - /var/run/app.sock:/var/run/docker.sock:ro
    network_mode: bridge
    cap_add: [NET_BIND_SERVICE]
  worker:
    volumes:
      - type: bind
        source: /run/app.sock
        target: /run/docker.sock
        read_only: true
    pid: private
    cap_drop:
      - ALL
"""
        self.assertEqual(inspect_compose(safe, "compose.yml"), ([], []))

    def test_service_scope_and_lookalikes(self):
        source = """x-template: {privileged: true}
services:
  app:
    build: {privileged: true}
    environment: {privileged: true, network_mode: host, PRIVATE: '${UNREAD}'}
    command: |
      services: {fake: {privileged: true}}
      cap_add: [ALL]
    volumes: [docker.sock:/var/run/docker.sock, /run/docker.sock]
    cap_drop: [ALL]
    network_mode: service:proxy
  proxy: {ipc: shareable}
volumes: {docker.sock: {}}
"""
        self.assertEqual(inspect_compose(source, "docker-compose.yaml"), ([], []))

    def test_inline_service_and_namespaces(self):
        hits, reasons = inspect_compose("services: {proxy: {uts: host, cgroup: host, userns_mode: host, ipc: host}}", "compose.yml")
        self.assertEqual(reasons, [])
        self.assertEqual([h.rule for h in hits], ["CRAB-COMPOSE-003"] * 4)
        self.assertTrue(all(h.resource == "proxy" and h.line == 1 for h in hits))

    def test_named_pipe_source_and_windows_target(self):
        source = r"""services:
  pipe:
    volumes:
      - '\\.\pipe\docker_engine:\\.\pipe\docker_engine:ro'
      - {type: npipe, source: '//./pipe/docker_engine', target: '//./pipe/daemon'}
      - 'C:\Data:C:\app:ro'
"""
        hits, reasons = inspect_compose(source, "compose.yml")
        self.assertEqual(reasons, [])
        self.assertEqual([(h.rule, h.line) for h in hits], [("CRAB-COMPOSE-002", 4), ("CRAB-COMPOSE-002", 5)])

    def test_unresolved_siblings_preserve_evidence_without_echoing_input(self):
        source = """x-base: &base {privileged: true}
include: [not-opened.yml]
services:
  worker:
    <<: *base
    pid: host
    cap_add: [CAP_SYS_MODULE, '${PRIVATE_CANARY}']
    privileged: !reset null
    volumes: ['${PRIVATE_CANARY}:/run/docker.sock']
  invalid./PRIVATE_CANARY: {privileged: true}
"""
        hits, reasons = inspect_compose(source, "compose.override.yml")
        self.assertEqual(sorted(h.rule for h in hits), ["CRAB-COMPOSE-003", "CRAB-COMPOSE-004"])
        self.assertEqual(reasons, ["compose_interpolation.line-7", "compose_interpolation.line-9",
                                   "compose_invalid.invalid_service_name.line-10", "compose_override.custom_tag.line-8",
                                   "compose_override.include.line-2", "compose_override.override_file"])
        self.assertNotIn("PRIVATE_CANARY", repr((hits, reasons)))

    def test_interpolation_is_not_resolved_from_scanner_environment(self):
        with patch.dict("os.environ", {"CRAB_TEST_RISK": "false"}):
            for field in ("privileged: $CRAB_TEST_RISK", "cap_add: ['${CRAB_TEST_RISK:-ALL}']",
                          "network_mode: ${CRAB_TEST_RISK}", "volumes: [{type: '${CRAB_TEST_RISK}', target: /app}]"):
                with self.subTest(field=field):
                    self.assertEqual(inspect_compose("services:\n  app:\n    " + field, "compose.yml"),
                                     ([], ["compose_interpolation.line-3"]))

    def test_only_referenced_indirect_volumes_are_incomplete(self):
        declarations = """
volumes:
  daemon:
    driver: local
    driver_opts: {type: none, o: bind, device: /var/run/docker.sock}
  shared: {external: true}
  plugin: {driver: example}
  cache:
"""
        for mount in ("daemon:/api:ro", "{type: volume, source: daemon, target: /api}", "shared:/api", "plugin:/api"):
            with self.subTest(mount=mount):
                source = f"services: {{worker: {{volumes: [{mount}]}}}}" + declarations
                self.assertEqual(inspect_compose(source, "compose.yaml"), ([], ["compose_indirect_volume"]))
        for mount, reasons in (("cache:/api", []), ("undeclared:/api", ["compose_invalid.undeclared_volume.line-1"])):
            source = f"services: {{worker: {{volumes: [{mount}]}}}}" + declarations
            self.assertEqual(inspect_compose(source, "compose.yaml"), ([], reasons))

    def test_overrides_are_not_silently_assumed_resolved(self):
        for field, reason in (("extends: {file: not-read.yml, service: other}", "extends"), ("volumes_from: [other]", "volumes_from"),
                              ("cap_add: !override [ALL]", "custom_tag"), ("<<: !reset {}", "tagged_merge")):
            with self.subTest(field=field):
                source = "services:\n  app:\n    " + field
                self.assertEqual(inspect_compose(source, "compose.yaml"), ([], [f"compose_override.{reason}.line-3"]))
        self.assertEqual(inspect_compose("services: {app: {privileged: false}}", "docker-compose.override.yml"),
                         ([], ["compose_override.override_file"]))
        self.assertEqual(inspect_compose("services: {}\ninclude:\n  - other.yml", "compose.yaml"), ([], ["compose_override.include.line-2"]))

    def test_short_syntax_bind_sources(self):
        # Compose binds a short-syntax source that starts with ".", "/" or "~" (#124).
        for mount in (".:/app", "..:/app", "~:/home", ".env:/app/.env", "./x:/app", "~/data:/data"):
            with self.subTest(mount=mount):
                self.assertEqual(inspect_compose(f"services: {{app: {{volumes: ['{mount}']}}}}", "compose.yml"), ([], []))
        for mount in (".run/docker.sock:/var/run/docker.sock", "~/docker.sock:/api.sock", "..:/run/docker.sock"):
            with self.subTest(mount=mount):
                hits, reasons = inspect_compose(f"services: {{app: {{volumes: ['{mount}']}}}}", "compose.yml")
                expected = [] if mount.startswith("..:") else ["CRAB-COMPOSE-002"]
                self.assertEqual(([h.rule for h in hits], reasons), (expected, []))

    def test_anchors_and_merge_keys_are_resolved_within_the_file(self):
        source = """x-base: &base
  privileged: true
  pid: host
x-caps: &caps [SYS_ADMIN]
x-mount: &mount {type: bind, source: /var/run/docker.sock}
x-nested: &nested
  <<: *base
  ipc: host
services:
  web:
    <<: *base
    cap_add: *caps
    volumes:
      - <<: *mount
        target: /api
  worker:
    pid: private
    <<: [*nested, {privileged: false, ipc: private}]
"""
        hits, reasons = inspect_compose(source, "compose.yml")
        self.assertEqual(reasons, [])
        # A merged value is reported where it is declared, under each service that uses it.
        self.assertEqual(sorted((h.resource, h.rule, h.line) for h in hits), [
            ("web", "CRAB-COMPOSE-001", 2), ("web", "CRAB-COMPOSE-002", 5), ("web", "CRAB-COMPOSE-003", 3),
            ("web", "CRAB-COMPOSE-004", 4), ("worker", "CRAB-COMPOSE-001", 2), ("worker", "CRAB-COMPOSE-003", 8),
        ])
        clean = """x-base: &base {privileged: true, network_mode: host}
x-safe: &safe {privileged: false}
x-meta: {"<<": *base}
services:
  app:
    privileged: false
    <<: [*safe, *base]
    network_mode: bridge
  later: &later {image: example}
  last:
    <<: *later
"""
        self.assertEqual(inspect_compose(clean, "compose.yml"), ([], []))

    def test_merge_key_spelling_and_tagged_sources(self):
        merged = "x-a: &a {privileged: true, cap_add: [SYS_ADMIN]}\nservices:\n  app:\n    "
        for key in ("!!merge <<", "!<tag:yaml.org,2002:merge> <<"):
            with self.subTest(key=key):
                hits, reasons = inspect_compose(merged + key + ": *a", "compose.yml")
                self.assertEqual(([h.rule for h in hits], reasons), (["CRAB-COMPOSE-001", "CRAB-COMPOSE-004"], []))
        mount = "x-m: &m {type: bind, source: /var/run/docker.sock}\nservices: {app: {volumes: [{!!merge <<: *m, target: /s}]}}"
        self.assertEqual([h.rule for h in inspect_compose(mount, "compose.yml")[0]], ["CRAB-COMPOSE-002"])
        # Compose reads a quoted or aliased << as a literal key, not a merge.
        for literal in ('services: {app: {"<<": {privileged: true}}}',
                        "x-k: &k <<\nservices:\n  app:\n    *k : {privileged: true}"):
            with self.subTest(literal=literal):
                self.assertEqual(inspect_compose(literal, "compose.yml"), ([], []))
        # A tagged merge source is a Compose directive: unresolved, and other services are still checked.
        for source in ("!reset null", "!reset", "!override {privileged: true}", "[*a, !reset {}]"):
            with self.subTest(source=source):
                text = f"x-a: &a {{privileged: true}}\nservices:\n  web: {{privileged: true}}\n  app:\n    <<: {source}\n"
                hits, reasons = inspect_compose(text, "compose.yml")
                self.assertEqual(([(h.resource, h.line) for h in hits], reasons), ([("web", 3)], ["compose_override.tagged_merge.line-5"]))

    def test_merge_tags_must_match_the_node_kind(self):
        # A standard tag that contradicts the merge node's kind leaves the merge unresolved: the service is not a
        # complete mapping, so hardening reports nothing for it, while the other service is still checked.
        web = [(f"CRAB-COMPOSE-{rule}", "web", 3) for rule in ("001", "012", "013", "014", "015")]
        for source in ("!!str {privileged: true}", "!!seq {privileged: true}", "!!map [*a]", "!!str [*a]",
                       "[*a, !!str {x: 1}]", "[*a, !!seq {x: 1}]"):
            with self.subTest(source=source):
                text = f"x-a: &a {{read_only: true}}\nservices:\n  web: {{privileged: true}}\n  app:\n    <<: {source}\n"
                self.assertEqual(evidence(text, settings=ALL), (web, ["compose_invalid.wrong_type.line-5"]))
        # Matching standard tags are ordinary merges.
        for source, rows in (("!!map {privileged: true}", [("001", 5), ("012", 4), ("013", 4), ("014", 4), ("015", 4)]),
                             ("!!seq [*a]", [("012", 4), ("014", 4), ("015", 4)]),
                             ("[*a, !!map {cap_add: [NET_ADMIN]}]", [("004", 5), ("012", 4), ("014", 4), ("015", 4)])):
            with self.subTest(source=source):
                text = f"x-a: &a {{read_only: true}}\nservices:\n  web: {{privileged: true}}\n  app:\n    <<: {source}\n"
                self.assertEqual(evidence(text, settings=ALL),
                                 (sorted(web + [(f"CRAB-COMPOSE-{rule}", "app", line) for rule, line in rows]), []))
        # A custom tag on the merge node or a member stays a Compose directive.
        for source in ("!reset {privileged: true}", "[*a, !override {x: 1}]"):
            with self.subTest(source=source):
                text = f"x-a: &a {{read_only: true}}\nservices:\n  web: {{privileged: true}}\n  app:\n    <<: {source}\n"
                self.assertEqual(evidence(text, settings=ALL), (web, ["compose_override.tagged_merge.line-5"]))

    def test_anchors_feed_hardening_and_image_discovery(self):
        source = """x-image: &image example/app:1
x-platform: &platform linux/arm64
x-hardened: &hardened
  image: *image
  platform: *platform
  security_opt: [no-new-privileges]
  read_only: true
  mem_limit: 512m
  cpus: "0.5"
services:
  merged:
    <<: *hardened
  overridden:
    <<: *hardened
    read_only: false
    image: example/other:2
  aliased: *hardened
  first:
    <<: [{image: *image}, *hardened]
    privileged: true
  bare:
    image: *image
  partly:
    <<: *hardened
    security_opt: ['${OPT}']
"""
        inventory = Inventory()
        hits, reasons = inspect_compose(source, "compose.yaml", ALL, inventory=inventory)
        self.assertEqual(sorted((h.rule, h.resource, h.line) for h in hits), expected(
            source, ("001", "first", "privileged: true"), ("013", "overridden", "read_only: false"),
            *((rule, "bare", "bare:") for rule in ("012", "013", "014", "015"))))
        self.assertEqual(reasons, ["compose_interpolation.line-25"])
        self.assertEqual(sorted(((t["reference"], t["platform"] or "", [(s["service"], s["line"]) for s in t["sources"]])
                                 for t in inventory.targets.values())), [
            ("example/app:1", "", [("bare", 1)]),
            ("example/app:1", "linux/arm64", [("merged", 1), ("aliased", 1), ("first", 1), ("partly", 1)]),
            ("example/other:2", "linux/arm64", [("overridden", 16)])])
        # Without hardening, the merged values still feed the default checks.
        self.assertEqual(evidence(source.replace("security_opt: [no-new-privileges]", "privileged: true")), (expected(
            source, ("001", "first", "privileged: true"), *(("001", service, 6) for service in
                                                            ("merged", "overridden", "aliased", "partly"))), [
            "compose_interpolation.line-25"]))

    def test_repeated_aliases_report_each_declaration_once(self):
        source = ("x-s: &s /var/run/docker.sock:/s\nx-c: &c SYS_ADMIN\nx-v: &v [" + ", ".join(["*s"] * 500) + "]\n"
                  "services:\n" + "".join(f"  s{i}: {{volumes: *v, cap_add: [*c, *c]}}\n" for i in range(20)))
        hits, reasons = inspect_compose(source, "compose.yml")
        self.assertEqual(reasons, [])
        self.assertEqual(sorted((h.rule, h.line) for h in hits if h.resource == "s0"),
                         [("CRAB-COMPOSE-002", 1), ("CRAB-COMPOSE-004", 2)])
        self.assertEqual(len(hits), 40)

    def test_windows_socket_sources(self):
        for mount in (r"'C:\Users\me\docker.sock:/var/run/docker.sock'", r"{type: bind, source: 'C:\x\docker.sock', target: /s}",
                      r"'\\host\share\docker.sock:/s'"):
            with self.subTest(mount=mount):
                hits, reasons = inspect_compose(f"services: {{app: {{volumes: [{mount}]}}}}", "compose.yml")
                self.assertEqual(([h.rule for h in hits], reasons), (["CRAB-COMPOSE-002"], []))

    def test_redefined_anchor_uses_the_latest_definition(self):
        source = "x-a: &a {privileged: false}\nx-b: &a {privileged: true}\nservices: {app: {<<: *a}}"
        hits, reasons = inspect_compose(source, "compose.yml")
        self.assertEqual(([(h.rule, h.line) for h in hits], reasons), ([("CRAB-COMPOSE-001", 2)], []))

    def test_unresolvable_merges_and_alias_bombs(self):
        for invalid, reason in (("x-a: &a {b: *a}\nservices: {}", "cyclic_alias.line-1"),
                                ("x-a: &a {<<: *a}\nservices: {}", "cyclic_alias.line-1"),
                                ("x-a: &a {}\nservices:\n  app: {<<: *a, <<: *a}", "repeated_merge_key.line-3"),
                                ("services: {app: {<<: 1}}", "merge_not_mapping.line-1"),
                                ("x-a: &a [x]\nservices:\n  app: {<<: *a}", "merge_not_mapping.line-1"),
                                ("services:\n  app: {<<: [{}, x]}", "merge_not_mapping.line-2")):
            with self.subTest(invalid=invalid):
                self.assertEqual(inspect_compose(invalid, "compose.yml"), ([], ["compose_invalid." + reason]))
        bomb = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
        bomb += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]" for i in range(1, 9)]
        bomb = "x-bomb:\n" + "".join(f"  {line}\n" for line in bomb) + "services: {app: {cap_add: *a8}}"
        self.assertEqual(inspect_compose(bomb, "compose.yml"), ([], ["compose_limit"]))
        deep = "x-0: &a0 {k: v}\n" + "".join(f"x-{i}: &a{i} {{k: *a{i - 1}}}\n" for i in range(1, 70)) + "services: {}"
        self.assertEqual(inspect_compose(deep, "compose.yml"), ([], ["compose_limit"]))

    def test_one_reason_per_detail_keeps_the_first_line(self):
        source = "services:\n  w:\n    cap_add:\n" + "".join(f"      - BOGUS{i}\n" for i in range(5000))
        self.assertEqual(inspect_compose(source, "compose.yml"), ([], ["compose_invalid.unknown_capability.line-4"]))
        source = "services:\n" + "".join(f"  s{i}: {{privileged: maybe}}\n" for i in range(12))
        self.assertEqual(inspect_compose(source, "compose.yml"), ([], ["compose_invalid.invalid_boolean.line-2"]))

    def test_malformed_documents_and_ambiguous_values(self):
        for invalid, reason in (("", "empty_document"), ("# only a comment\n", "empty_document"),
                                ("services:\n  app: [", "yaml_syntax.line-2"), ("services: []", "wrong_type.line-1"),
                                ("x-a: 1\nservices: {app: *undefined}", "undefined_alias.line-2"),
                                ("---\nservices: {}\n---\nservices: {}", "multiple_documents.line-3"),
                                ("services: {app: {privileged: {}}}", "wrong_type.line-1"),
                                ("services:\n  app:\n    privileged: false\n    privileged: true", "duplicate_key.line-4"),
                                ("services: {app: {pid: null}}", "null_value.line-1"),
                                ("services: {app: {pid: \"a\\x01\"}}", "control_character.line-1"),
                                ("services: {app: {pid: \"\\x07\"}}", "control_character.line-1"),
                                ("services: \x07", "unprintable_character"), ("version: '3'", "missing_value.line-1"),
                                ("services: {app: {cap_add: false}}", "wrong_type.line-1"),
                                ("services:\n  app:\n    cap_add: [BAD_CAP]", "unknown_capability.line-3"),
                                ("services: {app: {privileged: definitely}}", "invalid_boolean.line-1"),
                                ("services: {app: {pid: other}}", "invalid_namespace.line-1"),
                                ("services: {'bad/name': {}}", "invalid_service_name.line-1"),
                                ("services: {app: {volumes: [foo:bar]}}", "relative_target.line-1"),
                                ("services: {app: {volumes: [data]}}", "relative_target.line-1"),
                                ("services: {app: {volumes: ['/a:/b:bogus']}}", "unknown_mount_mode.line-1"),
                                ("services: {app: {volumes: ['/a:/b:c:d']}}", "invalid_mount.line-1"),
                                ("services: {app: {volumes: ['a b:/b']}}", "invalid_volume_name.line-1"),
                                ("services:\n  app:\n    volumes:\n      - type: bind\n        target: /run/docker.sock", "missing_value.line-4"),
                                ("services: {app: {volumes: [{type: bind, source: /a, target: rel}]}}", "relative_target.line-1"),
                                ("services: {app: {volumes: [{type: tmpfs, source: x, target: /a}]}}", "tmpfs_source.line-1"),
                                ("services: {app: {volumes: [{type: other, target: /a}]}}", "unknown_mount_type.line-1"),
                                ("services: {app: {volumes: [{type: volume, source: 'a b', target: /a}]}}", "invalid_volume_name.line-1")):
            with self.subTest(invalid=invalid):
                self.assertEqual(inspect_compose(invalid, "compose.yml"), ([], ["compose_invalid." + reason]))
        self.assertEqual(inspect_compose("services:\n  app: {volumes: ['data:/b']}\nvolumes: [data]", "compose.yml"),
                         ([], ["compose_invalid.undeclared_volume.line-2", "compose_invalid.wrong_type.line-3"]))

    def test_reasons_never_echo_keys_or_values(self):
        canary = "PRIVATE_CANARY"
        for source in (f"services: {{app: {{{canary}: 1, {canary}: 2}}}}", f"services: {{app: {{pid: {canary}}}}}",
                       f"services: {{app: {{cap_add: [{canary}]}}}}", f"services: {{app: {{privileged: {canary}}}}}",
                       f"services: {{'{canary}/x': {{}}}}", f"services: {{app: {{volumes: ['{canary} x:/a']}}}}",
                       f"services: {{app: {{volumes: [{{type: {canary}, target: /a}}]}}}}", f"services: {{app: !{canary} {{}}}}",
                       f"services: {{app: {{volumes: [{canary}:/a]}}}}", f"services: {{app: *{canary}}}",
                       f"services:\n  app: [{canary}", f"{canary}: \x07", f"services: {{app: {{<<: {canary}}}}}",
                       f"services: {{app: {{volumes: ['/a:/b:{canary}']}}}}", f"services: {{app: {{pid: \"{canary}\\x01\"}}}}"):
            with self.subTest(source=source):
                hits, reasons = inspect_compose(source, "compose.yml")
                self.assertTrue(reasons)
                self.assertNotIn(canary.lower(), repr(reasons).lower())
                for reason in reasons:
                    self.assertRegex(reason, r"^compose_(?:invalid|override)\.[a-z_]+(?:\.line-[1-9][0-9]*)?$")

    def test_limits_and_unavailable_parser(self):
        nested = "services: " + "[" * 80 + "]" * 80
        self.assertEqual(inspect_compose(nested, "compose.yml"), ([], ["compose_limit"]))
        with patch.dict(sys.modules, {"yaml": None}):
            self.assertEqual(inspect_compose("services: {}", "compose.yml"), ([], ["compose_parser_unavailable"]))

    def test_host_paths_and_runtime_sockets(self):
        source = r"""services:
  host:
    volumes:
      - /etc:/host/etc
      - /etc:/host/etc-ro:ro
      - /var/lib:/host/lib:rw
      - /:/host:ro
      - /var/run:/var/run:ro,rw
      - /run/containerd/containerd.sock:/c.sock:ro
      - /var/run/docker.sock:/api:rw
      - /etcetera:/x1
      - ./etc:/x2
      - ../../etc:/x3
      - /home/app:/app
      - 'C:\Windows\System32:C:\host:rw'
      - data:/var/run/docker.sock
      - /run/podman/podman.sock
      - /run:/run:rw,ro
      - ./runtime/crio.sock:/crio.sock
  long:
    use_api_socket: true
    volumes:
      - type: bind
        source: /var/lib/docker
        target: /docker
      - type: bind
        source: /proc
        target: /host/proc
        read_only: true
      - type: npipe
        source: '\\.\pipe\containerd-containerd'
        target: '\\.\pipe\containerd-containerd'
      - {type: bind, source: /run/user/1000, target: /xdg, read_only: true}
      - {type: bind, source: /run/docker.sock, target: /var/run/docker.sock}
  quiet:
    use_api_socket: false
    volumes: [/opt/data:/data, /var/log:/logs:ro, '/dev/shm:/dev/shm:ro']
volumes:
  data:
"""
        hits, reasons = evidence(source)
        self.assertEqual(reasons, [])
        self.assertEqual(hits, expected(
            source, ("005", "host", "/etc:/host/etc\n"[:-1] + "\n" if False else 4), ("005", "host", "/var/lib:"),
            ("006", "host", "/:/host:ro"), ("005", "host", "/var/run:/var/run"), ("006", "host", "containerd.sock:/c"),
            ("002", "host", "docker.sock:/api"), ("005", "host", "System32"), ("006", "host", "/run:/run:rw,ro"),
            ("006", "host", "./runtime/crio.sock"), ("002", "long", "use_api_socket: true"),
            ("005", "long", "source: /var/lib/docker"), ("006", "long", "source: '\\\\.\\pipe"),
            ("006", "long", "/run/user/1000"), ("002", "long", "source: /run/docker.sock")))
        # One finding per declaration: the Docker socket stays 002 and is never also a sensitive path.
        self.assertEqual(sum(rule == "CRAB-COMPOSE-002" for rule, _, _ in hits), 3)

    def test_lxd_socket_directories(self):
        source = """services:
  app:
    volumes:
      - /var/lib/lxd:/lxd:ro
      - /var/lib/lxd/:/lxd-rw
      - /var/snap/lxd/common/lxd:/snap-lxd:ro
      - {type: bind, source: /var/snap/lxd/common, target: /snap-common, read_only: true}
      - /var/snap/lxd:/snap:rw
      - /var/lib/lxd/unix.socket:/lxd.sock
      - /var/snap/lxd/common/lxd/unix.socket:/snap.sock:ro
      - /var/lib/lxd/../docker.sock:/api
      - /var/lib/lxdx:/x:ro
      - /var/lib/lxd/storage-pools:/pools:ro
      - /var/snap:/all-snaps:ro
"""
        self.assertEqual(evidence(source), (expected(
            source, ("006", "app", "/var/lib/lxd:/lxd:ro"), ("005", "app", "/var/lib/lxd/:"),
            ("006", "app", "common/lxd:/snap-lxd"), ("006", "app", "source: /var/snap/lxd/common,"),
            ("005", "app", "/var/snap/lxd:/snap:rw"), ("006", "app", "lxd/unix.socket:/lxd.sock"),
            ("006", "app", "lxd/unix.socket:/snap.sock"), ("002", "app", "docker.sock:/api")), []))

    def test_unresolved_mount_mode_keeps_definite_socket_evidence(self):
        source = """services:
  app:
    volumes:
      - {type: bind, source: /etc, target: /e, read_only: '${RO}'}
      - {type: bind, source: /run/crio/crio.sock, target: /c, read_only: '${RO}'}
      - {type: bind, source: /run, target: /r, read_only: '${RO}'}
"""
        self.assertEqual(evidence(source), (expected(source, ("006", "app", "crio.sock")), [
            "compose_interpolation.line-4", "compose_interpolation.line-5", "compose_interpolation.line-6"]))

    def test_devices_and_cgroup_rules(self):
        source = """services:
  dev:
    devices:
      - /dev/ttyUSB0:/dev/ttyUSB0
      - /dev/sda:/dev/xvda:r
      - /dev/fuse
      - vendor.com/device=gpu
      - {source: /dev/kvm}
      - source: /dev/net/tun
        target: /dev/net/tun
        permissions: rwm
      - '${DEVICE}:/dev/serial'
    device_cgroup_rules:
      - 'a *:* rwm'
      - 'c *:* r'
      - 'b 8:* rw'
      - 'c 189:* r'
      - 'c 189:2 rw'
      - 'c 1:3 mr'
  none:
    devices: []
    device_cgroup_rules: []
"""
        self.assertEqual(evidence(source), (expected(
            source, ("007", "dev", "ttyUSB0"), ("007", "dev", "xvda"), ("007", "dev", "/dev/fuse"),
            ("007", "dev", "vendor.com"), ("007", "dev", "/dev/kvm"), ("007", "dev", "source: /dev/net/tun"),
            ("007", "dev", "DEVICE"), ("008", "dev", "a *:*"), ("008", "dev", "c *:*"), ("008", "dev", "b 8:*")), []))
        for invalid, reason in (("devices: [/dev/sda:/dev/sda:rwx]", "invalid_device"), ("devices: [dev/sda]", "invalid_device"),
                                ("devices: [{target: /dev/x}]", "invalid_device"),
                                ("devices: [{source: /dev/x, mode: rw}]", "invalid_device"), ("devices: /dev/sda", "wrong_type"),
                                ("device_cgroup_rules: ['x 1:1 r']", "invalid_cgroup_rule"),
                                ("device_cgroup_rules: ['c 1:1']", "invalid_cgroup_rule")):
            with self.subTest(invalid=invalid):
                self.assertEqual(evidence("services:\n  app:\n    " + invalid), ([], [f"compose_invalid.{reason}.line-3"]))

    def test_disabled_isolation(self):
        source = """services:
  app:
    security_opt:
      - seccomp:unconfined
      - apparmor=unconfined
      - label:disable
      - label=disable
      - seccomp=profile.json
      - label=user:USER
      - label:type:spc_t
      - apparmor=docker-default
      - no-new-privileges:true
      - systempaths=unconfined
"""
        hits, reasons = inspect_compose(source, "compose.yml")
        self.assertEqual(reasons, [])
        self.assertEqual([(h.rule, h.line, h.severity) for h in hits], [("CRAB-COMPOSE-009", n, "medium") for n in (4, 5, 6, 7)])
        self.assertEqual([h.message.split()[3] for h in hits], ["seccomp", "AppArmor", "SELinux", "SELinux"])
        for invalid, reason in (("seccomp=", "invalid_security_opt"), ("disable", "invalid_security_opt"),
                                ("no-new-privileges:maybe", "invalid_boolean"), ("=unconfined", "invalid_security_opt")):
            with self.subTest(invalid=invalid):
                self.assertEqual(evidence(f"services: {{app: {{security_opt: ['{invalid}']}}}}"),
                                 ([], [f"compose_invalid.{reason}.line-1"]))

    def test_explicit_root_user(self):
        for user in ("root", "0", "'0:0'", "root:root", "'00'", "'0:${GID}'"):
            with self.subTest(user=user):
                self.assertEqual(evidence(f"services:\n  app:\n    user: {user}\n"), ([("CRAB-COMPOSE-010", "app", 3)], []))
        for user in ("'1000:0'", "app", "1000", "'1000:${GID}'", "nobody:nogroup"):
            with self.subTest(user=user):
                self.assertEqual(evidence(f"services:\n  app:\n    user: {user}\n"), ([], []))
        for user, reason in (("'${UID}'", "compose_interpolation.line-3"), ("'${UID}:0'", "compose_interpolation.line-3"),
                             ("'root:'", "compose_invalid.invalid_user.line-3"), ("':0'", "compose_invalid.invalid_user.line-3"),
                             ("a:b:c", "compose_invalid.invalid_user.line-3")):
            with self.subTest(user=user):
                self.assertEqual(evidence(f"services:\n  app:\n    user: {user}\n"), ([], [reason]))

    def test_admin_ports_by_interface(self):
        source = """services:
  ssh:
    ports:
      - "2222:22"
      - "22"
      - "0.0.0.0:2223:22"
      - "[::]:2224:22/tcp"
      - ":::2225:22"
      - "127.0.0.1:2226:22"
      - "::1:2227:22"
      - "[::1]:2228:22"
      - "192.0.2.10:2229:22"
      - "127.0.0.1::22"
      - "8080:80"
      - "22:8080"
      - "20-25:20-25"
      - "8000-9000:5900"
      - 6443
      - target: 3389
        published: "3389"
      - target: 3389
        host_ip: 127.0.0.1
      - {name: winrm, target: 5985, host_ip: "::"}
    expose: ["22", "2375"]
  hostnet:
    network_mode: host
    ports: ["22:22"]
  hostnet_reversed:
    ports: ["22:22"]
    network_mode: host
"""
        self.assertEqual(evidence(source), (expected(
            source, ("011", "ssh", '"2222:22"'), ("011", "ssh", '"22"'), ("011", "ssh", "0.0.0.0"),
            ("011", "ssh", "[::]:2224"), ("011", "ssh", ":::2225"), ("011", "ssh", "20-25"), ("011", "ssh", "8000-9000"),
            ("011", "ssh", "6443"), ("011", "ssh", "target: 3389"), ("011", "ssh", "winrm"),
            ("003", "hostnet", "network_mode: host"), ("003", "hostnet_reversed", 30)), []))

    def test_in_file_default_binding(self):
        source = """services:
  local:
    ports: ["22:22"]
  mixed:
    ports: ["2222:22"]
    networks: [default, public]
  public_only:
    ports: ["2223:22"]
    networks: {public: {}}
  bridged:
    ports: ["2224:22"]
    network_mode: bridge
networks:
  default:
    driver_opts:
      com.docker.network.bridge.host_binding_ipv4: "127.0.0.1"
  public: {}
"""
        self.assertEqual(evidence(source), (expected(
            source, ("011", "public_only", "2223"), ("011", "bridged", "2224")), ["compose_port_binding"]))
        # An unresolved binding leaves every service on that network unknown; it is not reported as mixed.
        interpolated = source.replace('"127.0.0.1"', "${BIND}")
        self.assertEqual(evidence(interpolated), (expected(
            interpolated, ("011", "public_only", "2223"), ("011", "bridged", "2224")), ["compose_interpolation.line-16"]))

    def test_admin_port_list_is_configurable(self):
        self.assertEqual(parse_admin_ports(" 8080, 9000-9001,22,23"), ((22, 23), (8080, 8080), (9000, 9001)))
        self.assertEqual(parse_admin_ports("none"), ())
        for invalid in ("", "0", "70000", "5-3", "x", "22,", "1-2-3"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_admin_ports(invalid)
        source = 'services: {app: {ports: ["8080:8080", "2222:22", "${HOST}:22", "1-65535:1-65535"]}}'
        custom = ComposeSettings(admin_ports=parse_admin_ports("8080,9000-9001"))
        self.assertEqual(evidence(source, settings=custom),
                         ([("CRAB-COMPOSE-011", "app", 1)] * 2, []))
        self.assertEqual(evidence(source, settings=ComposeSettings(admin_ports=())), ([], []))
        self.assertEqual(evidence(source), ([("CRAB-COMPOSE-011", "app", 1)] * 2, ["compose_interpolation.line-1"]))
        self.assertEqual(custom.recorded(), {"hardening": [], "admin_ports": ["8080", "9000-9001"]})
        self.assertIsNone(ComposeSettings().recorded())

    def test_unresolved_and_invalid_ports(self):
        for port, reasons in (('"${HOST}:80"', []), ('"${HOST}:22"', ["compose_interpolation.line-3"]),
                              ('"${P:-2222:22}"', ["compose_interpolation.line-3"]),
                              ('"8080:${TARGET}"', ["compose_interpolation.line-3"]),
                              ('"${IP}:2222:22"', ["compose_interpolation.line-3"]),
                              ("{target: '${T}'}", ["compose_interpolation.line-3"]),
                              ("{target: 22, host_ip: '${IP}'}", ["compose_interpolation.line-3"]),
                              ('"22/icmp"', ["compose_invalid.invalid_port.line-3"]),
                              ('"70000:22"', ["compose_invalid.invalid_port.line-3"]),
                              ('"2222-2223:22-24"', ["compose_invalid.invalid_port.line-3"]),
                              ('"localhost:22:22"', ["compose_invalid.invalid_address.line-3"]),
                              ('"99999999999999999999:22"', ["compose_invalid.invalid_port.line-3"]),
                              ("{target: 20-25}", ["compose_invalid.invalid_port.line-3"]),
                              ("{published: 22}", ["compose_invalid.missing_value.line-3"])):
            with self.subTest(port=port):
                source = f"x-port: &port '22:22'\nservices:\n  app: {{privileged: true, ports: [{port}]}}\n"
                self.assertEqual(evidence(source), ([("CRAB-COMPOSE-001", "app", 3)], reasons))
        # An aliased port is resolved and reported where the anchor declares it.
        source = "x-port: &port '22:22'\nservices:\n  app: {privileged: true, ports: [*port]}\n"
        self.assertEqual(evidence(source), ([("CRAB-COMPOSE-001", "app", 3), ("CRAB-COMPOSE-011", "app", 1)], []))

    def test_hardening_checks_are_opt_in(self):
        source = """services:
  bare:
    image: example/app
  explicit:
    security_opt: [no-new-privileges:false]
    read_only: false
    mem_limit: 0
    cpus: "0"
  hardened:
    security_opt: [no-new-privileges]
    read_only: true
    mem_limit: 512m
    cpu_quota: 50000
  deployed:
    security_opt: ["no-new-privileges=true"]
    read_only: "true"
    mem_limit: 1g
    deploy:
      resources:
        limits: {memory: 1024MiB, cpus: "0.5"}
        reservations: {memory: 1g}
  reserved:
    security_opt: [no-new-privileges:1, label=user:USER]
    read_only: true
    cpu_quota: -1
    deploy: {resources: {reservations: {memory: 1g, cpus: "1"}}}
"""
        self.assertEqual(evidence(source), ([], []))
        hits, reasons = inspect_compose(source, "compose.yml", ALL)
        self.assertEqual(reasons, [])
        self.assertEqual(sorted((h.rule, h.resource, h.line) for h in hits), expected(
            source, ("012", "bare", "bare:"), ("013", "bare", "bare:"), ("014", "bare", "bare:"), ("015", "bare", "bare:"),
            ("012", "explicit", "no-new-privileges:false"), ("013", "explicit", "read_only: false"),
            ("014", "explicit", "mem_limit: 0"), ("015", "explicit", 'cpus: "0"'),
            ("014", "reserved", "reserved:"), ("015", "reserved", "cpu_quota: -1")))
        self.assertEqual({h.severity for h in hits}, {"low"})
        only = inspect_compose(source, "compose.yml", ComposeSettings(hardening=parse_hardening("read-only")))[0]
        self.assertEqual({h.rule for h in only}, {"CRAB-COMPOSE-013"})
        for invalid in ("", "everything", "all,read-only", "read-only,,cpu-limit"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_hardening(invalid)

    def test_hardening_does_not_invent_absence(self):
        source = """x-base: &base {read_only: true}
services:
  merged:
    <<: *base
  aliased: *base
  extended:
    extends: {service: merged}
  duplicate:
    read_only: true
    read_only: false
    security_opt: ['${OPT}']
    mem_limit: ${MEM}
    cpus: 2
  reset:
    security_opt: [no-new-privileges]
    read_only: true
    deploy:
      resources:
        limits: !reset {}
  conflicting:
    security_opt: [no-new-privileges]
    read_only: true
    mem_limit: 1g
    cpus: 1
    deploy: {resources: {limits: {memory: 2g, cpus: "1"}}}
  normal:
    image: example/app
"""
        hits, reasons = evidence(source, settings=ALL)
        # A resolved merge or alias is a complete mapping: only read_only comes from the anchor.
        self.assertEqual(hits, expected(source, *(
            (rule, "normal", "normal:") for rule in ("012", "013", "014", "015")), *(
            (rule, service, f"{service}:") for service in ("merged", "aliased") for rule in ("012", "014", "015"))))
        self.assertEqual(reasons, ["compose_interpolation.line-11", "compose_interpolation.line-12",
                                   "compose_invalid.conflicting_limits.line-25", "compose_invalid.duplicate_key.line-10",
                                   "compose_override.custom_tag.line-19", "compose_override.extends.line-7"])
        override = "services:\n  app:\n    read_only: false\n"
        self.assertEqual(evidence(override, "docker-compose.override.yml", ALL),
                         ([("CRAB-COMPOSE-013", "app", 3)], ["compose_override.override_file"]))
        for value in ("mem_limit: lots", "mem_limit: -1", "cpus: -1", "cpus: 1.5.2", "cpu_quota: -2",
                      "mem_limit: 9999999999999999999999"):
            with self.subTest(value=value):
                source = f"services:\n  app:\n    security_opt: [no-new-privileges]\n    read_only: true\n    {value}\n"
                hits, reasons = evidence(source, settings=ALL)
                self.assertEqual(reasons, ["compose_invalid.invalid_resource_limit.line-5"])
                self.assertNotIn("CRAB-COMPOSE-014" if "mem" in value else "CRAB-COMPOSE-015", [h[0] for h in hits])

    def test_unresolved_new_fields_are_partial_without_echoing_input(self):
        for field in ("user: '${PRIVATE_CANARY}'", "security_opt: ['${PRIVATE_CANARY}']",
                      "device_cgroup_rules: ['${PRIVATE_CANARY}']", "ports: ['${PRIVATE_CANARY}:22']",
                      "volumes: ['/etc:/e:${PRIVATE_CANARY}']", "use_api_socket: ${PRIVATE_CANARY}"):
            with self.subTest(field=field):
                result = inspect_compose("services:\n  app:\n    " + field, "compose.yml")
                self.assertEqual(result, ([], ["compose_interpolation.line-3"]))
                self.assertNotIn("PRIVATE_CANARY", repr(result))
        self.assertEqual(evidence("x-u: &u root\nservices: {app: {user: *u, security_opt: [*u]}}"),
                         ([("CRAB-COMPOSE-010", "app", 1)], ["compose_invalid.invalid_security_opt.line-1"]))

    def test_comparison_scope_follows_recorded_settings(self):
        def report(settings):
            scope = {"status": "complete", "targets": 1, "findings": 0, "reasons": []}
            if settings is not None:
                scope["settings"] = settings
            return {"container_coverage": {"compose": scope}}

        hardening = ["crab/CRAB-COMPOSE-012", "crab/CRAB-COMPOSE-013", "crab/CRAB-COMPOSE-014", "crab/CRAB-COMPOSE-015"]
        enabled = {"hardening": ["read-only"], "admin_ports": ["22-23", "2375-2376", "2379-2380", "3389", "5900",
                                                               "5985-5986", "6443", "10250"]}
        self.assertEqual(unevaluated_rules(report(None), report(None)), set(hardening))
        self.assertEqual(unevaluated_rules(report(enabled), report(enabled)), set(hardening) - {"crab/CRAB-COMPOSE-013"})
        self.assertEqual(unevaluated_rules({}, report(enabled)), set(hardening) - {"crab/CRAB-COMPOSE-013"})
        ports = {"hardening": [], "admin_ports": ["22"]}
        self.assertEqual(unevaluated_rules(report(None), report(ports)), {*hardening, "crab/CRAB-COMPOSE-011"})
        for malformed in ({"hardening": "all", "admin_ports": []}, {"hardening": [], "admin_ports": ["0"]},
                          {"hardening": ["x"], "admin_ports": []}, [], {"hardening": []}):
            with self.subTest(malformed=malformed):
                self.assertEqual(unevaluated_rules(report(None), report(malformed)), {*hardening, "crab/CRAB-COMPOSE-011"})

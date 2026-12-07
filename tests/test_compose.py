import sys
import unittest
from unittest.mock import patch

from crab_risk_scan.compose import inspect_compose, is_compose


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

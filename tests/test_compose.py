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
        self.assertEqual(reasons, ["compose_interpolation.line-7", "compose_interpolation.line-9", "compose_invalid", "compose_override"])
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
        for mount, reasons in (("cache:/api", []), ("undeclared:/api", ["compose_invalid"])):
            source = f"services: {{worker: {{volumes: [{mount}]}}}}" + declarations
            self.assertEqual(inspect_compose(source, "compose.yaml"), ([], reasons))

    def test_overrides_are_not_silently_assumed_resolved(self):
        for field in ("extends: {file: not-read.yml, service: other}", "volumes_from: [other]",
                      "cap_add: !override [ALL]", "privileged: *inherited"):
            with self.subTest(field=field):
                source = "x-privileged: &inherited true\nservices:\n  app:\n    " + field
                self.assertEqual(inspect_compose(source, "compose.yaml"), ([], ["compose_override"]))
        self.assertEqual(inspect_compose("services: {app: {privileged: false}}", "docker-compose.override.yml"),
                         ([], ["compose_override"]))

    def test_malformed_documents_and_ambiguous_values(self):
        for invalid in ("", "services:\n  app: [", "services: []", "services: {app: *undefined}",
                        "---\nservices: {}\n---\nservices: {}", "services: {app: {privileged: {}}}",
                        "services: {app: {privileged: false, privileged: true}}", "services: {app: {pid: null}}",
                        "services: {app: {cap_add: false}}", "services: {app: {cap_add: [BAD_CAP]}}",
                        "services: {app: {privileged: definitely}}", "services: {app: {volumes: [foo:bar]}}",
                        "services: {app: {volumes: [{type: bind, target: /run/docker.sock}]}}"):
            with self.subTest(invalid=invalid):
                self.assertEqual(inspect_compose(invalid, "compose.yml"), ([], ["compose_invalid"]))

    def test_limits_and_unavailable_parser(self):
        nested = "services: " + "[" * 80 + "]" * 80
        self.assertEqual(inspect_compose(nested, "compose.yml"), ([], ["compose_limit"]))
        with patch.dict(sys.modules, {"yaml": None}):
            self.assertEqual(inspect_compose("services: {}", "compose.yml"), ([], ["compose_parser_unavailable"]))

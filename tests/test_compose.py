import sys
import unittest
from unittest.mock import patch

from crab_risk_scan.compose import (ComposeSettings, inspect_compose, is_compose, parse_admin_ports,
                                    parse_hardening, unevaluated_rules)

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
        for invalid in ("devices: [/dev/sda:/dev/sda:rwx]", "devices: [dev/sda]", "devices: [{target: /dev/x}]",
                        "devices: [{source: /dev/x, mode: rw}]", "devices: /dev/sda",
                        "device_cgroup_rules: ['x 1:1 r']", "device_cgroup_rules: ['c 1:1']"):
            with self.subTest(invalid=invalid):
                self.assertEqual(evidence("services:\n  app:\n    " + invalid), ([], ["compose_invalid"]))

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
        for invalid in ("seccomp=", "disable", "no-new-privileges:maybe", "=unconfined"):
            with self.subTest(invalid=invalid):
                self.assertEqual(evidence(f"services: {{app: {{security_opt: ['{invalid}']}}}}"), ([], ["compose_invalid"]))

    def test_explicit_root_user(self):
        for user in ("root", "0", "'0:0'", "root:root", "'00'", "'0:${GID}'"):
            with self.subTest(user=user):
                self.assertEqual(evidence(f"services:\n  app:\n    user: {user}\n"), ([("CRAB-COMPOSE-010", "app", 3)], []))
        for user in ("'1000:0'", "app", "1000", "'1000:${GID}'", "nobody:nogroup"):
            with self.subTest(user=user):
                self.assertEqual(evidence(f"services:\n  app:\n    user: {user}\n"), ([], []))
        for user, reason in (("'${UID}'", "compose_interpolation.line-3"), ("'${UID}:0'", "compose_interpolation.line-3"),
                             ("'root:'", "compose_invalid"), ("':0'", "compose_invalid"), ("a:b:c", "compose_invalid")):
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
                              ('"22/icmp"', ["compose_invalid"]), ('"70000:22"', ["compose_invalid"]),
                              ('"2222-2223:22-24"', ["compose_invalid"]), ('"localhost:22:22"', ["compose_invalid"]),
                              ('"99999999999999999999:22"', ["compose_invalid"]), ("{target: 20-25}", ["compose_invalid"]),
                              ("{published: 22}", ["compose_invalid"]), ("*port", ["compose_override"])):
            with self.subTest(port=port):
                source = f"x-port: &port '22:22'\nservices:\n  app: {{privileged: true, ports: [{port}]}}\n"
                self.assertEqual(evidence(source), ([("CRAB-COMPOSE-001", "app", 3)], reasons))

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
        self.assertEqual(hits, expected(source, *(
            (rule, "normal", "normal:") for rule in ("012", "013", "014", "015"))))
        self.assertEqual(reasons, ["compose_interpolation.line-11", "compose_interpolation.line-12", "compose_invalid",
                                   "compose_override"])
        override = "services:\n  app:\n    read_only: false\n"
        self.assertEqual(evidence(override, "docker-compose.override.yml", ALL),
                         ([("CRAB-COMPOSE-013", "app", 3)], ["compose_override"]))
        for value in ("mem_limit: lots", "mem_limit: -1", "cpus: -1", "cpus: 1.5.2", "cpu_quota: -2",
                      "mem_limit: 9999999999999999999999"):
            with self.subTest(value=value):
                source = f"services:\n  app:\n    security_opt: [no-new-privileges]\n    read_only: true\n    {value}\n"
                hits, reasons = evidence(source, settings=ALL)
                self.assertEqual(reasons, ["compose_invalid"])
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
                         ([], ["compose_override"]))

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

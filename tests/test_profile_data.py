"""Shipped policy profile mappings (#90): schema, identifier coverage, rule catalog and licensing guards."""
import hashlib
import json
import re
import unittest
from pathlib import Path

import jsonschema

from crab_risk_scan import (compose, dockerfile_build, image_config, image_reference_policy, image_secrets, reporting,
                            rules, runtime_bench)

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "crab_risk_scan/profile_data"
SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/profile-v1.schema.json").read_text(encoding="utf-8"))
PROFILES = {"cis-docker-1.6.0": 1, "owasp-docker-2026-12-05": 1}

# CIS Docker Benchmark 1.6.0 control numbering as Docker Bench for Security v1.6.0 reports it: section -> last
# check number (contiguous from 1). Section headers and the deprecated duplicate of 2.18 are not controls.
CIS_SECTIONS = {"1.1": 18, "1.2": 2, "2": 18, "3": 24, "4": 12, "5": 31, "6": 2, "7": 10}
CIS_IDS = {f"{section}.{n}" for section, last in CIS_SECTIONS.items() for n in range(1, last + 1)}
# Controls the benchmark itself labels manual review; CRAB must never call them automated.
CIS_MANUAL = set("1.2.1 1.2.2 2.1 2.8 2.17 4.2 4.3 4.4 4.7 4.8 4.9 4.10 4.11 4.12 5.8 5.17 5.18 5.23 5.27 5.29 "
                 "6.1 6.2 7.5 7.7 7.8 7.9 7.10".split())
# Docker Bench v1.6.0 checks that never report PASS (only INFO/NOTE), so they can never clear a control.
DBS_NEVER_PASS = set("1.2.1 2.1 4.2 4.3 4.4 4.8 4.10 4.11 4.12 5.22 5.23 5.27 6.1 6.2".split())
OWASP_COMMIT = "37d7d00051a92703698d026a7050ac01242f8feb"
OWASP_IDS = {f"RULE-{n}" for n in range(14)} | {"RULE-5a"}

# Dockerfile checks of the pinned Checkov 3.2.495 (engines.lock.json), read from checkov/dockerfile/checks/*.py and
# checkov/dockerfile/checks/graph_checks/*.json in the upstream wheel
# https://files.pythonhosted.org/packages/c5/de/e645fb240283975a33af54f9640e21fcdad1579226052b870e2cd20fc8b1/checkov-3.2.495-py3-none-any.whl
# (sha256 737f39cbab5987d49204cd5e62cfca72ffab3f01fa3314471624e1c4256268ac), also at
# https://github.com/bridgecrewio/checkov/tree/3.2.495/checkov/dockerfile/checks. Re-review mappings when the pin moves.
CHECKOV_VERSION = "3.2.495"
CHECKOV_DOCKERFILE = {f"CKV_DOCKER_{n}" for n in range(1, 12)} | {f"CKV2_DOCKER_{n}" for n in range(1, 18)}

# Truncated SHA-256 of the normalized CIS 1.6.0 check titles (Docker Bench v1.6.0 descriptions without the
# trailing "(Automated)"-style marker, section headers included) and of the OWASP cheat sheet rule headings at
# OWASP_COMMIT, as "<word count>:<hash>". Hashes, so the test does not redistribute the text it guards against.
TITLE_HASHES = frozenset((
    "2:0f794c2702b7973a 2:7ccf7efece2c9ea8 2:87b02636e1940e3b 3:15198a2abbe36173 3:9ec742856257e50f "
    "3:a9b39d9a8ed20cf5 3:fe62d452c208a9db 4:2c6aa6573540dfa6 4:683b86688e9b4ac0 4:effc32a28353573c "
    "4:f2686e0a20f0f980 5:129936cad4491bb8 5:3db46048b7ba15e5 5:6e21b0753188363e 5:76177885a936a67f "
    "5:89a9f28406bc7cd2 6:399e2ea76653fa23 6:3e0037018234fab5 6:5e5e18c75b26e595 6:68534e40d291196c "
    "6:77e9af0d55ec9879 6:aaced81b3d5c6fd3 6:df26f2dc20c3bd70 7:1586018ba908d312 7:3e0d0a1ea31d41f2 "
    "7:496fdb76ee49eb77 7:625b5096d769855e 7:991aadc1b77a5975 7:9e80af97f0602a6e 7:ab054cf26c8ad70d "
    "7:b7446329784a269f 7:b8489d01859b7eec 7:bb2bcbc091d7e3f7 7:c8f157001994e088 7:f150b0ed367f78c5 "
    "8:09b9034e9deb8b37 8:184c65d85c7696b9 8:3c1ba51f451c9d53 8:518b095adbbf371b 8:5ade96aa09a74da8 "
    "8:7fbb2e87bdffefdc 8:835b0e7b4e509ef0 8:93b43ce8582c4d8f 8:97d06e24ab01b738 8:9949d9b539549df1 "
    "8:bb0cad9685e2e3e5 8:cd771ab868f06b87 8:d4cd1daa8a115db3 8:daf1792894c99b6f 9:128b8a279a0e4fac "
    "9:219620207a265e55 9:32b599d8c539ce2c 9:3484ca595477c32a 9:5e96ba35afe99d33 9:67923d43d88f4118 "
    "9:6aed82a9c6ceabbe 9:8a3e40de04704427 9:91a22bae7aad9dea 9:96befdc05a23b4d4 9:abc51f4b91e32a78 "
    "9:ae5f9757a9f635de 9:b684ef49b77fde17 9:db9a4f5a6215d6f9 9:f2a0b8a70bcdc787 10:0c2454bc169ca174 "
    "10:207ebf6754e01d32 10:251298fda47f2b4f 10:2d71efd88e84a004 10:575870b16c98b169 10:66db77f8260f0f5b "
    "10:687cd32717dede35 10:7724d71ed1fa1ec6 10:81333277085ad9ac 10:9b7e955ad8e23d6d 10:a96168cf5ad898b7 "
    "10:abeffb1a24ac5c7a 10:b47d76e985db459e 10:b9549beba2afbf61 10:c71598a351269560 10:dcfe3e97d886957a "
    "10:e2325731adf20c9d 10:e310a142089470fb 10:e381e2f86ae385e6 10:f3fb7e45183de354 11:0cd01b6a941b3e70 "
    "11:1d04630dcedd638f 11:21e2f9fd6018c535 11:31453ee01e119fbb 11:3a67e78c26982a98 11:4d2a552fdec79bb1 "
    "11:4d962d79d1e135ab 11:5d0da6dd2dab5129 11:5dfce895f5252e39 11:6bd36d624bb8f76d 11:804fe26e0149b5ff "
    "11:83bee5b1beac8678 11:8756470bb23a3aa3 11:8b3bcbf0e4459714 11:d01d8cb03d2dbbc5 11:e6882c8932480630 "
    "12:09cc635f636c166c 12:1de112405d105aa5 12:29ee5cf1ab2f85db 12:2edaef696051bc2e 12:35c8af9113a8f433 "
    "12:4e4fe242256c035f 12:4f93b3a4b14b0f53 12:5235ef9ded52286b 12:601035443d46aaa8 12:81db3ed34391fa2d "
    "12:aa90fb5b55b32e19 12:b12735a14b807a55 12:b734b189dc2ec5cb 12:c1e36cad9433ba89 12:c36488428f579aaa "
    "12:d208773c0d871f8d 12:eb2f75299d011310 12:fafad9269c8e39d5 12:fbf407d1a62b3345 13:000f090145e3f4e7 "
    "13:5b56ecfa62df0902 13:6c6e11be2784dfb8 13:7bbad1f2b5d27cf0 13:7fd9016b80ccba77 13:88766dbe2aaf3321 "
    "13:9bfbd815a00a7286 13:d524b40210c7e304 13:d5c929e2f0b40232 13:f1b57444c8dccfc5 14:0ea03cd9ec224728 "
    "14:16c6ce630b41869e 14:19e8ba56c67489f5 14:3a347c348e6b9b7b 14:3cef7566a891227b 14:d306ef068459ce99 "
    "15:13c4953fe804836f 15:1b3c5f2c0367918d 15:36781a339d9514ca 15:5efd4edf7eb73ee8 15:7ff6553df2325406 "
    "16:e69a71f12b346d58").split())
HARDENING_RULES = {rule: name for name, rule in compose.HARDENING.items()}


def load(profile):
    return json.loads((DATA / f"{profile}.json").read_text(encoding="utf-8"))


def words(text):
    return re.sub(r"[^0-9a-z]+", " ", text.lower()).split()


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def crab_rules():
    """CRAB rule IDs from the modules' own rule tables and, where a module has none, from running the check."""
    catalog = set(dockerfile_build.RULES) | {f"CRAB-COMPOSE-{n}" for n in compose._SEVERITY}
    catalog |= {f"CRAB-IMGSEC-{name}" for name in image_secrets._PATTERNS}
    catalog |= {hit.rule for hit in rules.inspect_dockerfile("FROM scratch\nUSER root\n")[0]}
    catalog |= {rule for rule in reporting.BUILTIN_CWE if rule.startswith("CRAB-IMG-")}
    local = {"findings": [], "errors": [], "container_coverage": {}}
    settings = {"require_digest": True, "registries": ["registry.example"], "namespaces": None, "images": None}
    image_reference_policy.assess([{"reference": ref, "sources": [{"path": "Dockerfile", "line": 1, "stage": 0}]}
                                   for ref in ("alpine:3", None)], settings, local)
    catalog |= {finding["rule"] for finding in local["findings"]}
    return catalog


class ProfileDataTests(unittest.TestCase):
    def setUp(self):
        self.profiles = {profile: load(profile) for profile in PROFILES}

    def controls(self):
        for profile, doc in self.profiles.items():
            for control in doc["controls"]:
                yield profile, control

    def test_files_validate_and_are_pinned(self):
        jsonschema.Draft202012Validator.check_schema(SCHEMA)
        self.assertEqual({path.stem for path in DATA.glob("*.json")}, set(PROFILES))
        for profile, doc in self.profiles.items():
            jsonschema.Draft202012Validator(SCHEMA).validate(doc)
            self.assertEqual((doc["id"], doc["revision"]), (profile, PROFILES[profile]))
            self.assertIn("not a compliance determination", doc["notice"])
        cis, owasp = self.profiles["cis-docker-1.6.0"], self.profiles["owasp-docker-2026-12-05"]
        self.assertEqual(cis["source"]["version"], "1.6.0")
        self.assertEqual(owasp["source"]["commit"], OWASP_COMMIT)
        self.assertIn(f"/{OWASP_COMMIT}/cheatsheets/Docker_Security_Cheat_Sheet.md", owasp["source"]["url"])

    def test_schema_rejects_contract_violations(self):
        base = {"id": "4.1", "topic": "Container user", "assessment": "automated", "rules": ["crab/CRAB-CTR-001"],
                "evidence": [[{"scope": "dockerfile"}]], "remediation": "Fix it."}
        doc = self.profiles["cis-docker-1.6.0"]
        validator = jsonschema.Draft202012Validator(SCHEMA)

        def valid(control):
            return validator.is_valid({**doc, "controls": [control]})
        self.assertTrue(valid(base))
        for change in ({"rules": ["crab/CRAB-CTR-*"]}, {"rules": ["trivy/CVE-2024-0001"]},
                       {"evidence": [[{"checkov": "dockerfile"}]]}, {"evidence": []},
                       {"evidence": [[{"scope": "dockerfile", "settings": {"hardening": ["read-only"]}}]]},
                       {"evidence": [[{"scope": "compose", "settings": {"admin_ports": []}}]]},
                       {"assessment": "manual"}, {"assessment": "partial"},
                       {"assessment": "manual", "evidence": []},
                       {"topic": "A label of more than four words"}, {"extra": 1}):
            with self.subTest(change=change):
                self.assertFalse(valid({**base, **change}))
        self.assertTrue(valid({**base, "assessment": "partial", "evidence": []}))
        self.assertTrue(valid({**base, "assessment": "unsupported", "rules": [], "evidence": []}))

    def test_identifiers_complete_and_unique(self):
        for profile, expected in (("cis-docker-1.6.0", CIS_IDS), ("owasp-docker-2026-12-05", OWASP_IDS)):
            ids = [control["id"] for control in self.profiles[profile]["controls"]]
            self.assertEqual(len(ids), len(set(ids)), profile)
            self.assertEqual(set(ids), expected, profile)
        self.assertEqual(len(CIS_IDS), 117)

    def test_rules_exist(self):
        catalog = crab_rules()
        self.assertTrue({"CRAB-CTR-001", "CRAB-IMG-001", "CRAB-IMGREF-003"} <= catalog)
        lock = json.loads((ROOT / "crab_risk_scan/engines.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(lock["engines"]["checkov"]["version"].split("+")[0], CHECKOV_VERSION)
        for profile, control in self.controls():
            for rule in control["rules"]:
                producer, _, name = rule.partition("/")
                with self.subTest(profile=profile, control=control["id"], rule=rule):
                    if producer == "crab":
                        self.assertIn(name, catalog)
                        self.assertFalse(name.startswith("CRAB-IMGTRUST-"))
                    elif producer == "checkov":
                        self.assertIn(name, CHECKOV_DOCKERFILE)
                    else:
                        self.assertEqual(producer, runtime_bench.PRODUCER)
                        self.assertIn(name.removeprefix("DBS-"), CIS_IDS)

    def test_evidence_semantics(self):
        for profile, control in self.controls():
            with self.subTest(profile=profile, control=control["id"]):
                sets = control["evidence"]
                if control["assessment"] != "automated":
                    self.assertEqual(sets, [])
                    if control["assessment"] != "partial":
                        self.assertEqual(control["rules"], [])
                    continue
                self.assertTrue(any(all("checkov" not in req for req in group) for group in sets))
                hardening = {HARDENING_RULES[rule.partition("/")[2]] for rule in control["rules"]
                             if rule.partition("/")[2] in HARDENING_RULES}
                for group in sets:
                    for req in group:
                        if req.get("scope") in ("compose", "compose-rendered"):
                            # A hardening-only rule is evidence only when that check was enabled for the scan.
                            self.assertEqual(set(req.get("settings", {}).get("hardening", [])), hardening)
                        if req.get("scope") == "image-config":
                            self.assertIn({"image": "all"}, group)
                        if "runtime" in req:
                            check = req["runtime"]
                            self.assertTrue(runtime_bench.CHECK.fullmatch(check))
                            self.assertIn(check, CIS_IDS)
                            self.assertNotIn(check, DBS_NEVER_PASS)
                            # A WARN for the clearing check must surface as a finding of the same control.
                            self.assertIn(f"docker-bench-security/DBS-{check}", control["rules"])

    def test_cis_manual_controls_never_automated(self):
        for control in self.profiles["cis-docker-1.6.0"]["controls"]:
            if control["id"] in CIS_MANUAL or control["id"] in ("4.5", "4.12"):
                self.assertNotEqual(control["assessment"], "automated", control["id"])

    def test_corrected_mappings(self):
        def rules_of(profile, cid):
            return next(c["rules"] for c in self.profiles[profile]["controls"] if c["id"] == cid)
        cis, owasp = "cis-docker-1.6.0", "owasp-docker-2026-12-05"
        for profile, cid in ((cis, "5.4"), (owasp, "RULE-3")):
            self.assertIn("crab/CRAB-COMPOSE-001", rules_of(profile, cid))
        for profile, cid in ((cis, "5.25"), (owasp, "RULE-4")):
            self.assertIn("crab/CRAB-COMPOSE-012", rules_of(profile, cid))
        users = next(c for c in self.profiles[cis]["controls"] if c["id"] == "4.1")
        self.assertEqual(users["evidence"], [[{"scope": "image-config"}, {"image": "all"}], [{"runtime": "4.1"}]])

    def test_static_evidence_only_where_absence_proves_the_control(self):
        """A static scope clears a control only where its rules also flag an omission and every other way of
        violating it. Removed over-claims:
        - `dockerfile` for 4.1/RULE-2: CRAB-CTR-001 accepts any USER name, and a name may alias UID 0.
        - Compose for 5.9/5.15/5.16: `container:NAME` joins an unscanned container's namespace without a finding.
        - Compose for 5.30: an omitted userns_mode shares the host user namespace unless the daemon remaps.
        - Compose for 5.21: a daemon-wide profile can disable seccomp without any Compose setting.
        - Compose for 5.31: a read-only mount of a parent folder (for example /var) or a custom socket path."""
        compose = {"compose", "compose-rendered"}
        allowed = {("cis-docker-1.6.0", "4.1"): {"image-config"}, ("cis-docker-1.6.0", "5.4"): compose,
                   ("cis-docker-1.6.0", "5.10"): compose, ("cis-docker-1.6.0", "5.12"): compose,
                   ("cis-docker-1.6.0", "5.20"): compose, ("cis-docker-1.6.0", "5.25"): compose,
                   ("owasp-docker-2026-12-05", "RULE-2"): {"image-config"},
                   ("owasp-docker-2026-12-05", "RULE-4"): compose}
        for profile, control in self.controls():
            scopes = {req["scope"] for group in control["evidence"] for req in group if "scope" in req}
            self.assertEqual(scopes, allowed.get((profile, control["id"]), set()), (profile, control["id"]))
        self.assertIn("crab/CRAB-COMPOSE-001",
                      next(c["rules"] for c in self.profiles["cis-docker-1.6.0"]["controls"] if c["id"] == "5.21"))

    def test_kept_static_evidence_flags_omissions(self):
        """The kept sets rely on these rules reporting a missing setting, not only an explicit bad value."""
        settings = compose.ComposeSettings(hardening=frozenset(compose.HARDENING))
        hits, reasons = compose.inspect_compose("services:\n  app:\n    image: app\n", "compose.yaml", settings)
        self.assertEqual(reasons, [])
        self.assertTrue({"CRAB-COMPOSE-012", "CRAB-COMPOSE-013", "CRAB-COMPOSE-014"} <= {hit.rule for hit in hits})
        # Image configuration: an unset user is root (CRAB-IMG-001); a name that might alias UID 0 is partial coverage.
        self.assertEqual(image_config._runtime_user({"os": "linux", "config": {}}), (True, None))
        self.assertEqual(image_config._runtime_user({"os": "linux", "config": {"User": "app"}}),
                         (False, "image_user_unknown"))

    def test_no_source_titles_copied(self):
        lengths = {int(item.partition(":")[0]) for item in TITLE_HASHES}
        for profile, doc in self.profiles.items():
            for text in strings(doc):
                tokens = words(text)
                for n in lengths:
                    for i in range(len(tokens) - n + 1):
                        phrase = " ".join(tokens[i:i + n])
                        digest = f"{n}:{hashlib.sha256(phrase.encode()).hexdigest()[:16]}"
                        self.assertNotIn(digest, TITLE_HASHES, f"{profile}: source title text in data")


if __name__ == "__main__":
    unittest.main()

import json
from pathlib import Path
import tempfile
import unittest

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from test_reports import ROOT, SCHEMA, cli, cyclonedx, osv_doc, save, trivy_doc, trivy_row, validate


MANIFEST = "package-lock.json"
PURL = "pkg:npm/widget@1.0.0"
WORK_SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/remediation-v1.schema.json").read_bytes())
VALIDATOR = Draft202012Validator(WORK_SCHEMA, registry=Registry().with_resource(
    SCHEMA["$id"], Resource.from_contents(SCHEMA)))


def advisory(rule, fixed=None, *, aliases=(), severity="HIGH", ecosystem="npm"):
    row = {"id": rule, "aliases": list(aliases), "database_specific": {"severity": severity}}
    if fixed:
        row["affected"] = [{"package": {"name": "widget", "ecosystem": ecosystem}, "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]
    return row


def graph(refs):
    return cyclonedx([{"bom-ref": "w", "purl": PURL, "name": "widget", "version": "1.0.0"},
                      *({"bom-ref": r, "name": "parent-" + r, "version": "5"} for r in refs)],
                     [{"ref": "app", "dependsOn": refs}, {"ref": "w", "dependsOn": refs},
                      *({"ref": r, "dependsOn": ["w"]} for r in refs)])


class RemediationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.repo = self.folder / "project"
        self.repo.mkdir()
        self.saved = self.folder / "report.json"

    def scan(self, *args):
        run = cli("scan", self.repo, "--engines", "none", *args, "--output", self.saved)
        self.assertIn(run.returncode, (0, 1), run.stderr)
        return validate(json.loads(self.saved.read_bytes()))

    def render(self, *args):
        run = cli("remediation", self.saved, *args)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    def work(self, *args):
        doc = json.loads(self.render(*args))
        VALIDATOR.validate(doc)
        return doc

    def test_grouped_action_preserves_findings_and_policy_in_both_formats(self):
        raw = save(self.folder, "osv.json", osv_doc(MANIFEST, [advisory("GHSA-one", "1.2.0", aliases=["CVE-one"]),
                   advisory("CVE-two", "1.2.0", severity="MODERATE"), advisory("CVE-three")]))
        before = self.scan("--osv", raw)
        fp = next(f["fingerprint"] for f in before["findings"] if f["rule"] == "GHSA-one")
        exceptions = save(self.folder, "exceptions.json", {"version": 2, "exceptions": [
            {"fingerprint": fp, "status": "accepted", "reason": "Fixture", "reviewer": "owner"}]})
        report = self.scan("--osv", raw, "--exceptions", exceptions)
        original = self.saved.read_bytes()
        work = self.work()
        self.assertEqual(work["policy"], report["policy"])
        self.assertFalse(work["policy"]["passed"])
        self.assertEqual(work["policy"]["suppressed"], 1)
        entry, = work["packages"]
        self.assertEqual(entry["parent_upgrade"], "not_verified")
        unknown, known = entry["changes"]
        self.assertEqual((known["status"], known["reported_version"]), ("known_fixed_package_version", "1.2.0"))
        self.assertEqual([a["ids"] for a in known["advisories"]], [["CVE-one", "GHSA-one"], ["CVE-two"]])
        self.assertEqual((unknown["status"], unknown["reported_version"], unknown["reasons"]),
                         ("manual_review", None, ["missing_fixed_version"]))
        lookup = {f["fingerprint"]: f for f in report["findings"]}
        group_ids = {fp: g["id"] for g in report["groups"] for fp in g["observations"]}
        for change in entry["changes"]:
            for a in change["advisories"]:
                for f in a["findings"]:
                    hit = lookup.pop(f["fingerprint"])
                    self.assertEqual(f["group_id"], group_ids[f["fingerprint"]])
                    for key in ("rule", "severity", "original_severity", "suppressed", "path", "inputs"):
                        self.assertEqual(f[key], hit[key])
        self.assertFalse(lookup)
        md = self.folder / "work.md"
        self.assertEqual(self.render("--format", "markdown", "--output", md), "")
        text = md.read_text(encoding="utf-8")
        for expected in ("CVE-one", "GHSA-one", "CVE-two", "CVE-three", "Known fixed package version: 1.2.0",
                         "Manual review", "Stored policy: **failed**", fp, "medium / MODERATE", "not verified"):
            self.assertIn(expected, text)
        self.assertEqual(original, self.saved.read_bytes())
        self.assertEqual(json.loads(cli("report", self.saved).stdout), report)

    def test_conflicts_are_scoped_and_aliases_do_not_split_across_actions(self):
        doc = osv_doc(MANIFEST, [advisory("GHSA-one", "1.3.0", aliases=["CVE-one"]), advisory("CVE-two", "1.4.0")])
        doc["results"].extend(osv_doc("other/" + MANIFEST, [advisory("CVE-one", "3.0.0")])["results"])
        newer = osv_doc(MANIFEST, [advisory("CVE-one", "3.0.0")], version="2.0.0")["results"][0]["packages"][0]
        other = osv_doc(MANIFEST, [advisory("CVE-one", "4.0.0", ecosystem="PyPI")])["results"][0]["packages"][0]
        other["package"]["ecosystem"] = "PyPI"
        doc["results"][0]["packages"].extend([newer, other])
        # Legacy Trivy throws away the second release line. The first is even older than installed.
        trivy = trivy_doc([trivy_row(VulnerabilityID="CVE-one", FixedVersion="0.9.9, 1.4.0")])
        saved = self.scan("--trivy", save(self.folder, "trivy.json", trivy), "--osv", save(self.folder, "osv.json", doc))
        self.assertEqual(next(f for f in saved["findings"] if f["producer"] == "trivy")["fixed_version"], "0.9.9")
        scopes = {(e["manifest"], e["package"]["ecosystem"], e["package"]["version"]): e["changes"]
                  for e in self.work()["packages"]}
        ambiguous, other_id = scopes.pop((MANIFEST, "npm", "1.0.0"))
        self.assertEqual(ambiguous["status"], "manual_review")
        self.assertIsNone(ambiguous["reported_version"])
        self.assertEqual(ambiguous["reasons"], ["conflicting_fixed_versions", "trivy_release_line_unknown"])
        identity, = ambiguous["advisories"]
        self.assertEqual(identity["ids"], ["CVE-one", "GHSA-one"])
        self.assertEqual({f["fixed_version"] for f in identity["findings"]}, {"0.9.9", "1.3.0"})
        self.assertEqual(other_id["reasons"], ["conflicting_fixed_versions"])
        self.assertEqual(len(scopes), 3)
        self.assertEqual({c["status"] for changes in scopes.values() for c in changes}, {"known_fixed_package_version"})

    def test_paths_use_only_scoped_unambiguous_rooted_edges(self):
        raw = osv_doc(MANIFEST, [advisory("A", "1.2.0"), advisory("B", "1.2.0")])
        raw["results"] += osv_doc("other/" + MANIFEST, [advisory("A", "1.2.0")])["results"]
        bom = graph(["b", "a"])
        path = save(self.folder, "bom.json", bom)
        report = self.scan("--inventory", path, "--osv", save(self.folder, "osv.json", raw))
        self.assertTrue(report["inventory"]["components"][0]["direct"] is False)
        self.assertTrue(all(e["dependency_paths"]["status"] == "not_supplied" for e in self.work()["packages"]))
        flags = ("--inventory", MANIFEST, path)
        expected = self.render(*flags)
        packages = {e["manifest"]: e for e in json.loads(expected)["packages"]}
        self.assertEqual(packages["other/" + MANIFEST]["dependency_paths"]["status"], "not_supplied")
        entry = packages[MANIFEST]
        self.assertEqual(entry["dependency_paths"]["status"], "available")
        self.assertEqual([[n["ref"] for n in p] for p in entry["dependency_paths"]["paths"]],
                         [["app", "a", "w"], ["app", "b", "w"]])
        self.assertEqual(entry["parent_upgrade"], "not_verified")
        md = self.folder / "paths.md"
        self.render(*flags, "--format", "markdown", "--output", md)
        self.assertIn("app (app) → parent-a 5 (a) → widget 1.0.0 (w)", md.read_text(encoding="utf-8"))
        for field in ("findings", "groups"):
            report[field].reverse()
        save(self.folder, self.saved.name, report)
        for field in ("components", "dependencies"):
            bom[field].reverse()
        for row in bom["dependencies"]:
            row["dependsOn"].reverse()
        save(self.folder, path.name, bom)
        self.assertEqual(self.render(*flags), expected)
        for status, changed in (
                ("no_root", dict(bom, metadata={})),
                ("no_path", dict(bom, dependencies=[{"ref": "a", "dependsOn": ["w"]}])),
                ("ambiguous_component", dict(bom, components=bom["components"] + [
                    {"bom-ref": "w2", "name": "widget", "purl": PURL, "version": "1.0.0"}])),
                ("unmatched_component", dict(bom, components=[
                    dict(c, purl=PURL + "?arch=x") if c["bom-ref"] == "w" else c for c in bom["components"]]))):
            with self.subTest(status=status):
                save(self.folder, path.name, changed)
                update = next(e for e in self.work(*flags)["packages"] if e["manifest"] == MANIFEST)
                self.assertEqual(update["dependency_paths"], {"status": status, "paths": []})

    def test_single_saved_trivy_fix_is_not_a_release_line_recommendation(self):
        raw = trivy_doc([trivy_row(FixedVersion="1.1.0, 2.0.0")])
        self.scan("--trivy", save(self.folder, "trivy.json", raw))
        entry, = self.work()["packages"]
        change, = entry["changes"]
        self.assertEqual((change["reported_version"], change["status"], change["reasons"]),
                         ("1.1.0", "manual_review", ["trivy_release_line_unknown"]))

    def test_limits_keep_evidenced_paths_and_reject_duplicate_references_atomically(self):
        self.scan("--osv", save(self.folder, "osv.json", osv_doc(MANIFEST, [advisory("A")])))
        bom = graph(list("abcdefghi"))
        flags = ("--inventory", MANIFEST, save(self.folder, "graph.json", bom))
        entry, = self.work(*flags)["packages"]
        self.assertEqual(entry["dependency_paths"]["status"], "truncated")
        self.assertEqual([[n["ref"] for n in p] for p in entry["dependency_paths"]["paths"]],
                         [["app", r, "w"] for r in "abcdefgh"])
        output = self.folder / "existing.md"
        output.write_bytes(b"previous export")
        bom["components"].append({"name": "SYNTHETIC_CANARY", "bom-ref": "app"})
        save(self.folder, "graph.json", bom)
        result = cli("remediation", self.saved, *flags, "--output", output)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("SYNTHETIC_CANARY", result.stderr)
        self.assertEqual(output.read_bytes(), b"previous export")

    def test_invalid_saved_policy_is_never_exported(self):
        report = self.scan()
        policy = report["policy"]
        missing = dict(policy)
        del missing["passed"]
        destination = self.folder / "work"
        destination.write_bytes(b"previous export")
        for invalid in (dict(policy, unexpected="SYNTHETIC_CANARY"), missing,
                        dict(policy, violations=[{"gate": "severity", "count": "SYNTHETIC_CANARY"}])):
            save(self.folder, self.saved.name, dict(report, policy=invalid))
            for fmt in ("json", "markdown"):
                with self.subTest(invalid=invalid, fmt=fmt):
                    run = cli("remediation", self.saved, "--format", fmt, "--output", destination)
                    self.assertEqual(run.returncode, 2)
                    self.assertEqual(run.stdout, "")
                    self.assertNotIn("SYNTHETIC_CANARY", run.stderr)
                    self.assertEqual(destination.read_bytes(), b"previous export")

    def test_skipped_dependency_engine_is_not_complete_coverage(self):
        report = self.scan()
        report["imports"].append({"input": 1, "producer": "osv", "origin": "engine", "targets": None,
                                  "status": "skipped", "reason": "not_installed", "rule_pack": None,
                                  "producer_version": None})
        save(self.folder, self.saved.name, report)
        doc = self.work()
        self.assertTrue(doc["incomplete"])
        self.assertTrue(doc["policy"]["passed"])
        self.assertIn("Stored policy: **passed**. Scan incomplete: yes.", self.render("--format", "markdown"))

    def test_outputs_cannot_replace_the_report_or_inventory(self):
        self.scan("--osv", save(self.folder, "osv.json", osv_doc(MANIFEST, [advisory("A")])))
        bom = save(self.folder, "bom.json", graph(["a"]))
        alias = self.folder / "report-alias.json"
        alias.hardlink_to(self.saved)
        flags = ("--inventory", MANIFEST, bom)
        for destination in (self.saved, bom, alias):
            with self.subTest(destination=destination):
                original = destination.read_bytes()
                run = cli("remediation", self.saved, *flags, "--output", destination)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(destination.read_bytes(), original)
        separate = self.folder / "work.json"
        separate.write_text("old export", encoding="utf-8")
        self.render(*flags, "--output", separate)
        self.assertEqual(json.loads(separate.read_bytes())["packages"][0]["manifest"], MANIFEST)

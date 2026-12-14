"""Manifest-to-package dependency paths in scan reports (--dependency-graph). Synthetic fixtures only."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import jsonschema
from referencing import Registry, Resource

from crab_risk_scan.__main__ import main
from crab_risk_scan.pipeline import scan as scan_tree
from crab_risk_scan.policy import reevaluate
from crab_risk_scan.reporting import collect
from crab_risk_scan.reports import remediation_graph
from crab_risk_scan.reports.remediation import worklist
from crab_risk_scan.reports.remediation_graph import (DependencyGraph, attach_paths, load_graph,
                                                      package_scope)
from test_output_safety import symlink
from test_reports import ROOT, SCHEMA, cli, cyclonedx, osv_doc, save, trivy_doc, trivy_row, validate


MANIFEST = "package-lock.json"
CANARY = "SYNTHETIC_CANARY"
WORK_SCHEMA = json.loads((ROOT / "crab_risk_scan/schemas/remediation-v1.schema.json").read_bytes())
WORK_VALIDATOR = jsonschema.Draft202012Validator(WORK_SCHEMA, registry=Registry().with_resource(
    SCHEMA["$id"], Resource.from_contents(SCHEMA)))


def package(name="w", version="1.0.0", ecosystem="npm", purl=True):
    if purl is True:
        purl = f"pkg:npm/{name}@{version}"
    return {"ecosystem": ecosystem, "name": name, "version": version, "purl": purl}


def bom(edges, components=None, root="app"):
    """A CycloneDX graph. Every non-root ref in `edges` is declared as an npm component unless given."""
    if components is None:
        refs = sorted((set(edges) | {c for children in edges.values() for c in children}) - {root})
        components = [{"bom-ref": r, "name": r, "version": "1.0.0", "purl": f"pkg:npm/{r}@1.0.0"} for r in refs]
    return cyclonedx(components, [{"ref": ref, "dependsOn": list(children)} for ref, children in edges.items()],
                     root_ref=root)


def refs(found):
    return [[node["ref"] for node in path] for path in found["paths"]]


def finding(name="w", version="1.0.0", manifest=MANIFEST, **extra):
    return dict({"category": "sca", "kind": "vulnerability", "manifest": manifest,
                 "package": package(name, version)}, **extra)


def advisory(rule, severity="HIGH"):
    return {"id": rule, "database_specific": {"severity": severity}}


def osv_packages(manifest, packages):
    """One OSV lockfile result with several (name, version, [rules]) packages."""
    return {"source": {"path": manifest, "type": "lockfile"}, "packages": [
        {"package": {"name": name, "version": version, "ecosystem": "npm"},
         "vulnerabilities": [advisory(rule) for rule in rules]} for name, version, rules in packages]}


def run_main(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            status = main([str(a) for a in args])
        except SystemExit as exc:
            status = exc.code
    return status, out.getvalue(), err.getvalue()


class GraphShapeTests(unittest.TestCase):
    def paths(self, doc, pkg=None):
        return DependencyGraph(doc).paths(pkg or package())

    def test_direct_and_transitive(self):
        direct = self.paths(bom({"app": ["w"]}))
        self.assertEqual((direct["status"], refs(direct)), ("available", [["app", "w"]]))
        self.assertEqual(direct["paths"][0][1], {"ref": "w", "name": "w", "version": "1.0.0"})
        chain = self.paths(bom({"app": ["a"], "a": ["b"], "b": ["w"]}))
        self.assertEqual((chain["status"], refs(chain)), ("available", [["app", "a", "b", "w"]]))

    def test_diamond_gives_both_sorted_paths(self):
        found = self.paths(bom({"app": ["b", "a"], "b": ["c"], "a": ["c"], "c": ["w"]}))
        self.assertEqual((found["status"], refs(found)), ("available", [["app", "a", "c", "w"], ["app", "b", "c", "w"]]))

    def test_cycles_terminate_with_simple_paths(self):
        # a <-> b above the package, a package self-loop and an edge back to the root.
        found = self.paths(bom({"app": ["a"], "a": ["b"], "b": ["a", "w"], "w": ["w", "app"]}))
        self.assertEqual((found["status"], refs(found)), ("available", [["app", "a", "b", "w"]]))
        for path in refs(found):
            self.assertEqual(len(path), len(set(path)))
        wider = self.paths(bom({"app": ["a", "c"], "a": ["b"], "b": ["a", "w"], "c": ["a", "w"], "w": ["c"]}))
        self.assertEqual((wider["status"], refs(wider)), ("available", [
            ["app", "a", "b", "w"], ["app", "c", "a", "b", "w"], ["app", "c", "w"]]))

    def test_disconnected_subgraphs_and_undeclared_references(self):
        island = self.paths(bom({"app": ["a"], "a": [], "x": ["y"], "y": ["w"]}))
        self.assertEqual(island, {"status": "no_path", "paths": []})
        isolated = bom({"app": ["a"]}, components=[{"bom-ref": "a", "name": "a"},
                                                   {"bom-ref": "w", "name": "w", "version": "1.0.0",
                                                    "purl": "pkg:npm/w@1.0.0"}])
        self.assertEqual(self.paths(isolated), {"status": "no_path", "paths": []})
        ghost = bom({"app": ["ghost", "w"], "ghost": ["w"]},
                    components=[{"bom-ref": "w", "name": "w", "version": "1.0.0", "purl": "pkg:npm/w@1.0.0"}])
        self.assertEqual(refs(self.paths(ghost)), [["app", "w"]])

    def test_unresolvable_statuses(self):
        doc = bom({"app": ["w"]})
        no_root = copy.deepcopy(doc)
        del no_root["metadata"]["component"]["bom-ref"]
        self.assertEqual(self.paths(no_root), {"status": "no_root", "paths": []})
        twice = bom({"app": ["w", "v"]}, components=[
            {"bom-ref": r, "name": "w", "version": "1.0.0", "purl": "pkg:npm/w@1.0.0"} for r in ("w", "v")])
        self.assertEqual(self.paths(twice), {"status": "ambiguous_component", "paths": []})
        self.assertEqual(self.paths(doc, package("other")), {"status": "unmatched_component", "paths": []})

    def test_versions_of_one_package_have_distinct_paths(self):
        doc = bom({"app": ["a", "w2"], "a": ["w1"]}, components=[
            {"bom-ref": "a", "name": "a", "version": "3", "purl": "pkg:npm/a@3"},
            {"bom-ref": "w1", "name": "w", "version": "1.0.0", "purl": "pkg:npm/w@1.0.0"},
            {"bom-ref": "w2", "name": "w", "version": "2.0.0", "purl": "pkg:npm/w@2.0.0"}])
        graph = DependencyGraph(doc)
        self.assertEqual(refs(graph.paths(package("w", "1.0.0"))), [["app", "a", "w1"]])
        self.assertEqual(refs(graph.paths(package("w", "2.0.0"))), [["app", "w2"]])
        self.assertEqual(graph.paths(package("w", "3.0.0")), {"status": "unmatched_component", "paths": []})


class BoundTests(unittest.TestCase):
    def test_more_than_eight_paths_are_truncated_in_order(self):
        letters = list("ihgfedcba")
        found = DependencyGraph(bom({"app": letters, **{r: ["w"] for r in letters}})).paths(package())
        self.assertEqual(found["status"], "truncated")
        self.assertEqual(refs(found), [["app", r, "w"] for r in "abcdefgh"])

    def test_depth_limit(self):
        def chain(length):
            names = [f"n{i:02d}" for i in range(length - 1)] + ["w"]
            edges = {"app": [names[0]]}
            edges.update({names[i]: [names[i + 1]] for i in range(len(names) - 1)})
            return DependencyGraph(bom(edges)).paths(package())
        deepest = chain(31)
        self.assertEqual((deepest["status"], len(deepest["paths"][0])), ("available", 32))
        self.assertEqual(chain(32), {"status": "truncated", "paths": []})

    def test_step_and_output_budgets_keep_earlier_paths(self):
        doc = bom({"app": list("abcd"), **{r: ["w"] for r in "abcd"}})
        with mock.patch.object(remediation_graph, "MAX_STEPS", 3):
            found = DependencyGraph(doc).paths(package())
        self.assertEqual((found["status"], refs(found)), ("truncated", [["app", "a", "w"]]))
        with mock.patch.object(remediation_graph, "MAX_OUTPUT_NODES", 7):
            found = DependencyGraph(doc).paths(package())
        self.assertEqual((found["status"], refs(found)), ("truncated", [["app", "a", "w"], ["app", "b", "w"]]))

    def graphs(self):
        doc = bom({"app": ["a", "b", "c"], "a": ["x", "y"], "b": ["x", "y"], "c": ["x", "y"]})
        graph = DependencyGraph(doc)
        return {MANIFEST: (graph, "0" * 64)}

    def findings(self):
        return [finding("x"), finding("y"), finding("x", rule="second")]

    def test_report_budget_truncates_later_scopes_deterministically(self):
        graphs = self.graphs()
        first = graphs[MANIFEST][0].paths(package("x"))
        cost = len(json.dumps(first, separators=(",", ":")).encode("utf-8")) * 2
        results = []
        for _ in range(2):
            hits = self.findings()
            with mock.patch.object(remediation_graph, "MAX_REPORT_PATH_BYTES", cost):
                listed = attach_paths(hits, graphs)
            results.append(hits)
            self.assertEqual(listed, [{"manifest": MANIFEST, "sha256": "0" * 64, "findings": 3}])
            self.assertEqual(hits[0]["dependency_paths"], first)
            self.assertEqual(hits[2]["dependency_paths"], first)
            self.assertIsNot(hits[0]["dependency_paths"], hits[2]["dependency_paths"])
            self.assertEqual(hits[1]["dependency_paths"], {"status": "truncated", "paths": []})
        self.assertEqual(results[0], results[1])

    def test_report_budget_never_relabels_evidence_without_paths(self):
        # v and w have paths; zd is declared but unreachable, zz is not in the graph, x has no graph.
        graph = DependencyGraph(bom({"app": ["a"], "a": ["v", "w"], "zc": ["zd"]}))
        first = graph.paths(package("v"))
        size = len(json.dumps(first, separators=(",", ":")).encode("utf-8"))
        hits = [finding("v"), finding("w"), finding("zd"), finding("zz"), finding("x", manifest="other/" + MANIFEST)]
        with mock.patch.object(remediation_graph, "MAX_REPORT_PATH_BYTES", size):
            listed = attach_paths(hits, {MANIFEST: (graph, "0" * 64)})
        self.assertEqual([h["dependency_paths"]["status"] for h in hits],
                         ["available", "truncated", "no_path", "unmatched_component", "not_supplied"])
        self.assertEqual(hits[0]["dependency_paths"], first)
        self.assertTrue(all(not h["dependency_paths"]["paths"] for h in hits[1:]))
        self.assertEqual(listed, [{"manifest": MANIFEST, "sha256": "0" * 64, "findings": 4}])
        # Statuses without paths spend nothing: with no budget at all they are still reported as they are.
        hits = [finding("zd"), finding("zz"), finding("x", manifest="other/" + MANIFEST), finding("v")]
        with mock.patch.object(remediation_graph, "MAX_REPORT_PATH_BYTES", 0):
            attach_paths(hits, {MANIFEST: (graph, "0" * 64)})
        self.assertEqual([h["dependency_paths"]["status"] for h in hits],
                         ["no_path", "unmatched_component", "not_supplied", "truncated"])

    def test_reset_makes_repeated_attachment_identical(self):
        graphs = self.graphs()
        with mock.patch.object(remediation_graph, "MAX_STEPS", 5):
            once, twice = self.findings(), self.findings()
            attach_paths(once, graphs)
            attach_paths(twice, graphs)
        self.assertEqual(once, twice)
        self.assertEqual({h["dependency_paths"]["status"] for h in once}, {"truncated"})
        self.assertTrue(once[0]["dependency_paths"]["paths"])

    def test_only_manifest_scoped_advisories_are_eligible(self):
        hits = [finding(), finding(risk_type="license"), finding(image_digest="sha256:" + "a" * 64),
                finding(category="sast"), finding(kind="review"), finding(manifest=None), finding(package=None),
                finding(manifest="other/" + MANIFEST)]
        listed = attach_paths(hits, {MANIFEST: (DependencyGraph(bom({"app": ["w"]})), "1" * 64)})
        self.assertEqual(refs(hits[0]["dependency_paths"]), [["app", "w"]])
        self.assertTrue(all("dependency_paths" not in h for h in hits[1:-1]))
        self.assertEqual(hits[-1]["dependency_paths"], {"status": "not_supplied", "paths": []})
        self.assertEqual(listed, [{"manifest": MANIFEST, "sha256": "1" * 64, "findings": 1}])


class ScanCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.repo = self.folder / "project"
        self.repo.mkdir()

    def scan(self, *args, expected=(0, 1)):
        run = cli("scan", self.repo, "--engines", "none", *args)
        self.assertIn(run.returncode, expected, run.stderr)
        self.assertNotIn(CANARY, run.stdout + run.stderr)
        return validate(json.loads(run.stdout)), run.returncode, run.stdout


class ScanIntegrationTests(ScanCase):
    def setUp(self):
        super().setUp()
        (self.repo / "Dockerfile").write_text("FROM scratch\nUSER 0\n", encoding="utf-8")
        raw = osv_doc(MANIFEST, [advisory("A"), advisory("B", "LOW")])
        raw["results"] += osv_doc("sub/" + MANIFEST, [advisory("C")])["results"]
        self.graph = bom({"app": ["a"], "a": ["widget"]})
        policy = {"version": 1, "licenses": {"deny": ["AGPL-3.0-only"]}}
        inventory = cyclonedx([{"bom-ref": "lib", "name": "agpl-lib", "version": "2.0.0", "purl": "pkg:npm/agpl-lib@2.0.0",
                                "licenses": [{"license": {"id": "AGPL-3.0-only"}}]}])
        self.base = ("--osv", save(self.folder, "osv.json", raw),
                     "--trivy-image", save(self.folder, "image.json", trivy_doc([trivy_row()], image="b")),
                     "--policy", save(self.folder, "policy.json", policy),
                     "--inventory", save(self.folder, "inventory.json", inventory))
        self.bom = save(self.folder, "bom.json", self.graph)
        self.unused = save(self.folder, "unused.json", bom({"app": []}))
        self.flags = ("--dependency-graph", MANIFEST, self.bom, "--dependency-graph", "unused/" + MANIFEST, self.unused)

    def test_paths_are_attached_to_dependency_advisories_only(self):
        report, status, _ = self.scan(*self.base, *self.flags)
        by_rule = {}
        for hit in report["findings"]:
            by_rule.setdefault(hit["rule"], []).append(hit)
        for rule in ("A", "B"):
            hit, = by_rule[rule]
            self.assertEqual(hit["dependency_paths"]["status"], "available")
            self.assertEqual(refs(hit["dependency_paths"]), [["app", "a", "widget"]])
            self.assertEqual(list(hit)[-1], "dependency_paths")
        other, = by_rule["C"]
        self.assertEqual(other["dependency_paths"], {"status": "not_supplied", "paths": []})
        rest = [h for h in report["findings"] if h["rule"] not in ("A", "B", "C")]
        self.assertTrue({"CRAB-CTR-001", "CRAB-LIC-001"} <= {h["rule"] for h in rest})
        self.assertTrue(any(h.get("image_digest") for h in rest))
        self.assertTrue(all("dependency_paths" not in h for h in rest))
        self.assertEqual(report["dependency_graphs"], [
            {"manifest": MANIFEST, "sha256": hashlib.sha256(self.bom.read_bytes()).hexdigest(), "findings": 2},
            {"manifest": "unused/" + MANIFEST, "sha256": hashlib.sha256(self.unused.read_bytes()).hexdigest(),
             "findings": 0}])
        self.assertEqual(list(report)[-1], "dependency_graphs")

        plain, plain_status, plain_output = self.scan(*self.base)
        self.assertFalse(any("dependency_paths" in h for h in plain["findings"]))
        self.assertNotIn("dependency_graphs", plain)
        self.assertEqual(plain_status, status)
        del report["dependency_graphs"]
        for hit in report["findings"]:
            hit.pop("dependency_paths", None)
        # Identity, groups, policy and exit status do not depend on the flag.
        self.assertEqual(report, plain)
        self.assertEqual(json.dumps(report, indent=2) + "\n", plain_output)

    def test_component_order_in_the_graph_does_not_change_the_report(self):
        _, _, first = self.scan(*self.base, *self.flags)
        permuted = copy.deepcopy(self.graph)
        for field in ("components", "dependencies"):
            permuted[field].reverse()
        for row in permuted["dependencies"]:
            row["dependsOn"].reverse()
        save(self.folder, self.bom.name, permuted)
        _, _, second = self.scan(*self.base, *self.flags)
        digest = hashlib.sha256(self.bom.read_bytes()).hexdigest()
        original = hashlib.sha256(json.dumps(self.graph).encode("utf-8")).hexdigest()
        self.assertNotEqual(digest, original)
        # Only the recorded digest of the reordered BOM differs.
        self.assertEqual(first.replace(original, digest), second)

    def test_ci_accepts_the_flag(self):
        out = self.folder / "artifacts"
        environ = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "RUNNER_"))
                   and key not in ("CI", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "CRAB_TOKEN")}
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.repo), "--engines", "none",
                              *map(str, self.base), *map(str, self.flags), "--output-dir", str(out)],
                             capture_output=True, text=True, cwd=ROOT, env=environ)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads((out / "report.json").read_bytes()))
        self.assertEqual([g["findings"] for g in report["dependency_graphs"]], [2, 0])


class PurlJoinTests(ScanCase):
    def test_recorded_purls_join_in_any_ecosystem(self):
        maven = {"name": "org.example:lib", "version": "1.0.0", "ecosystem": "Maven",
                 "purl": "pkg:maven/org.example/lib@1.0.0"}
        raw = {"results": [
            {"source": {"path": "pom.xml", "type": "lockfile"},
             "packages": [{"package": maven, "vulnerabilities": [advisory("M-1")]}]},
            {"source": {"path": "legacy/pom.xml", "type": "lockfile"},
             "packages": [{"package": dict(maven, purl=None), "vulnerabilities": [advisory("M-2")]}]},
            osv_packages(MANIFEST, [("widget", "1.0.0", ["N-1"])])]}
        maven_graph = save(self.folder, "maven.json", bom({"app": ["lib"]}, components=[
            {"bom-ref": "lib", "name": "lib", "version": "1.0.0", "purl": "pkg:maven/org.example/lib@1.0.0"}]))
        report, _, _ = self.scan("--osv", save(self.folder, "osv.json", raw),
                                 "--dependency-graph", "pom.xml", maven_graph,
                                 "--dependency-graph", "legacy/pom.xml", maven_graph,
                                 "--dependency-graph", MANIFEST, save(self.folder, "npm.json", bom({"app": ["widget"]})))
        status = {h["rule"]: h["dependency_paths"]["status"] for h in report["findings"]}
        self.assertEqual(status, {"M-1": "available", "M-2": "unmatched_component", "N-1": "available"})
        npm = next(h for h in report["findings"] if h["rule"] == "N-1")
        self.assertEqual(refs(npm["dependency_paths"]), [["app", "widget"]])


class ParityTests(unittest.TestCase):
    """Embedded paths equal the remediation worklist for the same written report and graph."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = self.folder / "project"
        self.root.mkdir()
        hubs = [f"h{i}" for i in range(4)]
        edges = {"app": hubs, **{h: ["p1", "p2", "p3"] for h in hubs}}
        self.bom = save(self.folder, "bom.json", bom(edges))
        raw = {"results": [osv_packages(MANIFEST, [("p1", "1.0.0", ["A"]), ("p2", "1.0.0", ["B", "B2"]),
                                                   ("p3", "1.0.0", ["C"])]),
                           osv_packages("other/" + MANIFEST, [("p1", "1.0.0", ["A"])])]}
        self.osv = save(self.folder, "osv.json", raw)

    def collect(self, **options):
        report = collect(scan_tree(self.root), root=self.root, inputs=[("osv", self.osv, {"origin": "report"})],
                         dependency_graphs={MANIFEST: load_graph(self.bom)}, **options)
        return validate(report)

    def assert_parity(self, report):
        work = worklist(copy.deepcopy(report), [(MANIFEST, self.bom)])
        WORK_VALIDATOR.validate(work)
        entries = {(e["manifest"], package_scope(e["package"])): e["dependency_paths"] for e in work["packages"]}
        checked = 0
        for hit in report["findings"]:
            if "dependency_paths" in hit:
                self.assertEqual(hit["dependency_paths"], entries[(hit["manifest"], package_scope(hit["package"]))])
                checked += 1
        self.assertEqual(checked, sum(1 for h in report["findings"] if h.get("manifest")))
        return entries

    def test_shared_step_budget_matches_the_worklist(self):
        with mock.patch.object(remediation_graph, "MAX_STEPS", 6):
            entries = self.assert_parity(self.collect())
        first, *rest = (entries[(MANIFEST, package_scope(package(name)))] for name in ("p1", "p2", "p3"))
        self.assertEqual((first["status"], len(first["paths"])), ("truncated", 3))
        # p1 consumed the budget that p2 and p3 share with it: they keep no path at all.
        self.assertEqual(rest, [{"status": "truncated", "paths": []}] * 2)
        self.assertEqual(entries[("other/" + MANIFEST, package_scope(package("p1")))]["status"], "not_supplied")
        with mock.patch.object(remediation_graph, "MAX_STEPS", 6):
            alone = DependencyGraph(json.loads(self.bom.read_bytes())).paths(package("p3"))
        self.assertTrue(alone["paths"])

    def test_policy_disabled_findings_do_not_spend_the_budget(self):
        policy = save(self.folder, "policy.json", {"version": 1, "rules": {"disabled": ["osv/A"]}})
        with mock.patch.object(remediation_graph, "MAX_STEPS", 6):
            report = self.collect(policy=policy)
            entries = self.assert_parity(report)
        self.assertNotIn("A", {h["rule"] for h in report["findings"]})
        first = entries[(MANIFEST, package_scope(package("p2")))]
        self.assertTrue(first["paths"])
        self.assertEqual(report["dependency_graphs"][0]["findings"], 3)

    def test_unlimited_parity_and_status_vocabulary(self):
        entries = self.assert_parity(self.collect())
        self.assertEqual({e["status"] for e in entries.values()}, {"available", "not_supplied"})
        # Scan reports add the statuses of lockfile derivation (--derive-dependency-paths); the worklist,
        # which never reads lockfiles, keeps its own vocabulary.
        self.assertEqual(SCHEMA["$defs"]["dependencyPaths"]["properties"]["status"]["enum"],
                         WORK_SCHEMA["$defs"]["paths"]["properties"]["status"]["enum"]
                         + ["unsupported_manifest", "unreadable_manifest"])


class FailFastTests(ScanCase):
    def setUp(self):
        super().setUp()
        self.osv = save(self.folder, "osv.json", osv_doc(MANIFEST, [advisory("A")]))
        self.output = self.folder / "report.json"

    def assert_refused(self, message, *pairs):
        flags = [part for pair in pairs for part in ("--dependency-graph", *pair)]
        status, out, err = run_main("scan", self.repo, "--engines", "none", "--osv", self.osv, *flags,
                                    "--output", self.output)
        self.assertEqual(status, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, f"crab-risk-scan scan: error: {message}\n")
        self.assertNotIn(CANARY, out + err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(self.output.exists())

    def unreadable(self, manifest=MANIFEST):
        return f"--dependency-graph could not read a CycloneDX dependency graph for {manifest}"

    def test_invalid_graphs_stop_the_scan(self):
        good = bom({"app": ["w"]})
        duplicate = copy.deepcopy(good)
        duplicate["components"].append({"bom-ref": "w", "name": "w"})
        named = copy.deepcopy(good)
        named["components"].append({"bom-ref": "x", "name": CANARY + "\n"})
        cases = {}
        # Lone surrogates would reach the report and cannot be encoded as UTF-8 by its consumers.
        for label, field in (("root_name", ("metadata", "component", "name")),
                             ("root_ref", ("metadata", "component", "bom-ref")),
                             ("name", ("components", 0, "name")), ("ref", ("components", 0, "bom-ref")),
                             ("version", ("components", 0, "version"))):
            doc = copy.deepcopy(good)
            *parents, last = field
            target = doc
            for key in parents:
                target = target[key]
            target[last] = target[last] + "\ud800"
            cases["surrogate_" + label] = json.dumps(doc).encode()
        cases.update({"malformed": b'{"bomFormat": "' + CANARY.encode() + b'"',
                 "spdx": json.dumps({"spdxVersion": CANARY}).encode(),
                 "duplicate": json.dumps(duplicate).encode(), "name": json.dumps(named).encode(),
                 "nan": b'{"bomFormat": "CycloneDX", "specVersion": NaN}'})
        for label, data in cases.items():
            with self.subTest(label=label):
                path = self.folder / f"{label}.json"
                path.write_bytes(data)
                self.assert_refused(self.unreadable(), (MANIFEST, path))
        # Even a graph for a manifest no finding records is validated.
        self.assert_refused(self.unreadable("unused/" + MANIFEST),
                            (MANIFEST, save(self.folder, "good.json", good)), ("unused/" + MANIFEST, path))

    def test_limits_and_files(self):
        many = bom({"app": list("abcd")})
        with mock.patch.object(remediation_graph, "MAX_NODES", 3):
            self.assert_refused(self.unreadable(), (MANIFEST, save(self.folder, "many.json", many)))
        good = save(self.folder, "good.json", bom({"app": ["w"]}))
        self.assert_refused(self.unreadable(), (MANIFEST, self.folder / "missing.json"))
        self.assert_refused(self.unreadable(), (MANIFEST, self.folder))
        with mock.patch.object(remediation_graph, "MAX_GRAPH_BYTES", 16):
            self.assert_refused(self.unreadable(), (MANIFEST, good))

    def test_symlinked_graph_is_refused(self):
        good = save(self.folder, "good.json", bom({"app": ["w"]}))
        link = self.folder / "link.json"
        symlink(good, link)
        self.assert_refused(self.unreadable(), (MANIFEST, link))

    def test_manifest_and_path_arguments(self):
        good = save(self.folder, "good.json", bom({"app": ["w"]}))
        canonical = "--dependency-graph expects one canonical relative manifest path per graph"
        for manifest in (str(self.repo / MANIFEST), "../" + MANIFEST, "./" + MANIFEST, "sub\\" + MANIFEST,
                         "//server/share/" + MANIFEST, "C:/" + MANIFEST, "", "a/" * 2100 + MANIFEST,
                         "sub\udcff/" + MANIFEST):
            with self.subTest(manifest=manifest):
                self.assert_refused(canonical, (manifest, good))
        self.assert_refused(canonical, (MANIFEST, good), (MANIFEST, good))
        for path in ("//server/share/bom.json", "\\\\server\\share\\bom.json"):
            with self.subTest(path=path):
                self.assert_refused("--dependency-graph expects a local BOM file", (MANIFEST, path))
        self.assert_refused("--dependency-graph accepts at most 32 manifests",
                            *((f"m{i}/{MANIFEST}", good) for i in range(33)))

    def test_ci_refuses_an_invalid_graph(self):
        broken = self.folder / "broken.json"
        broken.write_text("[" + CANARY, encoding="utf-8")
        out = self.folder / "artifacts"
        status, stdout, stderr = run_main("ci", self.repo, "--engines", "none", "--dependency-graph", MANIFEST, broken,
                                          "--output-dir", out)
        self.assertEqual(status, 2)
        self.assertIn(self.unreadable(), stderr)
        self.assertNotIn(CANARY, stdout + stderr)
        self.assertFalse((out / "report.json").exists())


class CompatibilityTests(ScanCase):
    def test_saved_report_with_paths_rerenders_and_gates(self):
        raw = osv_doc(MANIFEST, [advisory("A"), advisory("B")])
        bom_path = save(self.folder, "bom.json", bom({"app": ["widget"]}))
        saved = self.folder / "report.json"
        run = cli("scan", self.repo, "--engines", "none", "--osv", save(self.folder, "osv.json", raw),
                  "--dependency-graph", MANIFEST, bom_path, "--output", saved)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads(saved.read_bytes()))
        self.assertTrue(all(h["dependency_paths"]["status"] == "available" for h in report["findings"]))
        self.assertEqual(json.loads(cli("report", saved).stdout), report)
        regated = reevaluate(report)
        self.assertEqual(regated["findings"], report["findings"])
        self.assertEqual([list(h) for h in regated["findings"]], [list(h) for h in report["findings"]])
        self.assertEqual(regated["dependency_graphs"], report["dependency_graphs"])
        self.assertEqual(list(regated), list(report))
        gate = cli("gate", saved)
        self.assertEqual((gate.returncode, json.loads(gate.stdout)), (1, report["policy"]))
        for fmt in ("sarif", "markdown", "html", "csv"):
            with self.subTest(fmt=fmt):
                self.assertEqual(cli("report", saved, "--format", fmt).returncode, 0)

    def test_older_report_without_paths_is_still_supported(self):
        fixture = ROOT / "tests/fixtures/report-v3.json"
        report = validate(json.loads(fixture.read_bytes()))
        self.assertFalse(any("dependency_paths" in h for h in report["findings"]))
        self.assertEqual(cli("report", fixture).returncode, 0)
        self.assertIn(cli("gate", fixture).returncode, (0, 1, 2))
        self.assertEqual(reevaluate(report)["findings"], reevaluate(copy.deepcopy(report))["findings"])

    def test_schema_bounds(self):
        report = json.loads((ROOT / "tests/fixtures/report-v3.json").read_bytes())
        node = {"ref": "app", "name": "app", "version": None}
        valid = {"status": "available", "paths": [[node, dict(node, ref="w", version="1")]]}
        target = next(i for i, h in enumerate(report["findings"]) if h.get("manifest"))

        def check(value, graphs=None):
            doc = copy.deepcopy(report)
            doc["findings"][target]["dependency_paths"] = value
            if graphs is not None:
                doc["dependency_graphs"] = graphs
            return jsonschema.Draft202012Validator(SCHEMA).is_valid(doc)

        graph_row = {"manifest": MANIFEST, "sha256": "a" * 64, "findings": 0}
        self.assertTrue(check(valid, [graph_row]))
        self.assertTrue(check({"status": "truncated", "paths": []}))
        self.assertTrue(check({"status": "no_path", "paths": []}))
        invalid = {
            "nine paths": dict(valid, status="truncated", paths=valid["paths"] * 9),
            "33 nodes": dict(valid, paths=[[node] * 33]),
            "one node": dict(valid, paths=[[node]]),
            "unknown status": {"status": "partial", "paths": []},
            "paths with no_path": dict(valid, status="no_path"),
            "available without paths": {"status": "available", "paths": []},
            "long ref": dict(valid, paths=[[dict(node, ref="r" * 257), node]]),
            "extra key": dict(valid, note=CANARY),
        }
        for label, value in invalid.items():
            with self.subTest(label=label):
                self.assertFalse(check(value))
        self.assertFalse(check(valid, [dict(graph_row, sha256="x")]))
        self.assertFalse(check(valid, [graph_row] * 33))
        self.assertFalse(check(valid, [dict(graph_row, findings=-1)]))


if __name__ == "__main__":
    unittest.main()

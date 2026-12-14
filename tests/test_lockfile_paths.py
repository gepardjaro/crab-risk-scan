"""Dependency paths derived from lockfiles in the checkout (--derive-dependency-paths). Synthetic fixtures only."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from crab_risk_scan.policy import reevaluate
from crab_risk_scan.reports import lockfile_graph, remediation_graph
from crab_risk_scan.reports.lockfile_graph import Unsupported, cargo_document, derive, npm_document
from crab_risk_scan.reports.remediation_graph import DependencyGraph
from test_output_safety import symlink
from test_reports import ROOT, SCHEMA, cli, save, validate


CANARY = "SYNTHETIC_CANARY"
LOCK = "package-lock.json"
CRATES = "registry+https://github.com/rust-lang/crates.io-index"
MIRROR = "registry+https://mirror.example/index"


def npm_lock(packages, root=None, version=3):
    """An npm lockfile: `packages` maps install locations to entries; the root entry is added unless given."""
    entries = {"": root if root is not None else {"name": "app", "version": "1.0.0",
                                                    "dependencies": {"a": "^1"}}}
    entries.update(packages)
    return {"name": "app", "version": "1.0.0", "lockfileVersion": version, "requires": True, "packages": entries}


def npm_bytes(packages, root=None):
    return json.dumps(npm_lock(packages, root)).encode()


def pkg(name, version="1.0.0", ecosystem="npm"):
    purl = f"pkg:{'npm' if ecosystem == 'npm' else 'cargo'}/{name.replace('@', '%40')}@{version}"
    return {"ecosystem": ecosystem, "name": name, "version": version, "purl": purl}


def refs(found):
    return [[node["ref"] for node in path] for path in found["paths"]]


def cargo_lock(*packages):
    """Cargo.lock text; each package is (name, version, source or None, [dependency strings])."""
    lines = ["# synthetic", "version = 4", ""]
    for name, version, source, dependencies in packages:
        lines += ["[[package]]", f'name = "{name}"', f'version = "{version}"']
        if source:
            lines.append(f'source = "{source}"')
        if dependencies:
            lines.append("dependencies = [" + ", ".join(json.dumps(d) for d in dependencies) + "]")
        lines.append("")
    return "\n".join(lines).encode()


def npm_graph(packages, root=None):
    return DependencyGraph(npm_document(npm_bytes(packages, root), LOCK), merge_duplicates=True)


def cargo_graph(*packages):
    return DependencyGraph(cargo_document(cargo_lock(*packages), "Cargo.lock"))


class NpmShapeTests(unittest.TestCase):
    def test_direct_and_transitive(self):
        graph = npm_graph({"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
                           "node_modules/b": {"version": "1.0.0", "dependencies": {"w": "^1"}},
                           "node_modules/w": {"version": "1.0.0"}})
        found = graph.paths(pkg("a"))
        self.assertEqual((found["status"], refs(found)), ("available", [[".", "node_modules/a"]]))
        self.assertEqual(found["paths"][0][0], {"ref": ".", "name": "app", "version": "1.0.0"})
        self.assertEqual(found["paths"][0][1], {"ref": "node_modules/a", "name": "a", "version": "1.0.0"})
        chain = graph.paths(pkg("w"))
        self.assertEqual(refs(chain), [[".", "node_modules/a", "node_modules/b", "node_modules/w"]])

    def test_diamond_gives_both_sorted_paths(self):
        graph = npm_graph({"node_modules/b": {"version": "1.0.0", "dependencies": {"c": "^1"}},
                           "node_modules/a": {"version": "1.0.0", "dependencies": {"c": "^1"}},
                           "node_modules/c": {"version": "1.0.0", "dependencies": {"w": "^1"}},
                           "node_modules/w": {"version": "1.0.0"}},
                          root={"name": "app", "dependencies": {"b": "^1", "a": "^1"}})
        found = graph.paths(pkg("w"))
        self.assertEqual(refs(found), [[".", "node_modules/a", "node_modules/c", "node_modules/w"],
                                       [".", "node_modules/b", "node_modules/c", "node_modules/w"]])

    def test_cycles_terminate_with_simple_paths(self):
        graph = npm_graph({"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
                           "node_modules/b": {"version": "1.0.0", "dependencies": {"a": "^1", "w": "^1"}},
                           "node_modules/w": {"version": "1.0.0", "dependencies": {"w": "^1", "a": "^1"}}})
        found = graph.paths(pkg("w"))
        self.assertEqual((found["status"], refs(found)),
                         ("available", [[".", "node_modules/a", "node_modules/b", "node_modules/w"]]))

    def test_disconnected_entries_have_no_path(self):
        # Extraneous entries are installed but nothing reachable from the root requires them.
        graph = npm_graph({"node_modules/a": {"version": "1.0.0"},
                           "node_modules/x": {"version": "1.0.0", "extraneous": True, "dependencies": {"w": "^1"}},
                           "node_modules/w": {"version": "1.0.0"}})
        self.assertEqual(graph.paths(pkg("w")), {"status": "no_path", "paths": []})
        self.assertEqual(graph.paths(pkg("absent")), {"status": "unmatched_component", "paths": []})
        self.assertEqual(graph.paths(pkg("a", "9.9.9")), {"status": "unmatched_component", "paths": []})

    def test_installed_versions_and_nested_lookup(self):
        # b needs w@2, nested under b; a and the root see the hoisted w@1.
        graph = npm_graph({"node_modules/a": {"version": "1.0.0", "dependencies": {"w": "^1"}},
                           "node_modules/b": {"version": "1.0.0", "dependencies": {"w": "^2", "c": "^1"}},
                           "node_modules/b/node_modules/w": {"version": "2.0.0"},
                           "node_modules/c": {"version": "1.0.0", "dependencies": {"w": "*"}},
                           "node_modules/w": {"version": "1.0.0"}},
                          root={"name": "app", "dependencies": {"a": "^1", "b": "^1"}})
        self.assertEqual(refs(graph.paths(pkg("w", "1.0.0"))), [
            [".", "node_modules/a", "node_modules/w"], [".", "node_modules/b", "node_modules/c", "node_modules/w"]])
        self.assertEqual(refs(graph.paths(pkg("w", "2.0.0"))), [
            [".", "node_modules/b", "node_modules/b/node_modules/w"]])

    def test_copies_of_one_version_are_merged_not_ambiguous(self):
        graph = npm_graph({"node_modules/a": {"version": "1.0.0", "dependencies": {"w": "^1"}},
                           "node_modules/a/node_modules/w": {"version": "1.0.0"},
                           "node_modules/b": {"version": "1.0.0", "dependencies": {"w": "^1"}},
                           "node_modules/b/node_modules/w": {"version": "1.0.0"}},
                          root={"name": "app", "dependencies": {"a": "^1", "b": "^1"}})
        found = graph.paths(pkg("w"))
        self.assertEqual((found["status"], refs(found)), ("available", [
            [".", "node_modules/a", "node_modules/a/node_modules/w"],
            [".", "node_modules/b", "node_modules/b/node_modules/w"]]))

    def test_copies_share_the_path_limit(self):
        packages = {}
        for letter in "abcdefghi":
            packages[f"node_modules/{letter}"] = {"version": "1.0.0", "dependencies": {"w": "^1"}}
            packages[f"node_modules/{letter}/node_modules/w"] = {"version": "1.0.0"}
        graph = npm_graph(packages, root={"name": "app", "dependencies": {c: "^1" for c in "abcdefghi"}})
        found = graph.paths(pkg("w"))
        self.assertEqual(found["status"], "truncated")
        self.assertEqual([p[1] for p in refs(found)], [f"node_modules/{c}" for c in "abcdefgh"])

    def test_workspaces_dev_optional_peer_scoped_and_aliased(self):
        # npm records a workspace only in the root's `workspaces` field and as a link in the root's node_modules.
        graph = npm_graph({
            "node_modules/@s/ws": {"resolved": "packages/ws", "link": True},
            "packages/ws": {"name": "@s/ws", "version": "0.1.0", "dependencies": {"alias": "npm:w@^1"},
                            "devDependencies": {"tool": "^1"}},
            "node_modules/alias": {"name": "w", "version": "1.0.0", "peerDependencies": {"@s/peer": "^1"},
                                   "optionalDependencies": {"missing": "^1"}},
            "node_modules/@s/peer": {"version": "1.0.0"},
            "node_modules/tool": {"version": "1.0.0", "devDependencies": {"devonly": "^1"}},
            "node_modules/devonly": {"version": "1.0.0", "dev": True},
            "node_modules/d": {"version": "1.0.0", "dev": True}},
            root={"name": "app", "workspaces": ["packages/*"], "devDependencies": {"d": "^1"}})
        self.assertEqual(refs(graph.paths(pkg("w"))), [[".", "packages/ws", "node_modules/alias"]])
        self.assertEqual(refs(graph.paths(pkg("@s/peer"))), [[".", "packages/ws", "node_modules/alias",
                                                              "node_modules/@s/peer"]])
        self.assertEqual(refs(graph.paths(pkg("tool"))), [[".", "packages/ws", "node_modules/tool"]])
        self.assertEqual(refs(graph.paths(pkg("d"))), [[".", "node_modules/d"]])
        # devDependencies of an installed package are not installed with it.
        self.assertEqual(graph.paths(pkg("devonly"))["status"], "no_path")

    def test_links_outside_the_root_resolve_only_in_their_own_folder(self):
        # Node resolves from the real location of ../ext and ../ext/sub: it searches their parent folders, such as
        # ../ext/node_modules, but never the root's node_modules. Without `workspaces`, a link is not a dependency
        # of the root.
        graph = npm_graph({
            "node_modules/ext": {"resolved": "../ext", "link": True},
            "../ext": {"name": "ext", "version": "2.0.0", "dependencies": {"w": "^1", "q": "^1"}},
            "../ext/node_modules/q": {"version": "1.0.0"},
            "node_modules/sub": {"resolved": "../ext/sub", "link": True},
            "../ext/sub": {"name": "sub", "version": "1.0.0", "dependencies": {"q": "^1", "w": "^1"}},
            "node_modules/out": {"resolved": "../out", "link": True},
            "../out": {"name": "out", "version": "1.0.0", "dependencies": {"q": "^1"}},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"w": "^1"}},
            "node_modules/w": {"version": "1.0.0"},
            "node_modules/q": {"version": "3.0.0"}},
            root={"name": "app", "dependencies": {"ext": "file:../ext", "sub": "file:../ext/sub", "b": "^1"}})
        self.assertEqual(refs(graph.paths(pkg("w"))), [[".", "node_modules/b", "node_modules/w"]])
        self.assertEqual(refs(graph.paths(pkg("q"))), [[".", "../ext", "../ext/node_modules/q"],
                                                       [".", "../ext/sub", "../ext/node_modules/q"]])
        self.assertEqual(graph.paths(pkg("q", "3.0.0"))["status"], "no_path")
        self.assertEqual(graph.paths(pkg("out"))["status"], "no_path")

    def test_workspaces_are_the_links_that_no_file_dependency_explains(self):
        # npm also links a workspace's local folder dependency from the root's node_modules. Where CRAB cannot
        # evaluate the `workspaces` patterns, every link there is a workspace unless another package's local
        # folder dependency under that name (`file:`, `link:`, or a relative or absolute path) leads to its folder.
        packages = {
            "node_modules/a": {"resolved": "packages/a", "link": True},
            "packages/a": {"name": "a", "version": "1.0.0",
                           "dependencies": {"x": "file:../../libs/x", "b": "^1", "c": "file:../c-old",
                                            "y": "../../libs/y", "abs": "/src/app/libs/abs",
                                            "absfile": "file:C:\\src\\app\\libs\\absfile"},
                           "devDependencies": {"devx": "link:..\\..\\libs\\devx"}},
            "node_modules/x": {"resolved": "libs/x", "link": True},
            "libs/x": {"name": "x", "version": "1.0.0", "dependencies": {"q": "^1"}},
            "node_modules/devx": {"resolved": "libs/devx", "link": True},
            "libs/devx": {"name": "devx", "version": "1.0.0"},
            "node_modules/y": {"resolved": "libs/y", "link": True},
            "libs/y": {"name": "y", "version": "1.0.0", "dependencies": {"z": "./../z"}},
            "node_modules/z": {"resolved": "libs/z", "link": True},
            "libs/z": {"name": "z", "version": "1.0.0"},
            "node_modules/abs": {"resolved": "libs/abs", "link": True},
            "libs/abs": {"name": "abs", "version": "1.0.0"},
            "node_modules/absfile": {"resolved": "libs/absfile", "link": True},
            "libs/absfile": {"name": "absfile", "version": "1.0.0"},
            "node_modules/q": {"version": "1.0.0"},
            # A `file:` dependency named like a workspace but leading elsewhere.
            "packages/a/node_modules/c": {"resolved": "packages/c-old", "link": True},
            "packages/c-old": {"name": "c", "version": "0.1.0"},
            # A workspace that another workspace depends on by version.
            "node_modules/b": {"resolved": "packages/b", "link": True},
            "packages/b": {"name": "b", "version": "1.0.0"},
            # A workspace outside the root: its dependencies resolve in ../shared/node_modules.
            "node_modules/c": {"resolved": "../shared/c", "link": True},
            "../shared/c": {"name": "c", "version": "1.0.0", "dependencies": {"q": "^2"}},
            "../shared/node_modules/q": {"version": "2.0.0"}}
        for workspaces in (["packages/*", "../shared/*"], {"packages": ["{packages,../shared}/*"]},
                           ["packages\\*", "[.]./shared/*"], []):
            with self.subTest(workspaces=workspaces):
                graph = npm_graph(packages, root={"name": "app", "workspaces": workspaces})
                self.assertEqual(refs(graph.paths(pkg("x"))), [[".", "packages/a", "libs/x"]])
                self.assertEqual(refs(graph.paths(pkg("q"))), [[".", "packages/a", "libs/x", "node_modules/q"]])
                for name in ("devx", "y", "abs", "absfile"):
                    self.assertEqual(refs(graph.paths(pkg(name))), [[".", "packages/a", f"libs/{name}"]])
                self.assertEqual(refs(graph.paths(pkg("z"))), [[".", "packages/a", "libs/y", "libs/z"]])
                self.assertEqual(refs(graph.paths(pkg("a"))), [[".", "packages/a"]])
                self.assertEqual(refs(graph.paths(pkg("b"))), [[".", "packages/b"], [".", "packages/a", "packages/b"]])
                self.assertEqual(refs(graph.paths(pkg("q", "2.0.0"))), [[".", "../shared/c",
                                                                         "../shared/node_modules/q"]])
                self.assertEqual(refs(graph.paths(pkg("c", "0.1.0"))), [[".", "packages/a", "packages/c-old"]])
        # Without `workspaces`, links are reached only through dependencies.
        graph = npm_graph(packages, root={"name": "app"})
        self.assertEqual(graph.paths(pkg("a"))["status"], "no_path")

    def test_workspaces_that_depend_on_each_other_through_file_specs(self):
        # A common test-helper shape: core dev-depends on testing, which depends on core, both through `file:`.
        packages = {
            "node_modules/@org/core": {"resolved": "packages/core", "link": True},
            "packages/core": {"name": "@org/core", "version": "1.0.0",
                              "dependencies": {"util": "file:../../vendor/util"},
                              "devDependencies": {"@org/testing": "file:../testing"}},
            "node_modules/@org/testing": {"resolved": "packages/testing", "link": True},
            "packages/testing": {"name": "@org/testing", "version": "1.0.0",
                                 "dependencies": {"@org/core": "file:../core"}},
            "node_modules/util": {"resolved": "vendor/util", "link": True},
            "vendor/util": {"name": "util", "version": "1.0.0"}}
        # The patterns include both workspaces, so the root depends on each.
        for workspaces in (["packages/*"], ["./packages/{core,testing,docs}"], ["/packages/**", "!**/.cache"]):
            with self.subTest(workspaces=workspaces):
                graph = npm_graph(packages, root={"name": "app", "workspaces": workspaces})
                self.assertEqual(refs(graph.paths(pkg("@org/core"))), [[".", "packages/core"],
                                                                       [".", "packages/testing", "packages/core"]])
                self.assertEqual(refs(graph.paths(pkg("@org/testing")))[0], [".", "packages/testing"])
                self.assertEqual(refs(graph.paths(pkg("util")))[0], [".", "packages/core", "vendor/util"])
        # An excluded folder is reached only through its dependents. Where CRAB cannot evaluate the patterns, the
        # first link target, in path order, that the root cannot reach becomes a root in turn.
        for workspaces in (["packages/*", "!packages/testing"], ["packages/[a-z]*"]):
            with self.subTest(workspaces=workspaces):
                graph = npm_graph(packages, root={"name": "app", "workspaces": workspaces})
                self.assertEqual(refs(graph.paths(pkg("@org/core"))), [[".", "packages/core"]])
                self.assertEqual(refs(graph.paths(pkg("@org/testing"))), [[".", "packages/core", "packages/testing"]])
                self.assertEqual(refs(graph.paths(pkg("util"))), [[".", "packages/core", "vendor/util"]])

    def test_workspace_patterns_like_map_workspaces(self):
        folders = ["packages/a", "packages/b", "packages/.hidden", "packages/group/c", "apps/web/ui", "tools/t1",
                   "tools/t22", "libs/core/x", "../shared/s", "node_modules/n", "packages/a/node_modules/n"]

        def included(*patterns):
            return sorted(lockfile_graph._pattern_workspaces(list(patterns), folders))

        self.assertEqual(included("packages/*"), ["packages/a", "packages/b"])
        self.assertEqual(included("./packages/*/", "/apps/*/*"), ["apps/web/ui", "packages/a", "packages/b"])
        self.assertEqual(included("packages/**"), ["packages/a", "packages/b", "packages/group/c"])
        self.assertEqual(included("packages/.*", "tools/t?", "**/x"), ["libs/core/x", "packages/.hidden", "tools/t1"])
        self.assertEqual(included("{tools,lib{s,x}/core}/*", "../*/s"), ["../shared/s", "libs/core/x", "tools/t1",
                                                                          "tools/t22"])
        # `!!` includes, and nothing matches a folder inside node_modules or `..`, except a literal `..`.
        self.assertEqual(included("**", "!!packages/a"), ["apps/web/ui", "libs/core/x", "packages/a", "packages/b",
                                                          "packages/group/c", "tools/t1", "tools/t22"])
        # An exclusion applies wherever it appears, and removes an inclusion whose text it matches.
        self.assertEqual(included("!packages/a", "packages/*", "!!packages/b"), ["packages/b"])
        self.assertEqual(included("packages/**", "!packages/*"), [])
        # Syntax that CRAB does not evaluate includes nothing; in an exclusion, it disables the patterns.
        self.assertEqual(included("packages/[ab]", "tools/t{1..2}", "+(tools)/*", "packages\\*", "packages/a"),
                         ["packages/a"])
        self.assertEqual(included("packages/*", "!packages/[a]"), [])
        # Beyond the limits, the patterns include nothing.
        for patterns in (["packages/*"] * 1025, ["packages/" + "*" * 248], [1], "packages/*"):
            with self.subTest(patterns=str(patterns)[:40]):
                self.assertEqual(lockfile_graph._pattern_workspaces(patterns, folders), set())
        self.assertEqual(lockfile_graph._pattern_workspaces({"packages": ["packages/a"]}, folders), {"packages/a"})

    def test_many_workspaces_convert_quickly(self):
        # Like a lockfile of 1,000 explicitly listed workspaces, each depending on the previous one by version.
        packages, names = {}, [f"pkg-{i:04d}" for i in range(1000)]
        for i, name in enumerate(names):
            packages[f"node_modules/{name}"] = {"resolved": f"packages/{name}", "link": True}
            packages[f"packages/{name}"] = {"name": name, "version": "1.0.0",
                                            "dependencies": {names[i - 1]: "*"} if i else {}}
        raw = npm_bytes(packages, root={"name": "app", "workspaces": [f"packages/{name}" for name in names]})
        started = time.monotonic()
        doc = npm_document(raw, LOCK)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(doc["dependencies"][0], {"ref": ".", "dependsOn": [f"packages/{name}" for name in names]})
        self.assertEqual(refs(DependencyGraph(doc, merge_duplicates=True).paths(pkg("pkg-0998")))[0],
                         [".", "packages/pkg-0998"])

    def test_hostile_file_dependencies_convert_quickly(self):
        # The most links and the most long `file:` specs that the limits allow.
        packages = {f"node_modules/n{i}": {"resolved": f"t{i}", "link": True} for i in range(4000)}
        packages.update({f"t{i}": {"name": f"n{i}", "version": "1.0.0"} for i in range(4000)})
        packages["deep"] = {"dependencies": {f"n{i}": "file:" + "x/" * 200 + "../" * 200 + "../" + "a" * 3000
                                             for i in range(4000)}}
        raw = npm_bytes(packages, root={"name": "app", "workspaces": []})
        started = time.monotonic()
        doc = npm_document(raw, LOCK)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(len(doc["dependencies"][0]["dependsOn"]), 4000)

    def test_hostile_workspace_patterns_fall_back_to_links_quickly(self):
        # Many wildcard patterns against long link targets: matching has its own budget, and beyond it the links
        # alone decide.
        packages = {}
        for i in range(1500):
            target = "a" * 3990 + f"{i:08d}"
            packages[f"node_modules/n{i}"] = {"resolved": target, "link": True}
            packages[target] = {"name": f"n{i}", "version": "1.0.0"}
        for workspaces in (["*a" * 122 + f"b{j}" for j in range(1024)], ["{a,b}" * 51] * 1024,
                           [f"x{j}/**/*" for j in range(512)] + [f"!**/*/x{j}" for j in range(512)]):
            with self.subTest(workspaces=workspaces[0]):
                raw = npm_bytes(packages, root={"name": "app", "workspaces": workspaces})
                self.assertLess(len(raw), 16 << 20)
                started = time.monotonic()
                doc = npm_document(raw, LOCK)
                self.assertLess(time.monotonic() - started, 5)
                self.assertEqual(len(doc["dependencies"][0]["dependsOn"]), 1500)

    def test_root_without_a_name_and_long_locations(self):
        deep = "/".join(["node_modules/p"] * 30) + "/node_modules/w"
        packages = {"/".join(["node_modules/p"] * i): {"version": "1.0.0", "dependencies": {"p": "1", "w": "1"}}
                    for i in range(1, 31)}
        packages[deep] = {"version": "1.0.0"}
        graph = npm_graph(packages, root={"dependencies": {"p": "1"}})
        found = graph.paths(pkg("w"))
        self.assertEqual(found["paths"][0][0], {"ref": ".", "name": LOCK, "version": None})
        last = found["paths"][0][-1]["ref"]
        self.assertTrue(last.startswith("sha256:") and len(last) == 71)

    def test_deep_hostile_lockfile_is_refused_quickly(self):
        # Within the size, key, node and edge limits, but every lookup from a 2,048-folder location is expensive.
        deep = "/".join(["x"] * 2048)[:4095]
        raw = json.dumps(npm_lock({deep: {"version": "1.0.0", "dependencies": {f"d{i}": "1" for i in range(32767)}}},
                                  root={"name": "app", "dependencies": {"x": "1"}})).encode()
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "lookup limit"):
            npm_document(raw, LOCK)
        self.assertLess(time.monotonic() - started, 2)
        # A few such dependencies stay within the budget.
        few = json.dumps(npm_lock({deep: {"version": "1.0.0", "dependencies": {"w": "1"}},
                                   "node_modules/w": {"version": "1.0.0"}}, root={"name": "app"})).encode()
        self.assertEqual(npm_document(few, LOCK)["dependencies"][-1], {"ref": "sha256:" + hashlib.sha256(
            deep.encode()).hexdigest(), "dependsOn": ["node_modules/w"]})

    def test_version_one_lockfiles_are_unsupported(self):
        doc = {"name": "app", "lockfileVersion": 1, "dependencies": {"w": {"version": "1.0.0"}}}
        with self.assertRaises(Unsupported):
            npm_document(json.dumps(doc).encode(), LOCK)


class CargoShapeTests(unittest.TestCase):
    def test_direct_transitive_and_diamond(self):
        graph = cargo_graph(("app", "0.1.0", None, ["b", "a 1.0.0"]),
                            ("a", "1.0.0", CRATES, ["c"]), ("b", "1.0.0", CRATES, ["c 1.0.0"]),
                            ("c", "1.0.0", CRATES, [f"w 1.0.0 ({CRATES})"]), ("w", "1.0.0", CRATES, []))
        direct = graph.paths(pkg("a", ecosystem="crates.io"))
        self.assertEqual(refs(direct), [[".", "app@0.1.0", "a@1.0.0"]])
        self.assertEqual(direct["paths"][0][0], {"ref": ".", "name": "Cargo.lock", "version": None})
        self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))), [
            [".", "app@0.1.0", "a@1.0.0", "c@1.0.0", "w@1.0.0"], [".", "app@0.1.0", "b@1.0.0", "c@1.0.0", "w@1.0.0"]])
        # The Trivy ecosystem name joins the same package URL.
        self.assertEqual(graph.paths(pkg("w", ecosystem="cargo"))["status"], "available")

    def test_cycles_and_disconnected_packages(self):
        graph = cargo_graph(("app", "0.1.0", None, ["a"]), ("a", "1.0.0", CRATES, ["b"]),
                            ("b", "1.0.0", CRATES, ["a", "w"]), ("w", "1.0.0", CRATES, ["w"]),
                            ("orphan", "1.0.0", CRATES, ["x"]), ("x", "1.0.0", CRATES, []))
        self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))),
                         [[".", "app@0.1.0", "a@1.0.0", "b@1.0.0", "w@1.0.0"]])
        self.assertEqual(graph.paths(pkg("x", ecosystem="crates.io")), {"status": "no_path", "paths": []})

    def test_workspace_members_and_versions(self):
        # cli depends on the member core; only members that nothing depends on hang off the root.
        graph = cargo_graph(("cli", "0.1.0", None, ["core", "w 2.0.0"]), ("core", "0.1.0", None, ["w 1.0.0"]),
                            ("w", "1.0.0", CRATES, []), ("w", "2.0.0", CRATES, []))
        self.assertEqual(refs(graph.paths(pkg("w", "1.0.0", "crates.io"))),
                         [[".", "cli@0.1.0", "core@0.1.0", "w@1.0.0"]])
        self.assertEqual(refs(graph.paths(pkg("w", "2.0.0", "crates.io"))), [[".", "cli@0.1.0", "w@2.0.0"]])

    def test_one_version_from_two_sources_is_ambiguous(self):
        graph = cargo_graph(("app", "0.1.0", None, [f"w 1.0.0 ({CRATES})", f"w 1.0.0 ({MIRROR})"]),
                            ("w", "1.0.0", CRATES, []), ("w", "1.0.0", MIRROR, []))
        self.assertEqual(graph.paths(pkg("w", ecosystem="crates.io")), {"status": "ambiguous_component", "paths": []})


    def test_git_sources_match_without_their_commit(self):
        # Cargo writes a git source in dependency strings without the #commit fragment of the package's source.
        one, two = "git+https://git.example.test/one", "git+https://git.example.test/two"
        graph = cargo_graph(("app", "0.1.0", None, [f"dep 1.0.0 ({one})", f"dep 1.0.0 ({two})"]),
                            ("dep", "1.0.0", one + "#" + "a" * 40, ["w"]), ("dep", "1.0.0", two + "#" + "b" * 40, []),
                            ("w", "1.0.0", CRATES, []))
        self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))),
                         [[".", "app@0.1.0", f"dep@1.0.0 ({one}#{'a' * 40})", "w@1.0.0"]])

    def test_git_sources_match_like_cargo_source_ids(self):
        # Shapes written by cargo: versions 1 to 3 leave a `#` in a branch name unencoded, before the #commit.
        sha = "#" + "d" * 40
        url = "git+https://git.example.test/"
        cases = [(f"{url}s?branch=feat/x#y{sha}", f"{url}s?branch=feat/x#y"),
                 (f"{url}s?branch=feat%2Fx%23y{sha}", f"{url}s?branch=feat%2Fx%23y"),
                 (f"{url}t?tag=v1{sha}", f"{url}t?tag=v1"),
                 (f"{url}r?rev={'d' * 40}{sha}", f"{url}r?rev={'d' * 40}"),
                 # Cargo's canonical URL ignores a trailing `/` or `.git`, and case on github.com.
                 (f"{url}x.git{sha}", f"{url}x/"),
                 (f"git+https://github.com/Org/Repo.git{sha}", "git+https://github.com/org/repo")]
        for source, written in cases:
            for version in ("", "version = 3\n"):
                with self.subTest(source=source, version=version):
                    raw = version.encode() + cargo_lock(
                        ("app", "0.1.0", None, [f"g 0.1.0 ({written})", f"g 0.1.0 ({url}other)"]),
                        ("g", "0.1.0", source, ["w"]), ("g", "0.1.0", f"{url}other{sha}", []),
                        ("w", "1.0.0", CRATES, [])).replace(b"version = 4\n", b"")
                    graph = DependencyGraph(cargo_document(raw, "Cargo.lock"))
                    self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))),
                                     [[".", "app@0.1.0", f"g@0.1.0 ({source})", "w@1.0.0"]])
        # A named branch is not the default branch, and a branch is not a tag.
        for source, written in ((f"{url}m?branch=main{sha}", f"{url}m"), (f"{url}t?tag=v1{sha}", f"{url}t?branch=v1")):
            with self.subTest(source=source, written=written):
                graph = cargo_graph(("app", "0.1.0", None, [f"g 0.1.0 ({written})"]), ("g", "0.1.0", source, ["w"]),
                                    ("w", "1.0.0", CRATES, []))
                self.assertEqual(graph.paths(pkg("w", ecosystem="crates.io"))["status"], "no_path")

    def test_the_default_branch_is_master_only_before_version_3(self):
        sha = "#" + "d" * 40
        url = "git+https://git.example.test/m"
        # Version 1 and 2 lockfiles write `branch=master` in the package's source but not in dependency strings.
        raw = cargo_lock(("app", "0.1.0", None, [f"m 0.1.0 ({url})", f"m 0.1.0 ({url}2)"]),
                         ("m", "0.1.0", f"{url}?branch=master{sha}", ["w"]), ("m", "0.1.0", f"{url}2{sha}", []),
                         ("w", "1.0.0", CRATES, [])).replace(b"version = 4\n", b"")
        graph = DependencyGraph(cargo_document(raw, "Cargo.lock"))
        self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))),
                         [[".", "app@0.1.0", f"m@0.1.0 ({url}?branch=master{sha})", "w@1.0.0"]])
        # From version 3, Cargo keeps the default branch and `branch=master` of one repository apart.
        for version in (3, 4):
            with self.subTest(version=version):
                raw = cargo_lock(("app", "0.1.0", None, [f"m 0.1.0 ({url})", f"m 0.1.0 ({url}?branch=master)"]),
                                 ("m", "0.1.0", url + sha, ["hub"]), ("m", "0.1.0", f"{url}?branch=master{sha}", ["w"]),
                                 ("hub", "1.0.0", CRATES, []), ("w", "1.0.0", CRATES, []))
                graph = DependencyGraph(cargo_document(raw.replace(b"version = 4", f"version = {version}".encode()),
                                                       "Cargo.lock"))
                self.assertEqual(refs(graph.paths(pkg("hub", ecosystem="crates.io"))),
                                 [[".", "app@0.1.0", f"m@0.1.0 ({url}{sha})", "hub@1.0.0"]])
                self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))),
                                 [[".", "app@0.1.0", f"m@0.1.0 ({url}?branch=master{sha})", "w@1.0.0"]])
                raw = cargo_lock(("app", "0.1.0", None, [f"m 0.1.0 ({url})"]),
                                 ("m", "0.1.0", f"{url}?branch=master{sha}", ["w"]), ("w", "1.0.0", CRATES, []))
                graph = DependencyGraph(cargo_document(raw.replace(b"version = 4", f"version = {version}".encode()),
                                                       "Cargo.lock"))
                self.assertEqual(graph.paths(pkg("w", ecosystem="crates.io"))["status"], "no_path")

    def test_members_in_a_cycle_are_still_roots(self):
        # core dev-depends on core-test, which depends on core, so neither lacks an incoming edge.
        graph = cargo_graph(("core-test", "0.1.0", None, ["core"]), ("core", "0.1.0", None, ["core-test", "w"]),
                            ("w", "1.0.0", CRATES, []))
        self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))), [[".", "core@0.1.0", "w@1.0.0"]])
        self.assertEqual(refs(graph.paths(pkg("core-test", "0.1.0", "crates.io"))),
                         [[".", "core@0.1.0", "core-test@0.1.0"]])

    def test_a_dependency_without_source_names_the_path_package(self):
        # Cargo never writes the source of a path package, even when a git package has the same name and version.
        git = "git+https://git.example.test/dep"
        doc = cargo_document(cargo_lock(("app", "0.1.0", None, ["dep 1.0.0", f"dep 1.0.0 ({git})"]),
                                        ("dep", "1.0.0", None, ["w"]), ("dep", "1.0.0", git + "#" + "c" * 40, []),
                                        ("w", "1.0.0", CRATES, [])), "Cargo.lock")
        self.assertEqual(refs(DependencyGraph(doc).paths(pkg("w", ecosystem="crates.io"))),
                         [[".", "app@0.1.0", "dep@1.0.0 (path)", "w@1.0.0"]])
        self.assertEqual([c["bom-ref"] for c in doc["components"] if "None" in c["bom-ref"]], [])

    def test_version_one_root_table_is_a_package(self):
        raw = (f'[root]\nname = "app"\nversion = "0.1.0"\ndependencies = ["w 1.0.0 ({CRATES})"]\n\n'
               f'[[package]]\nname = "w"\nversion = "1.0.0"\nsource = "{CRATES}"\n\n'
               f'[metadata]\n"checksum w 1.0.0 ({CRATES})" = "{"0" * 64}"\n').encode()
        graph = DependencyGraph(cargo_document(raw, "Cargo.lock"))
        self.assertEqual(refs(graph.paths(pkg("w", ecosystem="crates.io"))), [[".", "app@0.1.0", "w@1.0.0"]])

    def test_many_sources_of_one_version_resolve_quickly(self):
        rows = [("a", "1", f"s{i}", []) for i in range(8190)]
        rows.append(("app", "0.1.0", None, [f"a 1 (s{i % 8190})" for i in range(32768)]))
        raw = cargo_lock(*rows)
        started = time.monotonic()
        doc = cargo_document(raw, "Cargo.lock")
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(len(next(d for d in doc["dependencies"] if d["ref"] == "app@0.1.0")["dependsOn"]), 8190)

    def test_long_git_queries_resolve_quickly(self):
        # Close to 16 MiB of git sources whose queries have many fields; each dependency names a distinct string.
        query = "branch=a&" * 450
        rows = [("a", "1", f"git+https://git.example.test/{i}?{query}#c", ["w"]) for i in range(200)]
        rows.append(("app", "0.1.0", None, [f"a 1 (git+https://git.example.test/{i % 200}?{query}ref=a)"
                                            for i in range(3800)]))
        raw = cargo_lock(*rows, ("w", "1.0.0", CRATES, []))
        self.assertLess(len(raw), 16 << 20)
        started = time.monotonic()
        doc = cargo_document(raw, "Cargo.lock")
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(len(next(d for d in doc["dependencies"] if d["ref"] == "app@0.1.0")["dependsOn"]), 200)


class DeriveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()
        self.good = npm_bytes({"node_modules/a": {"version": "1.0.0"}})

    def write(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def statuses(self, *manifests, limit=32):
        graphs, statuses = derive(self.root, manifests, limit)
        for manifest, (graph, digest, source) in graphs.items():
            self.assertIsInstance(graph, DependencyGraph)
            self.assertEqual(digest, hashlib.sha256((self.root / manifest).read_bytes()).hexdigest())
            self.assertEqual(source, "lockfile")
        return {**{m: "graph" for m in graphs}, **statuses}

    def test_supported_unsupported_and_missing(self):
        self.write(LOCK, self.good)
        self.write("shrink/npm-shrinkwrap.json", self.good)
        self.write("rust/Cargo.lock", cargo_lock(("app", "0.1.0", None, [])))
        self.write("py/requirements.txt", b"w==1.0.0\n")
        self.write("old/" + LOCK, json.dumps({"lockfileVersion": 1, "dependencies": {}}).encode())
        manifests = [LOCK, "shrink/npm-shrinkwrap.json", "rust/Cargo.lock", "py/requirements.txt",
                     "yarn.lock", "pnpm-lock.yaml", "go.mod", "old/" + LOCK, "absent/" + LOCK]
        self.assertEqual(self.statuses(*manifests), {
            LOCK: "graph", "shrink/npm-shrinkwrap.json": "graph", "rust/Cargo.lock": "graph",
            "py/requirements.txt": "unsupported_manifest", "yarn.lock": "unsupported_manifest",
            "pnpm-lock.yaml": "unsupported_manifest", "go.mod": "unsupported_manifest",
            "old/" + LOCK: "unsupported_manifest", "absent/" + LOCK: "unreadable_manifest"})

    def test_untrusted_files_are_refused_without_content(self):
        cases = {
            "json/" + LOCK: b'{"lockfileVersion": 3, "packages": ' + CANARY.encode(),
            "nan/" + LOCK: b'{"lockfileVersion": 3, "packages": {"": {"x": NaN}}}',
            "type/" + LOCK: json.dumps({"lockfileVersion": 3, "packages": []}).encode(),
            "deps/" + LOCK: json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": []}}}).encode(),
            "name/" + LOCK: npm_bytes({"node_modules/a": {"name": CANARY + "\n", "version": "1.0.0"}}),
            "surrogate/" + LOCK: npm_bytes({"node_modules/a": {"version": "1.0.0\ud800"}}),
            "utf8/" + LOCK: b"\xff\xfe" + CANARY.encode(),
            "toml/Cargo.lock": b"[[package]\nname = '" + CANARY.encode() + b"'",
            "field/Cargo.lock": b'[[package]]\nversion = "1"\n',
            "deep/Cargo.lock": b"x = " + b"[" * 100000 + b"]" * 100000,
            "dup/Cargo.lock": cargo_lock(("a", "1.0.0", CRATES, []), ("a", "1.0.0", CRATES, [])),
            "root/Cargo.lock": b"root = 5\n" + cargo_lock(("a", "1.0.0", CRATES, [])),
            "rootname/Cargo.lock": b'[root]\nversion = "1"\n',
            "lookup/" + LOCK: npm_bytes({"/".join(["x"] * 2048)[:4095]: {"dependencies": {
                f"d{i}": "1" for i in range(32767)}}}),
            "dir/" + LOCK: None,
        }
        for manifest, data in cases.items():
            if data is None:
                (self.root / manifest).mkdir(parents=True)
            else:
                self.write(manifest, data)
        found = self.statuses(*cases)
        self.assertEqual(found, {m: "unreadable_manifest" for m in cases})

    def test_symlinked_lockfile_is_refused(self):
        real = self.write("real/" + LOCK, self.good)
        (self.root / "file").mkdir()
        symlink(real, self.root / "file" / LOCK)
        self.assertEqual(self.statuses("file/" + LOCK), {"file/" + LOCK: "unreadable_manifest"})

    def test_linked_directories_are_never_followed(self):
        self.write("real/" + LOCK, self.good)
        symlink(self.root / "real", self.root / "folder", directory=True)
        outside = Path(self.root.parent) / "outside"
        outside.mkdir()
        (outside / LOCK).write_bytes(self.good)
        symlink(outside, self.root / "escape", directory=True)
        self.assertEqual(self.statuses("folder/" + LOCK, "escape/" + LOCK), {
            "folder/" + LOCK: "unreadable_manifest", "escape/" + LOCK: "unreadable_manifest"})

    def test_hardlinked_lockfile_is_refused(self):
        real = self.write("real/" + LOCK, self.good)
        hard = self.root / "hard"
        hard.mkdir()
        os.link(real, hard / LOCK)
        self.assertEqual(self.statuses("hard/" + LOCK), {"hard/" + LOCK: "unreadable_manifest"})

    def test_non_canonical_manifests_are_not_opened(self):
        self.write(LOCK, self.good)
        for manifest in ("./" + LOCK, "a/../" + LOCK, "/" + LOCK, "sub\\" + LOCK):
            with self.subTest(manifest=manifest):
                self.assertEqual(self.statuses(manifest), {manifest: "unreadable_manifest"})

    def test_size_node_and_edge_limits(self):
        self.write(LOCK, self.good)
        with mock.patch.object(lockfile_graph, "MAX_GRAPH_BYTES", 16):
            self.assertEqual(self.statuses(LOCK), {LOCK: "unreadable_manifest"})
        many = npm_bytes({f"node_modules/p{i}": {"version": "1.0.0"} for i in range(4)})
        self.write("many/" + LOCK, many)
        with mock.patch.object(lockfile_graph, "MAX_NODES", 4):
            self.assertEqual(self.statuses("many/" + LOCK), {"many/" + LOCK: "unreadable_manifest"})
        with mock.patch.object(lockfile_graph, "MAX_EDGES", 0):
            self.assertEqual(self.statuses(LOCK), {LOCK: "unreadable_manifest"})
        crates = cargo_lock(*((f"c{i}", "1.0.0", CRATES, []) for i in range(5)))
        self.write("Cargo.lock", crates)
        with mock.patch.object(lockfile_graph, "MAX_NODES", 4):
            self.assertEqual(self.statuses("Cargo.lock"), {"Cargo.lock": "unreadable_manifest"})

    def test_graph_limit_truncates_later_manifests_in_order(self):
        for folder in "abc":
            self.write(f"{folder}/{LOCK}", self.good)
        self.write("z/go.mod", b"module example.test\n")
        self.assertEqual(self.statuses(f"c/{LOCK}", f"a/{LOCK}", "z/go.mod", f"b/{LOCK}", limit=2), {
            f"a/{LOCK}": "graph", f"b/{LOCK}": "graph", f"c/{LOCK}": "truncated", "z/go.mod": "unsupported_manifest"})


def osv(entries):
    """OSV lockfile results: entries are (manifest, ecosystem, name, version, rule)."""
    results = {}
    for manifest, ecosystem, name, version, rule in entries:
        group = results.setdefault(manifest, {"source": {"path": manifest, "type": "lockfile"}, "packages": []})
        group["packages"].append({"package": {"name": name, "version": version, "ecosystem": ecosystem},
                                  "vulnerabilities": [{"id": rule, "database_specific": {"severity": "HIGH"}}]})
    return {"results": list(results.values())}


class ScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.repo = self.folder / "project"
        (self.repo / "web").mkdir(parents=True)
        (self.repo / "rust").mkdir()
        (self.repo / "Dockerfile").write_text("FROM scratch\nUSER 0\n", encoding="utf-8")
        self.root_lock = npm_bytes({"node_modules/a": {"version": "1.0.0", "dependencies": {"w": "^1"}},
                                    "node_modules/w": {"version": "1.0.0"}})
        (self.repo / LOCK).write_bytes(self.root_lock)
        # A second manifest installs another version of the same package through a different parent.
        (self.repo / "web" / LOCK).write_bytes(npm_bytes(
            {"node_modules/b": {"version": "1.0.0", "dependencies": {"w": "^2"}},
             "node_modules/w": {"version": "2.0.0"}}, root={"name": "web", "dependencies": {"b": "^1"}}))
        (self.repo / "rust" / "Cargo.lock").write_bytes(cargo_lock(
            ("svc", "0.1.0", None, ["w"]), ("w", "1.0.0", CRATES, [])))
        self.osv = save(self.folder, "osv.json", osv([
            (LOCK, "npm", "w", "1.0.0", "GHSA-root"), (LOCK, "npm", "w", "1.0.0", "GHSA-second"),
            ("web/" + LOCK, "npm", "w", "2.0.0", "GHSA-web"), ("rust/Cargo.lock", "crates.io", "w", "1.0.0", "RUSTSEC-w"),
            ("requirements.txt", "PyPI", "w", "1.0.0", "PYSEC-w"), ("gone/" + LOCK, "npm", "w", "1.0.0", "GHSA-gone"),
            (LOCK, "npm", "stale", "1.0.0", "GHSA-stale")]))

    def scan(self, *args, expected=(1,)):
        run = cli("scan", self.repo, "--engines", "none", "--osv", self.osv, *args)
        self.assertIn(run.returncode, expected, run.stderr)
        self.assertNotIn(CANARY, run.stdout + run.stderr)
        return validate(json.loads(run.stdout)), run.returncode, run.stdout

    def by_rule(self, report):
        return {h["rule"]: h for h in report["findings"]}

    def test_paths_for_each_manifest_and_explicit_statuses(self):
        report, status, output = self.scan("--derive-dependency-paths")
        hits = self.by_rule(report)
        self.assertEqual(refs(hits["GHSA-root"]["dependency_paths"]), [[".", "node_modules/a", "node_modules/w"]])
        self.assertEqual(hits["GHSA-second"]["dependency_paths"], hits["GHSA-root"]["dependency_paths"])
        self.assertEqual(refs(hits["GHSA-web"]["dependency_paths"]), [[".", "node_modules/b", "node_modules/w"]])
        self.assertEqual(hits["GHSA-web"]["dependency_paths"]["paths"][0][-1]["version"], "2.0.0")
        self.assertEqual(refs(hits["RUSTSEC-w"]["dependency_paths"]), [[".", "svc@0.1.0", "w@1.0.0"]])
        self.assertEqual(hits["PYSEC-w"]["dependency_paths"], {"status": "unsupported_manifest", "paths": []})
        self.assertEqual(hits["GHSA-gone"]["dependency_paths"], {"status": "unreadable_manifest", "paths": []})
        self.assertEqual(hits["GHSA-stale"]["dependency_paths"], {"status": "unmatched_component", "paths": []})
        self.assertNotIn("dependency_paths", hits["CRAB-CTR-001"])
        digest = lambda path: hashlib.sha256((self.repo / path).read_bytes()).hexdigest()  # noqa: E731
        self.assertEqual(report["dependency_graphs"], [
            {"manifest": LOCK, "sha256": digest(LOCK), "findings": 3, "source": "lockfile"},
            {"manifest": "rust/Cargo.lock", "sha256": digest("rust/Cargo.lock"), "findings": 1, "source": "lockfile"},
            {"manifest": "web/" + LOCK, "sha256": digest("web/" + LOCK), "findings": 1, "source": "lockfile"}])

        # Identity, groups, policy and exit status do not depend on the flag, and output is deterministic.
        plain, plain_status, plain_output = self.scan()
        self.assertEqual(plain_status, status)
        self.assertEqual(self.scan("--derive-dependency-paths")[2], output)
        del report["dependency_graphs"]
        for hit in report["findings"]:
            hit.pop("dependency_paths", None)
        self.assertEqual(report, plain)
        self.assertEqual(json.dumps(report, indent=2) + "\n", plain_output)

    def test_a_supplied_graph_wins_for_its_manifest(self):
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "app", "bom-ref": "app"}},
               "components": [{"bom-ref": "w", "name": "w", "version": "1.0.0", "purl": "pkg:npm/w@1.0.0"}],
               "dependencies": [{"ref": "app", "dependsOn": ["w"]}]}
        path = save(self.folder, "bom.json", bom)
        report, _, _ = self.scan("--derive-dependency-paths", "--dependency-graph", LOCK, path)
        self.assertEqual(refs(self.by_rule(report)["GHSA-root"]["dependency_paths"]), [["app", "w"]])
        rows = {row["manifest"]: row for row in report["dependency_graphs"]}
        self.assertEqual(rows[LOCK], {"manifest": LOCK, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                      "findings": 3})
        self.assertEqual(rows["web/" + LOCK]["source"], "lockfile")

    def test_without_the_flag_nothing_is_derived(self):
        report, _, _ = self.scan()
        self.assertFalse(any("dependency_paths" in h for h in report["findings"]))
        self.assertNotIn("dependency_graphs", report)
        flagged, _, _ = self.scan("--dependency-graph", "other/" + LOCK,
                                  save(self.folder, "empty.json", {"bomFormat": "CycloneDX", "specVersion": "1.6"}))
        self.assertEqual(self.by_rule(flagged)["GHSA-web"]["dependency_paths"], {"status": "not_supplied", "paths": []})

    def test_malformed_lockfiles_do_not_stop_the_scan(self):
        (self.repo / LOCK).write_bytes(b'{"lockfileVersion": 3, "packages": {"' + CANARY.encode())
        report, status, _ = self.scan("--derive-dependency-paths")
        self.assertEqual(status, 1)
        self.assertEqual(report["errors"], [])
        self.assertEqual(self.by_rule(report)["GHSA-root"]["dependency_paths"]["status"], "unreadable_manifest")
        self.assertNotIn(LOCK, [row["manifest"] for row in report["dependency_graphs"]])

    def test_ci_accepts_the_flag(self):
        out = self.folder / "artifacts"
        environ = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "RUNNER_"))
                   and key not in ("CI", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "CRAB_TOKEN")}
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.repo), "--engines", "none",
                              "--osv", str(self.osv), "--derive-dependency-paths", "--output-dir", str(out)],
                             capture_output=True, text=True, cwd=ROOT, env=environ)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads((out / "report.json").read_bytes()))
        self.assertEqual([g["source"] for g in report["dependency_graphs"]], ["lockfile"] * 3)

    def test_saved_reports_rerender_gate_and_compare_with_older_reports(self):
        base = ("scan", self.repo, "--engines", "none", "--osv", self.osv, "--revision", "1" * 40,
                "--repository", "https://git.example.test/app")
        older = self.folder / "older.json"
        run = cli(*base, "--output", older)
        self.assertEqual(run.returncode, 1, run.stderr)
        saved = self.folder / "report.json"
        run = cli(*base, "--derive-dependency-paths", "--new-since", older, "--output", saved)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads(saved.read_bytes()))
        self.assertEqual((report["comparison"]["new"], report["comparison"]["unchanged"]), (0, 8))
        self.assertEqual(json.loads(cli("report", saved).stdout), report)
        regated = reevaluate(copy.deepcopy(report))
        self.assertEqual(regated["findings"], report["findings"])
        self.assertEqual(regated["dependency_graphs"], report["dependency_graphs"])
        gate = cli("gate", saved)
        self.assertEqual((gate.returncode, json.loads(gate.stdout)), (1, report["policy"]))
        # The older report as base for the newer one, and the newer one as base for an unflagged scan.
        back = cli(*base, "--new-since", saved)
        self.assertEqual(back.returncode, 1, back.stderr)
        self.assertEqual((json.loads(back.stdout)["comparison"]["new"], json.loads(back.stdout)["comparison"]["unchanged"]),
                         (0, 8))
        for fmt in ("sarif", "markdown", "html", "csv"):
            with self.subTest(fmt=fmt):
                self.assertEqual(cli("report", saved, "--format", fmt).returncode, 0)
        work = cli("remediation", saved, "--format", "json")
        self.assertEqual(work.returncode, 0, work.stderr)


class SchemaTests(unittest.TestCase):
    def test_new_statuses_carry_no_paths_and_source_is_bounded(self):
        import jsonschema
        report = json.loads((ROOT / "tests/fixtures/report-v3.json").read_bytes())
        target = next(i for i, h in enumerate(report["findings"]) if h.get("manifest"))
        node = {"ref": ".", "name": "app", "version": None}

        def check(value, row=None):
            doc = copy.deepcopy(report)
            doc["findings"][target]["dependency_paths"] = value
            if row is not None:
                doc["dependency_graphs"] = [row]
            return jsonschema.Draft202012Validator(SCHEMA).is_valid(doc)

        row = {"manifest": LOCK, "sha256": "a" * 64, "findings": 1}
        for status in ("unsupported_manifest", "unreadable_manifest"):
            with self.subTest(status=status):
                self.assertTrue(check({"status": status, "paths": []}))
                self.assertFalse(check({"status": status, "paths": [[node, dict(node, ref="w")]]}))
        self.assertTrue(check({"status": "no_path", "paths": []}, dict(row, source="lockfile")))
        self.assertTrue(check({"status": "no_path", "paths": []}, row))
        self.assertFalse(check({"status": "no_path", "paths": []}, dict(row, source="syft")))


if __name__ == "__main__":
    unittest.main()

"""Offline reachability evidence for Python dependency advisories (--advisory-symbols). Synthetic fixtures only."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import jsonschema

from crab_risk_scan import pipeline, reachability
from crab_risk_scan.__main__ import main
from crab_risk_scan.pipeline import scan as scan_tree
from crab_risk_scan.policy import reevaluate
from crab_risk_scan.reporting import collect
from test_output_safety import symlink
from test_reports import ROOT, SCHEMA, cli, cyclonedx, save, trivy_doc, trivy_row, validate

CANARY = "SYNTHETIC_CANARY"
RULE = "PYSEC-2099-1"
CVE = "CVE-2099-0001"
SYMBOLS = ("widgetlib.parse", "widgetlib.sub.Thing")
SYMBOL_SCHEMA = jsonschema.Draft202012Validator(
    json.loads((ROOT / "crab_risk_scan/schemas/advisory-symbols-v1.schema.json").read_bytes()))


def vulnerability(rule=RULE, aliases=(CVE,), severity="HIGH"):
    return {"id": rule, "aliases": list(aliases), "database_specific": {"severity": severity}}


def lockfile(manifest="requirements.txt", name="widgetlib", ecosystem="PyPI", vulnerabilities=None):
    return {"source": {"path": manifest, "type": "lockfile"}, "packages": [
        {"package": {"name": name, "version": "1.0.0", "ecosystem": ecosystem},
         "vulnerabilities": vulnerabilities if vulnerabilities is not None else [vulnerability()]}]}


def entry(symbols=SYMBOLS, advisory=RULE, aliases=(CVE,), package="widgetlib", ecosystem="PyPI"):
    return {"id": advisory, "aliases": list(aliases), "ecosystem": ecosystem, "package": package,
            "symbols": list(symbols)}


def metadata(*entries, **top):
    return dict({"version": 1, "source": "synthetic-feed", "as_of": "2099-01-01",
                 "advisories": list(entries) if entries else [entry()]}, **top)


def run_main(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            status = main([str(a) for a in args])
        except SystemExit as exc:
            status = exc.code
    return status, out.getvalue(), err.getvalue()


def strip(report):
    """The report without reachability evidence."""
    report = copy.deepcopy(report)
    report.pop("reachability", None)
    for hit in report["findings"]:
        hit.pop("reachability", None)
    return report


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.repo = self.folder / "project"
        self.symbols = save(self.folder, "symbols.json", metadata())
        self.osv = save(self.folder, "osv.json", {"results": [lockfile()]})
        self.fresh()

    def fresh(self):
        if self.repo.exists():
            shutil.rmtree(self.repo)
        self.repo.mkdir()
        self.write("requirements.txt", "widgetlib==1.0.0\n")

    def write(self, relative, text):
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def collect(self, symbols=None, osv=None, **options):
        report = collect(scan_tree(self.repo), root=self.repo, inputs=[("osv", osv or self.osv, {"origin": "report"})],
                         advisory_symbols=reachability.load(symbols or self.symbols, self.repo), **options)
        return validate(report)

    def evidence(self, files, symbols=None, *, report=False, **options):
        """Reachability of the widgetlib advisory for a fresh tree holding `files`."""
        self.fresh()
        for relative, text in files.items():
            self.write(relative, text)
        path = save(self.folder, "custom.json", metadata(entry(symbols))) if symbols else None
        result = self.collect(path, **options)
        hit = next(h for h in result["findings"] if h["rule"] == RULE)
        return (hit["reachability"], result) if report else hit["reachability"]

    def scan(self, *args, expected=(0, 1)):
        run = cli("scan", self.repo, "--engines", "none", "--osv", self.osv, *args)
        self.assertIn(run.returncode, expected, run.stderr)
        self.assertNotIn(CANARY, run.stdout + run.stderr)
        return validate(json.loads(run.stdout)), run


class DirectCallTests(Case):
    def test_direct_call_records_source_symbol_and_location(self):
        found = self.evidence({"app/main.py": f"import widgetlib\n# ünïcode {CANARY}\nx = 'é'; widgetlib.parse(x)\n"})
        self.assertEqual(found["status"], "observed")
        self.assertEqual(found["analysis"], "first_party_direct_calls")
        # Line 3 holds a two-byte character before the call: the column counts characters, not bytes.
        self.assertEqual(found["calls"], [{"symbol": "widgetlib.parse", "path": "app/main.py", "line": 3, "column": 10}])
        self.assertEqual(found["call_count"], 1)
        self.assertEqual(found["metadata"], {"source": "synthetic-feed", "as_of": "2099-01-01", "advisories": [RULE]})
        self.assertEqual(found["symbols"], sorted(SYMBOLS))
        self.assertEqual(found["symbol_count"], 2)
        self.assertEqual((found["scope"], found["files"], found["reasons"]), (".", 1, []))

    def test_aliases_and_import_forms(self):
        cases = {
            "module alias": "import widgetlib as w\nw.parse(1)\n",
            "function alias": "from widgetlib import parse as p\np(1)\n",
            "submodule import": "import widgetlib.sub\nwidgetlib.sub.Thing()\n",
            "from submodule": "from widgetlib.sub import Thing\nThing()\n",
            "submodule alias": "import widgetlib.sub as ws\nws.Thing()\n",
            "from package": "from widgetlib import sub\nsub.Thing()\n",
            "decorator": "import widgetlib\n@widgetlib.parse\ndef handler():\n    pass\n",
            "nested call": "import widgetlib\ndef f():\n    return [widgetlib.parse(v) for v in range(3)]\n",
        }
        for label, code in cases.items():
            with self.subTest(label=label):
                found = self.evidence({"main.py": code})
                self.assertEqual((found["status"], found["reasons"], found["call_count"]), ("observed", [], 1))
                self.assertEqual(found["calls"][0]["path"], "main.py")

    def test_no_observed_call(self):
        found = self.evidence({"app/main.py": "import widgetlib\nwidgetlib.safe()\n", "app/util.py": "VALUE = 1\n"})
        self.assertEqual((found["status"], found["reasons"], found["calls"], found["call_count"]),
                         ("not_observed", [], [], 0))
        self.assertEqual(found["files"], 2)
        self.assertEqual(found["metadata"]["advisories"], [RULE])

    def test_annotations_are_not_references(self):
        code = ("import widgetlib\nx: widgetlib.Parser = None\n"
                "def f(a: widgetlib.Parser) -> widgetlib.Parser:\n    return a\n")
        found = self.evidence({"main.py": code}, ["widgetlib.Parser"])
        self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))

    def test_calls_inside_annotations_are_calls(self):
        # Parameter, return and variable annotations are evaluated: a call written in one runs.
        for code in ("import widgetlib\ndef f(x: widgetlib.parse('int')):\n    pass\n",
                     "import widgetlib\ndef f() -> widgetlib.parse('int'):\n    pass\n",
                     "import widgetlib\nx: widgetlib.parse('int') = 1\n"):
            with self.subTest(code=code):
                found = self.evidence({"main.py": code})
                self.assertEqual((found["status"], found["call_count"]), ("observed", 1))
        # An affected symbol handed to a call in an annotation (Annotated[str, Depends(parse)]) is passed, not called.
        found = self.evidence({"main.py": "import widgetlib\ndef f(x: Annotated[str, Depends(widgetlib.parse)]):\n"
                                          "    pass\n"})
        self.assertEqual((found["status"], found["reasons"]), ("unknown", ["indirect_reference"]))

    def test_importing_without_a_call_is_not_observed(self):
        found = self.evidence({"main.py": "import widgetlib\nfrom widgetlib import parse\n"})
        self.assertEqual(found["status"], "not_observed")

    def test_constructor_call_of_an_affected_class(self):
        found = self.evidence({"main.py": "from widgetlib import Parser\nParser()\n"}, ["widgetlib.Parser"])
        self.assertEqual(found["status"], "observed")


class DynamicDispatchTests(Case):
    def assert_unknown(self, code, reason, symbols=None):
        found = self.evidence({"main.py": code}, symbols)
        self.assertEqual(found["status"], "unknown")
        self.assertIn(reason, found["reasons"])
        self.assertEqual((found["calls"], found["call_count"]), ([], 0))
        return found

    def test_unsupported_dispatch(self):
        cases = [
            ("getattr", "import widgetlib\ngetattr(widgetlib, name)(1)\n", "dynamic_attribute", None),
            ("getattr on instance", "import widgetlib\ngetattr(widgetlib.Parser(), name)()\n", "dynamic_attribute",
             ["widgetlib.Parser.feed"]),
            ("vars", "import widgetlib\nvars(widgetlib)['parse'](1)\n", "dynamic_attribute", None),
            ("__dict__", "import widgetlib\nwidgetlib.__dict__['parse'](1)\n", "dynamic_attribute", None),
            ("__dict__.get", "import widgetlib\nwidgetlib.__dict__.get('parse')(1)\n", "dynamic_attribute", None),
            ("class __dict__.get", "import widgetlib\nwidgetlib.Parser.__dict__.get('feed')(p)\n",
             "dynamic_attribute", ["widgetlib.Parser.feed"]),
            ("__getattribute__", "import widgetlib\nwidgetlib.__getattribute__('parse')(1)\n", "dynamic_attribute",
             None),
            ("globals", "from widgetlib import parse\nglobals()['parse']('x')\n", "dynamic_attribute", None),
            ("locals", "from widgetlib import parse\nlocals()['parse']('x')\n", "dynamic_attribute", None),
            ("vars without argument", "from widgetlib import parse\nvars()['parse']('x')\n", "dynamic_attribute",
             None),
            ("globals of the module", "import widgetlib\nglobals()['widgetlib'].parse('x')\n", "dynamic_attribute",
             None),
            ("attrgetter", "import operator\nimport widgetlib\noperator.attrgetter(name)\n", "dynamic_attribute", None),
            ("assignment", "import widgetlib\nf = widgetlib.parse\n", "indirect_reference", None),
            ("argument", "import widgetlib\nlist(map(widgetlib.parse, items))\n", "indirect_reference", None),
            ("module value", "import widgetlib\nw = widgetlib\n", "indirect_reference", None),
            ("instance method", "import widgetlib\nwidgetlib.Parser().feed()\n", "member_access",
             ["widgetlib.Parser.feed"]),
            ("subclass", "import widgetlib\nclass X(widgetlib.Parser):\n    pass\n", "member_access",
             ["widgetlib.Parser"]),
            ("class member", "import widgetlib\nwidgetlib.Parser.from_string('')\n", "member_access",
             ["widgetlib.Parser"]),
            ("function member", "import widgetlib\nwidgetlib.parse.cache_clear()\n", "member_access", None),
            ("star import", "from widgetlib import *\nparse(1)\n", "star_import", None),
            ("exec", "exec(s)\n", "dynamic_code", None),
            ("eval", "eval(s)\n", "dynamic_code", None),
            ("builtins exec", "import builtins\nbuiltins.exec(s)\n", "dynamic_code", None),
        ]
        for label, code, reason, symbols in cases:
            with self.subTest(label=label):
                self.assert_unknown(code, reason, symbols)

    def test_dynamic_imports(self):
        cases = {
            "non-literal import_module": "import importlib\nimportlib.import_module(name)\n",
            "aliased import_module": "from importlib import import_module as im\nim(n)\n",
            "__import__ literal": "__import__('widgetlib').parse(1)\n",
            "sys.modules": "import sys\nsys.modules['widgetlib'].parse(1)\n",
            "spec from file": "import importlib.util\nimportlib.util.spec_from_file_location('m', p)\n",
            "runpy": "import runpy\nrunpy.run_path(p)\n",
            "literal submodule": "import importlib\nimportlib.import_module('widgetlib.sub')\n",
            "sys.modules.get": "import sys\nsys.modules.get('widgetlib').parse(1)\n",
            "sys.modules.setdefault": "import sys\nsys.modules.setdefault('widgetlib', m)\n",
            "sys.modules value": "import sys\nfor m in sys.modules.values():\n    m.parse(1)\n",
            "from sys import modules": "from sys import modules\nmodules.pop('widgetlib').parse(1)\n",
            "pkgutil.resolve_name": "import pkgutil\npkgutil.resolve_name('widgetlib:parse')(1)\n",
            "pydoc.locate": "import pydoc\npydoc.locate('widgetlib.parse')(1)\n",
            "importer from __import__": "__import__('importlib').import_module(name)\n",
            "__builtins__ attribute": "__builtins__.__import__('widgetlib').parse(1)\n",
            "__builtins__ key": "__builtins__['__import__']('widgetlib').parse(1)\n",
            "__builtins__ get": "__builtins__.get('__import__')('widgetlib').parse(1)\n",
            "getattr on builtins": "import builtins\ngetattr(builtins, name)('widgetlib')\n",
            "importlib __dict__": "import importlib\nimportlib.__dict__['import_module']('widgetlib')\n",
        }
        for label, code in cases.items():
            with self.subTest(label=label):
                self.assert_unknown(code, "dynamic_import")

    def test_unrelated_literal_import_and_shadowed_builtin(self):
        found = self.evidence({"main.py": "import importlib\nimportlib.import_module('json')\n"})
        self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))
        # A local function named exec is not the built-in.
        found = self.evidence({"main.py": "def exec(s):\n    return s\nexec('x')\n"})
        self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))
        # Module-level bindings and `global` names hide a builtin in the whole file.
        for code in ("from helpers import __import__\n__import__('widgetlib').parse(1)\n",
                     "def f():\n    global eval\n    eval = len\neval('widgetlib')\n"):
            with self.subTest(code=code):
                found = self.evidence({"main.py": code})
                self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))

    def test_scoped_bindings_do_not_hide_builtins(self):
        # A parameter, local, class attribute or comprehension variable named like a builtin leaves the real
        # builtin in use elsewhere in the file.
        for code, reason in (("def helper(__import__):\n    pass\n__import__('widgetlib').parse('x')\n", "dynamic_import"),
                             ("def helper():\n    __import__ = len\n__import__('widgetlib')\n", "dynamic_import"),
                             ("class C:\n    exec = None\nexec('import widgetlib')\n", "dynamic_code"),
                             ("[getattr for getattr in ()]\nimport widgetlib\ngetattr(widgetlib, 'parse')(1)\n",
                              "dynamic_attribute"),
                             ("f = lambda vars: vars\nimport widgetlib\nvars(widgetlib)['parse'](1)\n",
                              "dynamic_attribute")):
            with self.subTest(code=code):
                found = self.evidence({"main.py": code})
                self.assertEqual(found["status"], "unknown")
                self.assertIn(reason, found["reasons"])
        # A membership test or a key listing reads no module; neither do unrelated lookups on helper modules.
        for code in ("import sys\nif 'widgetlib' in sys.modules:\n    pass\n",
                     "import sys\nif 'widgetlib' not in sys.modules:\n    pass\n",
                     "import sys\nnames = sorted(sys.modules.keys())\n",
                     "import sys\nfrozen = getattr(sys, 'frozen', False)\n",
                     "import builtins\nshow = getattr(builtins, 'print')\n",
                     "show = __builtins__['print']\n",
                     "import pkgutil\npkgutil.resolve_name('json:dumps')\n",
                     # globals() in a file that imports nothing from the package.
                     "import json\nx = globals()\n"):
            with self.subTest(code=code):
                found = self.evidence({"main.py": code})
                self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))

    def test_ambiguous_bindings(self):
        cases = {
            "local def": "from widgetlib import parse\ndef parse(x):\n    return x\nparse(1)\n",
            "parameter": "from widgetlib import parse\ndef f(parse):\n    return parse(1)\n",
            "assignment": "from widgetlib import parse\nparse = None\n",
            "other import": "from widgetlib import parse\nfrom otherlib import parse\nparse(1)\n",
            "loop target": "import widgetlib\nfor widgetlib in items:\n    widgetlib.parse()\n",
        }
        if sys.version_info >= (3, 12):
            # PEP 695 type parameters bind names like parameters do.
            cases["type parameter"] = "from widgetlib import parse\ndef g[parse](x):\n    return parse(x)\n"
            cases["class type parameter"] = "from widgetlib import parse\nclass C[parse]:\n    y = parse(1)\n"
        for label, code in cases.items():
            with self.subTest(label=label):
                self.assert_unknown(code, "ambiguous_binding")

    def test_reexports_through_local_modules(self):
        cases = {
            "absolute": {"compat.py": "from widgetlib import parse\n", "app.py": "from compat import parse\nparse(1)\n"},
            "relative": {"pkg/__init__.py": "", "pkg/compat.py": "from widgetlib import parse\n",
                         "pkg/app.py": "from .compat import parse\nparse(1)\n"},
            "namespace package": {"ns/compat.py": "import widgetlib as wl\n",
                                  "app.py": "import ns.compat\nns.compat.wl.parse(1)\n"},
            # PEP 420 namespace packages whose top directory holds no .py file.
            "nested namespace package": {"ns/sub/compat.py": "from widgetlib import parse\n",
                                         "app.py": "from ns.sub.compat import parse\nparse(1)\n"},
            "nested namespace module alias": {"ns/sub/compat.py": "import widgetlib as wl\n",
                                              "app.py": "import ns.sub.compat as c\nc.wl.parse(1)\n"},
            "company namespace": {"company/product/compat.py": "from widgetlib import parse\n",
                                  "company/product/app.py": "from company.product.compat import parse\nparse(1)\n"},
            "star": {"compat.py": "from widgetlib import parse\n", "app.py": "from compat import *\nparse(1)\n"},
        }
        for label, files in cases.items():
            with self.subTest(label=label):
                found = self.evidence(files)
                self.assertEqual(found["status"], "unknown")
                self.assertIn("reexport", found["reasons"])

    def test_reexport_from_a_module_outside_the_scope(self):
        osv = save(self.folder, "osv-svc.json", {"results": [lockfile("svc/requirements.txt")]})
        found = self.evidence({"compat.py": "from widgetlib import parse\n", "svc/requirements.txt": "",
                               "svc/app.py": "from compat import parse\nparse(1)\n"}, osv=osv)
        self.assertEqual((found["status"], found["reasons"], found["scope"]), ("unknown", ["reexport"], "svc"))
        # The exporter alone, with no local import in scope, changes nothing.
        found = self.evidence({"compat.py": "from widgetlib import parse\n", "svc/requirements.txt": "",
                               "svc/app.py": "import json\n"}, osv=osv)
        self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))

    def test_renamed_reexport_chains(self):
        osv = save(self.folder, "osv-svc.json", {"results": [lockfile("svc/requirements.txt")]})
        for facade in ("from compat import parse as load\n",
                       "from compat import parse as p1\n",  # two hops: facade renames, svc imports from facade2
                       ):
            files = {"compat.py": "from widgetlib import parse\n", "facade.py": facade, "svc/requirements.txt": ""}
            if "p1" in facade:
                files["facade2.py"] = "from facade import p1 as load\n"
                files["svc/app.py"] = "from facade2 import load\nload(1)\n"
            else:
                files["svc/app.py"] = "from facade import load\nload(1)\n"
            with self.subTest(facade=facade):
                found = self.evidence(files, osv=osv)
                self.assertEqual((found["status"], found["reasons"]), ("unknown", ["reexport"]))
        # A rename of a name no local module exports from the package changes nothing.
        found = self.evidence({"compat.py": "from widgetlib import parse\n", "facade.py": "from helpers import tidy as load\n",
                               "helpers.py": "def tidy(x):\n    return x\n", "svc/requirements.txt": "",
                               "svc/app.py": "from facade import load\nload(1)\n"}, osv=osv)
        self.assertEqual((found["status"], found["reasons"]), ("not_observed", []))

    def test_shadowed_module(self):
        for files in ({"widgetlib.py": "def parse(x):\n    return x\n", "app.py": "import widgetlib\n"},
                      {"vendor/widgetlib/core.py": "X = 1\n", "app.py": "X = 2\n"}):
            with self.subTest(files=sorted(files)):
                found = self.evidence(files)
                self.assertEqual((found["status"], found["reasons"]), ("unknown", ["shadowed_module"]))

    def test_observed_call_keeps_other_limits(self):
        found = self.evidence({"main.py": "import widgetlib\nwidgetlib.parse(1)\nf = widgetlib.parse\nexec(s)\n"})
        self.assertEqual(found["status"], "observed")
        self.assertEqual(found["reasons"], ["dynamic_code", "indirect_reference"])


class MetadataMatchTests(Case):
    def finding(self, *entries, osv=None):
        self.write("main.py", "import widgetlib\nwidgetlib.parse(1)\n")
        path = save(self.folder, "custom.json", metadata(*entries))
        report = self.collect(path, osv=osv)
        return next(h for h in report["findings"] if h["rule"] == RULE)["reachability"], report

    def test_no_entry(self):
        found, _ = self.finding(entry(advisory="PYSEC-2099-9", aliases=()))
        self.assertEqual(found["status"], "unknown")
        self.assertEqual(found["reasons"], ["no_symbol_metadata"])
        self.assertEqual((found["metadata"], found["symbols"], found["symbol_count"], found["calls"]), (None, [], 0, []))

    def test_alias_only_entry_matches(self):
        found, _ = self.finding(entry(advisory="GHSA-aaaa-bbbb-cccc", aliases=(CVE,)))
        self.assertEqual((found["status"], found["metadata"]["advisories"]), ("observed", ["GHSA-aaaa-bbbb-cccc"]))

    def test_another_package_with_the_same_id_does_not_match(self):
        found, _ = self.finding(entry(package="otherlib"))
        self.assertEqual(found["reasons"], ["no_symbol_metadata"])

    def test_package_names_are_normalized(self):
        osv = save(self.folder, "osv-dash.json", {"results": [lockfile(name="Widget_Lib")]})
        found, _ = self.finding(entry(package="widget.lib"), osv=osv)
        self.assertEqual(found["status"], "observed")

    def test_records_sharing_a_cve_are_unioned(self):
        found, report = self.finding(entry(["widgetlib.parse"]),
                                     entry(["widgetlib.load"], advisory="GHSA-aaaa-bbbb-cccc", aliases=(CVE,)))
        self.assertEqual(found["metadata"]["advisories"], ["GHSA-aaaa-bbbb-cccc", RULE])
        self.assertEqual(found["symbols"], ["widgetlib.load", "widgetlib.parse"])
        self.assertEqual(report["reachability"]["metadata"]["advisories"], 2)

    def test_duplicate_primary_id_is_rejected(self):
        doc = metadata(entry(), entry(["widgetlib.load"], aliases=()))
        with self.assertRaises(ValueError):
            reachability.parse(doc, "0" * 64)
        # The same id for another package is not ambiguous.
        reachability.parse(metadata(entry(), entry(package="otherlib")), "0" * 64)


class IncompleteAnalysisTests(Case):
    def test_syntax_error_in_scope(self):
        self.write("app/main.py", "import widgetlib\nwidgetlib.safe()\n")
        self.write("app/broken.py", f"def (:\n    '{CANARY}'\n")
        with_flag, run = self.scan("--advisory-symbols", self.symbols, expected=(2,))
        found = with_flag["findings"][0]["reachability"]
        self.assertEqual((found["status"], found["reasons"], found["files"]), ("unknown", ["analysis_incomplete"], 1))
        self.assertEqual(with_flag["reachability"]["coverage"],
                         {"status": "partial", "files": 1, "excluded": 0, "failed": 1, "reasons": ["syntax_error"]})
        plain, plain_run = self.scan(expected=(2,))
        # The exit status comes from the existing built-in error only.
        self.assertEqual(with_flag["errors"], plain["errors"])
        self.assertEqual(strip(with_flag), plain)
        self.assertEqual(run.stderr, plain_run.stderr)

    def test_observed_call_survives_a_failure_elsewhere(self):
        found = self.evidence({"main.py": "import widgetlib\nwidgetlib.parse(1)\n", "bad.py": "def (:\n"})
        self.assertEqual((found["status"], found["reasons"]), ("observed", ["analysis_incomplete"]))

    def test_failure_outside_scope_does_not_matter(self):
        osv = save(self.folder, "osv-sub.json", {"results": [lockfile("svc/requirements.txt")]})
        found = self.evidence({"svc/requirements.txt": "", "svc/main.py": "import widgetlib\n",
                               "other/bad.py": "def (:\n"}, osv=osv)
        self.assertEqual((found["status"], found["scope"]), ("not_observed", "svc"))

    def test_file_limit(self):
        with mock.patch.object(reachability, "MAX_FILES", 1):
            found, report = self.evidence({"a.py": "import widgetlib\n", "b.py": "import widgetlib\n"}, report=True)
        self.assertEqual((found["status"], found["reasons"]), ("unknown", ["analysis_incomplete"]))
        self.assertEqual(report["reachability"]["coverage"],
                         {"status": "partial", "files": 1, "excluded": 0, "failed": 0, "reasons": ["file_limit"]})

    def test_size_and_decode_failures(self):
        self.fresh()
        self.write("main.py", "import widgetlib\n")
        (self.repo / "big.py").write_bytes(b"#" * (reachability.FILE_LIMIT + 1))
        (self.repo / "latin.py").write_bytes(b"x = '\xe9'\n")
        report = self.collect()
        self.assertEqual(report["reachability"]["coverage"]["reasons"], ["decode_error", "size_limit"])
        self.assertEqual(report["findings"][0]["reachability"]["reasons"], ["analysis_incomplete"])
        self.assertEqual({e["path"] for e in report["errors"]}, {"big.py", "latin.py"})


class ScopeTests(Case):
    def test_scope_is_the_manifest_directory(self):
        osv = save(self.folder, "osv-a.json", {"results": [lockfile("services/a/requirements.txt")]})
        found = self.evidence({"services/a/requirements.txt": "", "services/b/main.py":
                               "import widgetlib\nwidgetlib.parse(1)\n"}, osv=osv)
        self.assertEqual((found["status"], found["scope"], found["files"], found["reasons"]),
                         ("unknown", "services/a", 0, ["no_source_files"]))
        found = self.evidence({"services/a/requirements.txt": "", "services/a/x/main.py":
                               "import widgetlib\nwidgetlib.parse(1)\n"}, osv=osv)
        self.assertEqual((found["status"], found["calls"][0]["path"]), ("observed", "services/a/x/main.py"))

    def test_missing_manifest_directory(self):
        osv = save(self.folder, "osv-missing.json", {"results": [lockfile("gone/requirements.txt")]})
        found = self.evidence({"main.py": "import widgetlib\nwidgetlib.parse(1)\n"}, osv=osv)
        self.assertEqual((found["status"], found["reasons"]), ("unknown", ["manifest_not_found"]))

    def test_installed_packages_and_virtual_environments_are_excluded(self):
        call = "import widgetlib\nwidgetlib.parse(1)\n"
        found, report = self.evidence({
            "main.py": "import widgetlib\nwidgetlib.safe()\n", "lib/site-packages/x.py": call,
            "lib/dist-packages/y.py": call, "env/pyvenv.cfg": "home = /usr\n", "env/lib/z.py": call,
            "node_modules/w.py": call}, report=True)
        self.assertEqual((found["status"], found["files"]), ("not_observed", 1))
        self.assertEqual(report["reachability"]["coverage"]["excluded"], 4)

    def test_links_are_not_followed(self):
        outside = self.folder / "outside"
        outside.mkdir()
        (outside / "x.py").write_text("import widgetlib\nwidgetlib.parse(1)\n", encoding="utf-8")
        self.fresh()
        self.write("main.py", "import widgetlib\n")
        try:
            (self.repo / "linked").symlink_to(outside, target_is_directory=True)
            (self.repo / "linked.py").symlink_to(outside / "x.py")
        except OSError:
            self.skipTest("symbolic links unavailable")
        report = self.collect()
        found = report["findings"][0]["reachability"]
        self.assertEqual((found["status"], found["files"]), ("not_observed", 1))
        self.assertEqual(report["reachability"]["coverage"]["excluded"], 2)

    def test_nested_projects_are_included(self):
        found = self.evidence({"tools/sub/requirements.txt": "", "tools/sub/x.py": "import widgetlib\nwidgetlib.parse(1)\n"})
        self.assertEqual((found["status"], found["calls"][0]["path"]), ("observed", "tools/sub/x.py"))


class SafetyTests(Case):
    def test_target_files_are_never_executed(self):
        marker = self.folder / "marker"
        code = (f"import pathlib\npathlib.Path({str(marker)!r}).write_text('x')\nraise SystemExit(3)\n"
                "import widgetlib\nwidgetlib.parse(1)\n")
        sys.modules.pop("widgetlib", None)
        self.assertEqual(self.evidence({"main.py": code})["status"], "observed")
        self.assertFalse(marker.exists())
        self.assertNotIn("widgetlib", sys.modules)
        self.scan("--advisory-symbols", self.symbols)
        self.assertFalse(marker.exists())

    def test_no_source_text_on_streams(self):
        self.write("main.py", f"import widgetlib\nwidgetlib.parse('{CANARY}')  # {CANARY}\n")
        self.write("bad.py", f"'{CANARY}' (\n")
        report, run = self.scan("--advisory-symbols", self.symbols, expected=(2,))
        self.assertEqual(report["findings"][0]["reachability"]["status"], "observed")
        self.assertNotIn(CANARY, run.stdout + run.stderr)

    def test_no_syntax_warning_from_the_pass(self):
        self.write("main.py", "import widgetlib\nPATTERN = '\\d+'\nwidgetlib.parse(PATTERN)\n")
        with_flag, run = self.scan("--advisory-symbols", self.symbols)
        plain, plain_run = self.scan()
        self.assertEqual(with_flag["findings"][0]["reachability"]["status"], "observed")
        self.assertEqual(run.stderr, plain_run.stderr)
        self.assertNotIn("Warning", run.stderr + plain_run.stderr)
        with warnings_captured() as caught:
            reachability.syntax("x = '\\d'\n")
        self.assertEqual(caught, [])


@contextlib.contextmanager
def warnings_captured():
    import warnings
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        yield caught


class PreservationTests(Case):
    def setUp(self):
        super().setUp()
        self.write("Dockerfile", "FROM scratch\nUSER 0\n")
        self.write("app/main.py", "import widgetlib\nwidgetlib.parse(1)\n")
        raw = {"results": [lockfile(vulnerabilities=[vulnerability(), vulnerability("PYSEC-2099-2", (), "LOW")]),
                           lockfile("package-lock.json", "leftpad", "npm"),
                           lockfile(vulnerabilities=[vulnerability("MAL-2099-1", ())])]}
        self.osv = save(self.folder, "osv.json", raw)
        policy = {"version": 1, "licenses": {"deny": ["AGPL-3.0-only"]}}
        inventory = cyclonedx([{"bom-ref": "lib", "name": "agpl-lib", "version": "2.0.0",
                                "purl": "pkg:pypi/agpl-lib@2.0.0", "licenses": [{"license": {"id": "AGPL-3.0-only"}}]}])
        self.base = ("--trivy-image", save(self.folder, "image.json", trivy_doc([trivy_row()], image="b")),
                     "--policy", save(self.folder, "policy.json", policy),
                     "--inventory", save(self.folder, "inventory.json", inventory))

    def test_findings_identity_and_gate_are_unchanged(self):
        for extra in ((), ("--fail-on", "high"), ("--fail-on", "none")):
            with self.subTest(extra=extra):
                report, run = self.scan(*self.base, *extra, "--advisory-symbols", self.symbols)
                plain, plain_run = self.scan(*self.base, *extra)
                self.assertEqual(run.returncode, plain_run.returncode)
                self.assertNotIn('"reachability"', plain_run.stdout)
                self.assertEqual(strip(report), plain)
                self.assertEqual(json.dumps(strip(report), indent=2) + "\n", plain_run.stdout)
                for key in ("groups", "policy", "errors"):
                    self.assertEqual(report[key], plain[key])
                fields = ("fingerprint", "severity", "suppressed", "original_severity")
                self.assertEqual([[h.get(f) for f in fields] for h in report["findings"]],
                                 [[h.get(f) for f in fields] for h in plain["findings"]])

    def test_only_python_dependency_advisories_get_evidence(self):
        report, _ = self.scan(*self.base, "--advisory-symbols", self.symbols)
        with_field = {h["rule"] for h in report["findings"] if "reachability" in h}
        self.assertEqual(with_field, {RULE, "PYSEC-2099-2"})
        rules = {h["rule"] for h in report["findings"]}
        self.assertTrue({"MAL-2099-1", "CRAB-CTR-001", "CRAB-LIC-001"} <= rules)
        self.assertTrue(any(h.get("image_digest") for h in report["findings"]))
        self.assertTrue(any(h.get("package", {}).get("ecosystem") == "npm" for h in report["findings"]))
        self.assertEqual(report["reachability"]["counts"], {"observed": 1, "not_observed": 0, "unknown": 1})
        low = next(h for h in report["findings"] if h["rule"] == "PYSEC-2099-2")
        self.assertEqual(low["reachability"]["reasons"], ["no_symbol_metadata"])
        self.assertEqual(list(low)[-1], "reachability")
        self.assertEqual(list(report)[-1], "reachability")

    def test_saved_report_is_regated_and_rerendered_unchanged(self):
        saved = self.folder / "report.json"
        run = cli("scan", self.repo, "--engines", "none", "--osv", self.osv, *self.base,
                  "--advisory-symbols", self.symbols, "--output", saved)
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads(saved.read_bytes()))
        self.assertEqual(json.loads(cli("report", saved).stdout), report)
        regated = reevaluate(copy.deepcopy(report))
        before = {h["fingerprint"]: h["reachability"] for h in report["findings"] if "reachability" in h}
        after = {h["fingerprint"]: h["reachability"] for h in regated["findings"] if "reachability" in h}
        self.assertEqual((len(before), after), (2, before))
        self.assertEqual(regated["reachability"], report["reachability"])
        plain = self.folder / "plain.json"
        self.assertEqual(cli("scan", self.repo, "--engines", "none", "--osv", self.osv, *self.base,
                             "--output", plain).returncode, 1)
        for extra in ((), ("--fail-on", "high")):
            gate, plain_gate = cli("gate", saved, *extra), cli("gate", plain, *extra)
            self.assertEqual((gate.returncode, gate.stdout), (plain_gate.returncode, plain_gate.stdout))
        for fmt in ("sarif", "markdown", "html", "csv"):
            with self.subTest(fmt=fmt):
                self.assertEqual(cli("report", saved, "--format", fmt).returncode, 0)

    def test_no_python_findings(self):
        self.osv = save(self.folder, "osv-npm.json", {"results": [lockfile("package-lock.json", "leftpad", "npm")]})
        report, _ = self.scan("--advisory-symbols", self.symbols)
        self.assertEqual(report["reachability"]["coverage"],
                         {"status": "skipped", "files": 0, "excluded": 0, "failed": 0, "reasons": ["no_python_findings"]})
        self.assertEqual(report["reachability"]["counts"], {"observed": 0, "not_observed": 0, "unknown": 0})
        self.assertEqual(report["reachability"]["metadata"],
                         {"source": "synthetic-feed", "as_of": "2099-01-01",
                          "sha256": hashlib.sha256(self.symbols.read_bytes()).hexdigest(), "advisories": 1})

    def test_trivy_python_ecosystems_are_assessed(self):
        hit = {"category": "sca", "kind": "vulnerability", "risk_type": "vulnerability",
               "package": {"ecosystem": "poetry", "name": "widgetlib", "version": "1", "purl": None}}
        self.assertTrue(reachability.assessed(hit))
        self.assertTrue(reachability.assessed(dict(hit, package=dict(hit["package"], ecosystem="x",
                                                                       purl="pkg:PyPI/WidgetLib@1"))))
        self.assertFalse(reachability.assessed(dict(hit, image_digest="sha256:" + "a" * 64)))
        self.assertFalse(reachability.assessed(dict(hit, risk_type="malicious")))
        self.assertFalse(reachability.assessed(dict(hit, package=dict(hit["package"], ecosystem="npm"))))


class DeterminismTests(Case):
    def test_repeated_runs_are_identical(self):
        self.write("b.py", "import widgetlib\nwidgetlib.parse(1)\n")
        self.write("a/x.py", "from widgetlib import sub\nsub.Thing()\nf = sub.Thing\n")
        _, first = self.scan("--advisory-symbols", self.symbols)
        _, second = self.scan("--advisory-symbols", self.symbols)
        self.assertEqual(first.stdout, second.stdout)

    def test_call_list_is_bounded(self):
        code = "import widgetlib\n" + "".join(f"widgetlib.parse({i})\n" for i in range(25))
        found = self.evidence({"main.py": code})
        self.assertEqual((len(found["calls"]), found["call_count"]), (20, 25))
        self.assertEqual([c["line"] for c in found["calls"]], list(range(2, 22)))

    def test_long_lines_and_chains_stay_linear(self):
        line = "é = 1; " + "widgetlib.parse(é); " * 20000
        chain = "import widgetlib\nwidgetlib" + ".parse" * 500 + "()\n"  # deeper chains exceed the parser limit on Python 3.11 and Windows
        found = self.evidence({"main.py": "import widgetlib\n" + line + "\n", "chain.py": chain})
        self.assertEqual((found["status"], found["call_count"]), ("observed", 20000))
        self.assertEqual([c["column"] for c in found["calls"][:2]], [8, 28])
        self.assertIn("member_access", found["reasons"])

    def test_undecodable_file_names_are_not_reported(self):
        self.fresh()
        self.write("main.py", "import widgetlib\n")
        try:
            name = os.path.join(os.fsencode(self.repo), b"caf\xe9.py")
            with open(name, "wb") as stream:
                stream.write(b"import widgetlib\nwidgetlib.parse(1)\n")
        except (OSError, ValueError):
            self.skipTest("the file system refuses names that are not valid UTF-8")
        report = self.collect()
        found = report["findings"][0]["reachability"]
        self.assertEqual((found["status"], found["reasons"]), ("unknown", ["analysis_incomplete"]))
        self.assertEqual(report["reachability"]["coverage"]["reasons"], ["walk_error"])
        json.dumps(report, ensure_ascii=False).encode("utf-8")

    def test_undecodable_file_name_outside_the_scope_does_not_matter(self):
        self.fresh()
        self.write("svc/requirements.txt", "")
        self.write("svc/main.py", "import widgetlib\nwidgetlib.safe()\n")
        (self.repo / "other").mkdir()
        try:
            with open(os.path.join(os.fsencode(self.repo), b"other", b"caf\xe9.py"), "wb") as stream:
                stream.write(b"import widgetlib\nwidgetlib.parse(1)\n")
        except (OSError, ValueError):
            self.skipTest("the file system refuses names that are not valid UTF-8")
        osv = save(self.folder, "osv-svc.json", {"results": [lockfile("svc/requirements.txt")]})
        report = self.collect(osv=osv)
        found = report["findings"][0]["reachability"]
        self.assertEqual((found["status"], found["reasons"], found["scope"]), ("not_observed", [], "svc"))
        self.assertEqual(report["reachability"]["coverage"]["reasons"], ["walk_error"])

    def test_symbol_list_is_bounded(self):
        entries = [entry([f"widgetlib.f{i}_{j}" for j in range(64)], advisory=f"GHSA-{i}", aliases=(CVE,))
                   for i in range(5)]
        self.write("main.py", "import widgetlib\n")
        report = self.collect(save(self.folder, "many.json", metadata(*entries)))
        found = report["findings"][0]["reachability"]
        self.assertEqual((len(found["symbols"]), found["symbol_count"]), (256, 320))


class LoaderTests(Case):
    MESSAGE = "crab-risk-scan scan: error: " + reachability.MESSAGE + "\n"

    def refuse(self, path, command="scan", expected=None):
        output = self.folder / "out.json"
        status, out, err = run_main(command, self.repo, "--engines", "none", "--osv", self.osv,
                                    "--advisory-symbols", path, "--output", output)
        self.assertEqual(status, 2)
        self.assertEqual(out, "")
        if command == "scan":
            self.assertEqual(err, expected or self.MESSAGE)
        else:
            self.assertIn(reachability.MESSAGE, err)
        self.assertNotIn(CANARY, out + err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(output.exists())

    def test_refused_files(self):
        inside = save(self.repo, "symbols.json", metadata())
        self.refuse(inside)
        self.refuse("//server/share/symbols.json")
        self.refuse("\\\\server\\share\\symbols.json")
        self.refuse(self.folder)
        self.refuse(self.folder / "missing.json")
        with mock.patch.object(reachability, "METADATA_LIMIT", 16):
            self.refuse(self.symbols)

    def test_symlinked_metadata_is_refused(self):
        link = self.folder / "link.json"
        symlink(self.symbols, link)
        self.refuse(link)

    def test_refused_documents(self):
        cases = {
            "version": metadata(version=2),
            "float version": metadata(version=1.0),
            "extra key": dict(metadata(), note=CANARY),
            "one segment": metadata(entry(["widgetlib"])),
            "non-ascii": metadata(entry(["wïdgetlib.parse"])),
            "empty segment": metadata(entry(["widgetlib..parse"])),
            "65 symbols": metadata(entry([f"widgetlib.f{i}" for i in range(65)])),
            "no symbols": metadata(entry([])),
            "ecosystem": metadata(entry(ecosystem="npm")),
            "bad date": metadata(as_of="2099-02-30"),
            "bad source": metadata(source=CANARY + "\n"),
            "duplicate": metadata(entry(), entry()),
        }
        for label, doc in cases.items():
            with self.subTest(label=label):
                self.refuse(save(self.folder, "bad.json", doc))
        for label, raw in (("json", b"{" + CANARY.encode()), ("nan", b'{"version": NaN}'), ("list", b"[]")):
            with self.subTest(label=label):
                path = self.folder / "raw.json"
                path.write_bytes(raw)
                self.refuse(path)

    def environ(self, **extra):
        environ = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GITHUB_", "GITLAB_", "CI_", "BUILD_", "SYSTEM_", "RUNNER_"))
                   and key not in ("CI", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "CRAB_TOKEN")}
        environ.update(extra)
        return environ

    def test_ci_refuses_metadata_inside_the_workspace(self):
        # The scanned subdirectory is project/; the metadata sits beside it in the workspace.
        environ = self.environ(GITHUB_ACTIONS="true", GITHUB_WORKSPACE=str(self.folder))
        with mock.patch.dict(os.environ, environ, clear=True):
            self.refuse(self.symbols, command="ci")

    def test_ci_accepts_the_flag(self):
        out = self.folder / "artifacts"
        self.write("main.py", "import widgetlib\nwidgetlib.parse(1)\n")
        run = subprocess.run([sys.executable, "-m", "crab_risk_scan", "ci", str(self.repo), "--engines", "none",
                              "--osv", str(self.osv), "--advisory-symbols", str(self.symbols), "--output-dir", str(out)],
                             capture_output=True, text=True, cwd=ROOT, env=self.environ())
        self.assertEqual(run.returncode, 1, run.stderr)
        report = validate(json.loads((out / "report.json").read_bytes()))
        self.assertEqual(report["findings"][0]["reachability"]["status"], "observed")

    def test_parser_registers_the_flag_for_scan_and_ci(self):
        for command in ("scan", "ci"):
            with self.subTest(command=command):
                status, out, _ = run_main(command, "--help")
                self.assertEqual(status, 0)
                self.assertIn("--advisory-symbols", out)


class SchemaParityTests(unittest.TestCase):
    def test_loader_and_schema_agree(self):
        valid = [metadata(), metadata(entry(aliases=())), metadata(entry(ecosystem="pypi")),
                 metadata(*()), metadata(entry(["a.b"] + [f"a.b{i}" for i in range(63)])),
                 metadata(entry(["a" + ".b" * 15])), metadata(entry(package="Widget_Lib.x"))]
        valid[3]["advisories"] = []
        invalid = [metadata(version=2), dict(metadata(), extra=1), {"version": 1},
                   metadata(source="-x"), metadata(source="x" * 129), metadata(as_of="2099-1-01"),
                   metadata(as_of="2099-01-01\n"),
                   metadata(entry(["a"])), metadata(entry(["a" + ".b" * 16])), metadata(entry(["1a.b"])),
                   metadata(entry(["a.b."])), metadata(entry(["a.b", "a.b"])), metadata(entry([])),
                   metadata(entry([f"a.b{i}" for i in range(65)])), metadata(entry(["a." + "b" * 255])),
                   metadata(entry(package="")), metadata(entry(package="-x")), metadata(entry(package="x" * 257)),
                   metadata(entry(package="wïdget")), metadata(entry(ecosystem="npm")),
                   metadata(entry(advisory="")), metadata(entry(advisory="a b")), metadata(entry(advisory="é")),
                   metadata(entry(aliases=("x", "x"))), metadata(entry(aliases=[f"A-{i}" for i in range(33)])),
                   dict(metadata(), advisories=[dict(entry(), extra=1)]),
                   dict(metadata(), advisories=[{k: v for k, v in entry().items() if k != "aliases"}])]
        for doc in valid:
            with self.subTest(doc=doc):
                SYMBOL_SCHEMA.validate(doc)
                reachability.parse(doc, "0" * 64)
        for doc in invalid:
            with self.subTest(doc=doc):
                self.assertFalse(SYMBOL_SCHEMA.is_valid(doc))
                with self.assertRaises(ValueError):
                    reachability.parse(doc, "0" * 64)
        # JSON Schema cannot express a duplicate id per package or a calendar date: the loader is stricter.
        for doc in (metadata(entry(), entry()), metadata(as_of="2099-02-30")):
            self.assertTrue(SYMBOL_SCHEMA.is_valid(doc))
            with self.assertRaises(ValueError):
                reachability.parse(doc, "0" * 64)

    def test_token_sets_match_the_report_schema(self):
        defs = SCHEMA["$defs"]
        self.assertEqual(set(defs["reachability"]["properties"]["status"]["enum"]), set(reachability.STATUSES))
        self.assertEqual(defs["reachability"]["properties"]["reasons"]["items"]["enum"], list(reachability.REASONS))
        coverage = defs["reachabilitySummary"]["properties"]["coverage"]["properties"]
        self.assertEqual(coverage["reasons"]["items"]["enum"], list(reachability.COVERAGE_REASONS))
        self.assertEqual(coverage["status"]["enum"], list(reachability.COVERAGE_STATUSES))
        self.assertEqual(defs["reachability"]["properties"]["analysis"]["const"], reachability.ANALYSIS)

    def test_exclusions_cover_the_built_in_walk(self):
        self.assertTrue(reachability.EXCLUDE >= pipeline.EXCLUDE)

    def test_report_schema_bounds(self):
        report = json.loads((ROOT / "tests/fixtures/report-v3.json").read_bytes())
        target = next(i for i, h in enumerate(report["findings"]) if h.get("manifest"))
        call = {"symbol": "widgetlib.parse", "path": "main.py", "line": 1, "column": 1}
        observed = {"status": "observed", "analysis": "first_party_direct_calls", "scope": ".", "files": 1,
                    "metadata": {"source": "s", "as_of": "2099-01-01", "advisories": [RULE]},
                    "symbols": ["widgetlib.parse"], "symbol_count": 1, "calls": [call], "call_count": 1, "reasons": []}

        def check(value):
            doc = copy.deepcopy(report)
            doc["findings"][target]["reachability"] = value
            return jsonschema.Draft202012Validator(SCHEMA).is_valid(doc)

        self.assertTrue(check(observed))
        self.assertTrue(check(dict(observed, status="not_observed", calls=[], call_count=0)))
        self.assertTrue(check(dict(observed, status="unknown", calls=[], call_count=0, metadata=None, scope=None,
                                   reasons=["no_manifest", "no_symbol_metadata"])))
        invalid = {
            "observed without calls": dict(observed, calls=[], call_count=0),
            "unknown without reasons": dict(observed, status="unknown", calls=[], call_count=0),
            "not_observed with reasons": dict(observed, status="not_observed", calls=[], call_count=0,
                                              reasons=["dynamic_code"]),
            "unknown reason": dict(observed, reasons=["guess"]),
            "21 calls": dict(observed, calls=[call] * 21),
            "column zero": dict(observed, calls=[dict(call, column=0)]),
            "extra key": dict(observed, note=CANARY),
            "bad analysis": dict(observed, analysis="reachable"),
        }
        for label, value in invalid.items():
            with self.subTest(label=label):
                self.assertFalse(check(value))


class ConsumerTests(Case):
    def test_server_and_remediation_validators_accept_the_report(self):
        self.write("main.py", "import widgetlib\nwidgetlib.parse(1)\n")
        report = self.collect()
        try:
            from crab_risk_scan.server.service import finding_item, validate_report
            from crab_risk_scan.validation import report_validator
        except ImportError:
            self.skipTest("server or remediation extras are not installed")
        self.assertIs(validate_report(report), report)
        self.assertTrue(report_validator().is_valid(report))
        hit = report["findings"][0]
        self.assertEqual(finding_item(hit, None, None)["reachability"], hit["reachability"])


if __name__ == "__main__":
    unittest.main()

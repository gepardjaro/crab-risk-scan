import contextlib
import copy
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

from crab_risk_scan import __main__ as crab_main, evidence, image_secrets
from crab_risk_scan.analysis import (checkout, excerpts, plan, prompt, providers, redact, references, ruletext,
                                     subject)
from crab_risk_scan.evidence import SourceLines, fingerprint
from crab_risk_scan.validation import analysis_validator, report_validator

from analysis_fakes import (AWS_KEY, CANARY, ENTROPY, KEEP, OTHER_SHA, PLANTED_VALUE, PEM_BODY, SETTINGS, SHA, TOKEN,
                            finding, make_repo, scan_report, write_git_dir, write_provider)
from test_reports import ROOT, cli

SECRETS = (TOKEN, AWS_KEY, PEM_BODY, ENTROPY, PLANTED_VALUE)


def symlinks_supported(folder):
    try:
        os.symlink(folder, Path(folder) / ".probe")
    except (OSError, NotImplementedError):
        return False
    os.unlink(Path(folder) / ".probe")
    return True


def credential_hit(path="app/settings.py", line=1, end_line=None):
    hit = {"fingerprint": "c" * 64, "producer": "gitleaks", "producer_version": "8.0.0", "rule_pack": None,
           "module": "Sniffer", "category": "secrets", "kind": "vulnerability", "rule": "github-pat",
           "severity": "high", "original_severity": "high", "message": "Review the secret.", "path": path,
           "line": line, "suppressed": False}
    if end_line:
        hit["end_line"] = end_line
    return hit


def sca_hit():
    return {"fingerprint": "d" * 64, "producer": "trivy", "producer_version": "0.72.0", "rule_pack": None,
            "module": "Shell", "category": "sca", "kind": "vulnerability", "rule": "CVE-2099-0001",
            "severity": "critical", "original_severity": "CRITICAL", "message": "Synthetic advisory.",
            "path": "package-lock.json", "line": None, "suppressed": False,
            "package": {"name": "widget", "version": "1.0.0", "ecosystem": "npm"}}


def source_hit(path, line, rule="crab-python-request-sql", end_line=None, **extra):
    hit = {"fingerprint": "e" * 64, "producer": "opengrep", "producer_version": "1.0.0", "rule_pack": None,
           "module": "Claws", "category": "sast", "kind": "review", "rule": rule, "severity": "high",
           "original_severity": "ERROR", "message": "Review opengrep rule.", "path": path, "line": line,
           "suppressed": False, **extra}
    if end_line:
        hit["end_line"] = end_line
    return hit


class AnalysisContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan_dir = tempfile.TemporaryDirectory()
        root = make_repo(cls.scan_dir.name)
        cls.report_path, cls.report = scan_report(root, Path(cls.scan_dir.name) / "out", SHA)

    @classmethod
    def tearDownClass(cls):
        cls.scan_dir.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = make_repo(self.folder)
        self.report = copy.deepcopy(type(self).report)
        self.py = finding(self.report, "CRAB-PY-001")
        self.docker = finding(self.report, "CRAB-CTR-001")

    def check(self, hit):
        return subject.source_check(hit, subject.CheckoutLines(self.root), self.report["findings"])

    def test_scan_fixture_is_a_valid_report(self):
        report_validator().validate(self.report)
        self.assertEqual((self.py["path"], self.py["line"]), ("app/net.py", 6))
        self.assertEqual((self.docker["path"], self.docker["line"]), ("Dockerfile", 2))
        self.assertEqual(self.report["revision"], SHA)

    def test_checkout_head_loose_packed_detached_and_symlink_refused(self):
        self.assertIsNone(checkout.read_head(self.root))
        git = write_git_dir(self.root)
        self.assertEqual(checkout.read_head(self.root), SHA)
        (git / "refs/heads/main").unlink()
        self.assertIsNone(checkout.read_head(self.root))
        write_git_dir(self.root, OTHER_SHA, packed=True)
        self.assertEqual(checkout.read_head(self.root), OTHER_SHA)
        write_git_dir(self.root, SHA, detached=True)
        self.assertEqual(checkout.read_head(self.root), SHA)
        write_git_dir(self.root, "ab" * 32, detached=True)
        self.assertEqual(checkout.read_head(self.root), "ab" * 32)
        write_git_dir(self.root, SHA, branch="feature/nested")
        self.assertEqual(checkout.read_head(self.root), SHA)
        for head in ("ref: refs/heads/../../../outside", "ref: /etc/hostname", "ref: refs//heads", "ref: HEAD",
                     "not-a-sha", SHA.upper(), SHA + "\n" + SHA, ""):
            with self.subTest(head=head):
                (git / "HEAD").write_text(head + "\n", encoding="ascii", newline="\n")
                self.assertIsNone(checkout.read_head(self.root))
        (git / "HEAD").write_bytes(SHA.encode() + b" " * checkout.HEAD_LIMIT)
        self.assertIsNone(checkout.read_head(self.root))
        (git / "HEAD").write_bytes(b"\xff" + SHA.encode())
        self.assertIsNone(checkout.read_head(self.root))
        # Git trims trailing whitespace from ref files, so CRLF endings are read like LF.
        (git / "HEAD").write_bytes(b"ref: refs/heads/main\r\n")
        (git / "refs/heads/main").write_bytes(SHA.encode() + b"\r\n")
        self.assertEqual(checkout.read_head(self.root), SHA)
        # A symbolic ref chain that never ends is refused after a few levels.
        (git / "HEAD").write_text("ref: refs/heads/loop\n", encoding="ascii", newline="\n")
        (git / "refs/heads/loop").write_text("ref: refs/heads/loop\n", encoding="ascii", newline="\n")
        self.assertIsNone(checkout.read_head(self.root))

        other = self.folder / "other"
        other.mkdir()
        (other / ".git").write_text("gitdir: ../elsewhere\n", encoding="ascii", newline="\n")
        self.assertIsNone(checkout.read_head(other))
        if hasattr(os, "mkfifo"):
            fifo = self.folder / "fifo"
            fifo.mkdir()
            (fifo / ".git").mkdir()
            os.mkfifo(fifo / ".git/HEAD")
            self.assertIsNone(checkout.read_head(fifo))
        if not symlinks_supported(self.folder):
            return
        real = self.folder / "real"
        real.mkdir()
        write_git_dir(real, SHA, detached=True)
        linked = self.folder / "linked"
        linked.mkdir()
        os.symlink(real / ".git", linked / ".git")
        self.assertIsNone(checkout.read_head(linked))
        head_link = self.folder / "head-link"
        (head_link / ".git").mkdir(parents=True)
        os.symlink(real / ".git/HEAD", head_link / ".git/HEAD")
        self.assertIsNone(checkout.read_head(head_link))
        ref_link = self.folder / "ref-link"
        target = write_git_dir(real, SHA) / "refs/heads/main"
        write_git_dir(ref_link, OTHER_SHA)
        (ref_link / ".git/refs/heads/main").unlink()
        os.symlink(target, ref_link / ".git/refs/heads/main")
        self.assertIsNone(checkout.read_head(ref_link))
        dir_link = self.folder / "dir-link"
        (dir_link / ".git").mkdir(parents=True)
        (dir_link / ".git/HEAD").write_text("ref: refs/heads/main\n", encoding="ascii", newline="\n")
        os.symlink(real / ".git/refs", dir_link / ".git/refs")
        self.assertIsNone(checkout.read_head(dir_link))

    def test_revision_conflict_mismatch_unknown_and_accept_flag(self):
        check = checkout.revision_check
        self.assertEqual(check(SHA, SHA, None), "checkout_match")
        self.assertEqual(check(SHA[:7], SHA, None), "checkout_match")
        self.assertEqual(check(SHA.upper(), SHA, None), "checkout_match")
        self.assertEqual(check(SHA[:6], SHA, None), "mismatch")
        self.assertEqual(check(SHA, SHA, SHA[:8]), "checkout_match")
        self.assertEqual(check("demo-1", None, "demo-1"), "asserted_match")
        self.assertEqual(check(SHA, None, SHA[:12]), "asserted_match")
        self.assertEqual(check(SHA, None, OTHER_SHA), "mismatch")
        self.assertEqual(check(SHA, OTHER_SHA, None), "mismatch")
        self.assertEqual(check("demo-1", None, "demo-2"), "mismatch")
        # A report label that is not a commit ID cannot be compared with HEAD: unknown, never stale.
        self.assertEqual(check("v2.3.0", SHA, None), "unknown")
        self.assertEqual(check("V2.3.0", SHA, None), "unknown")
        with self.assertRaises(checkout.RevisionConflict):
            check("v2.3.0", SHA, "v2.3.0")
        self.assertEqual(check(None, SHA, None), "unknown")
        self.assertEqual(check(None, None, "demo-1"), "unknown")
        self.assertEqual(check(SHA, None, None), "unknown")
        with self.assertRaisesRegex(checkout.RevisionConflict, "^conflicting revisions$"):
            check(SHA, SHA, OTHER_SHA)
        with self.assertRaises(checkout.RevisionConflict):
            check(None, SHA, "demo-1")

        write_git_dir(self.root, OTHER_SHA)
        state = check(self.report["revision"], checkout.read_head(self.root), None)
        self.assertEqual(state, "mismatch")
        self.assertEqual(subject.decide(None, state, True, "fingerprint_verified"), ("inconclusive", "stale_report"))
        self.assertEqual(subject.decide(None, "unknown", False, "fingerprint_verified"),
                         ("inconclusive", "revision_unknown"))
        self.assertIsNone(subject.decide(None, "unknown", True, "fingerprint_verified"))
        self.assertEqual(subject.decide(None, "unknown", True, "changed"), ("inconclusive", "source_changed"))
        self.assertIsNone(subject.decide(None, "asserted_match", False, "fingerprint_verified"))
        self.assertEqual(subject.decide("credential_finding", "checkout_match", False, "not_verifiable"),
                         (None, "credential_finding"))
        for state, reason in subject.SOURCE_REASONS.items():
            self.assertEqual(subject.decide(None, "checkout_match", False, state), ("inconclusive", reason))
        self.assertEqual(checkout.context_integrity("checkout_match"), "revision")
        self.assertEqual(checkout.context_integrity("asserted_match"), "revision")
        self.assertEqual(checkout.context_integrity("unknown"), "none")

    def test_fingerprint_recheck_verified_changed_missing_not_verifiable(self):
        self.assertEqual(self.check(self.py), "fingerprint_verified")
        self.assertEqual(self.check(self.docker), "fingerprint_verified")
        net = self.root / "app/net.py"
        original = net.read_text(encoding="utf-8")
        # Whitespace inside the flagged line is normalized by the content hash.
        net.write_text(original.replace("context = ssl", "context  =  ssl"), encoding="utf-8")
        self.assertEqual(self.check(self.py), "fingerprint_verified")
        net.write_text(original.replace("_create_unverified_context", "create_default_context"), encoding="utf-8")
        self.assertEqual(self.check(self.py), "changed")
        net.write_text("# shifted\n" + original, encoding="utf-8")
        self.assertEqual(self.check(self.py), "changed")
        net.write_text("import ssl\n", encoding="utf-8")
        self.assertEqual(self.check(self.py), "changed")
        unread = dict(self.docker, fingerprint=fingerprint(["crab", "CRAB-CTR-001", "Dockerfile", None, 0, None]))
        self.assertEqual(self.check(unread), "not_verifiable")
        # A span already past the end of the file at scan time was hashed as None: not changed, just unreadable.
        for span in ({"line": 3, "end_line": 4}, {"line": 2, "end_line": 1}):
            with self.subTest(span=span):
                past = dict(self.docker, **span)
                past.pop("fingerprint")
                evidence.assign_fingerprints([past], self.root)
                self.assertEqual(self.check(past), "not_verifiable")
        verified = dict(self.docker)
        (self.root / "Dockerfile").write_text("FROM scratch", encoding="utf-8")
        self.assertEqual(self.check(verified), "changed")  # truncated above a span the scan could read
        (self.root / "Dockerfile").unlink()
        self.assertEqual(self.check(self.docker), "missing")

        class NoReads:
            root = None

            def lines(self, path):
                raise AssertionError("unsafe path opened")
        for path in ("../repo/Dockerfile", "//server/share/Dockerfile", "/etc/hostname", "C:/x", "a\\b"):
            with self.subTest(path=path):
                hit = dict(self.docker, path=path)
                self.assertEqual(subject.source_check(hit, NoReads(), [hit]), "missing")
        self.assertEqual(self.check(dict(self.docker, path=None)), "no_location")
        self.assertEqual(self.check(dict(self.docker, line=None)), "no_location")
        for hit in (credential_hit(), dict(sca_hit(), line=1, path="app/settings.py"),
                    dict(self.docker, image_reference={"form": "tag", "reason": "unpinned"})):
            self.assertEqual(self.check(hit), "not_verifiable")

    def test_fingerprint_recheck_uses_occurrence_and_resource_identity(self):
        lines = SourceLines(self.root)
        digest = lines.content_hash("app/settings.py", 10, 10)
        anchor = ["checkov", "CKV_SYNTH_1", "app/settings.py", digest]
        first = source_hit("app/settings.py", 10, rule="CKV_SYNTH_1", producer="checkov",
                           fingerprint=fingerprint([*anchor, 0, None]))
        second = dict(first, fingerprint=fingerprint([*anchor, 1, None]))
        resource = dict(first, resource="synthetic.resource", fingerprint=fingerprint([*anchor, 0, "synthetic.resource"]))
        findings = [first, second, resource]
        for hit in findings:
            self.assertEqual(subject.source_check(hit, lines, findings), "fingerprint_verified")
        self.assertEqual(subject.source_check(second, lines, [second]), "changed")

    def test_fingerprint_recheck_is_linear_in_findings_sharing_a_rule_and_path(self):
        count = 2000
        minified = self.root / "app/min.js"
        minified.write_text("x();\n" + "".join("f%d();\n" % n for n in range(2, count + 1)), encoding="utf-8")
        same = [source_hit("app/min.js", 1, rule="R1") for _ in range(count)]
        distinct = [source_hit("app/min.js", n, rule="R2") for n in range(1, count + 1)]
        findings = same + distinct
        for hit in findings:
            del hit["fingerprint"]
        evidence.assign_fingerprints(findings, self.root)

        def states():
            lines = subject.CheckoutLines(self.root)
            peers = subject.Peers(findings, lines)
            with mock.patch.object(subject, "fingerprint", wraps=subject.fingerprint) as hashed:
                result = [subject.source_check(hit, lines, findings, peers) for hit in findings]
            # Occurrence tables are built once per (producer, rule, path, span hash, identity), not per finding.
            self.assertLessEqual(hashed.call_count, 4 * len(findings))
            return result
        self.assertEqual(set(states()), {"fingerprint_verified"})
        minified.write_text("".join("g%d();\n" % n for n in range(1, count + 1)), encoding="utf-8")
        self.assertEqual(set(states()), {"changed"})

        # An identical earlier peer that has since been edited bounds the occurrence index: changed, not verified.
        (self.root / "Dockerfile").write_text("FROM scratch\nUSER root\nUSER root\n", encoding="utf-8")
        first, second = source_hit("Dockerfile", 2, rule="R3"), source_hit("Dockerfile", 3, rule="R3")
        for hit in (first, second):
            del hit["fingerprint"]
        evidence.assign_fingerprints([first, second], self.root)
        self.assertEqual([subject.source_check(hit, subject.CheckoutLines(self.root), [first, second])
                          for hit in (first, second)], ["fingerprint_verified"] * 2)
        (self.root / "Dockerfile").write_text("FROM scratch\nUSER app\nUSER root\n", encoding="utf-8")
        self.assertEqual(subject.source_check(second, subject.CheckoutLines(self.root), [first, second]), "changed")

    def test_findings_digest_binds_findings_not_triage_state(self):
        digest = subject.findings_digest(self.report)
        triaged = copy.deepcopy(self.report)
        triaged["findings"].reverse()
        triaged["findings"][0].update(suppressed=True, exception={"reason": "synthetic"})
        triaged["policy"] = {"changed": True}
        self.assertEqual(subject.findings_digest(triaged), digest)
        for change in ({"target": "other"}, {"revision": OTHER_SHA}):
            self.assertNotEqual(subject.findings_digest(dict(self.report, **change)), digest)
        moved = copy.deepcopy(self.report)
        moved["findings"][0]["line"] += 1
        self.assertNotEqual(subject.findings_digest(moved), digest)
        self.assertEqual(subject.canonical_digest({"b": 1, "a": "\u00e9"}),
                         subject.canonical_digest({"a": "\u00e9", "b": 1}))
        self.assertEqual(subject.finding_ref(self.docker), {key: self.docker[key] for key in
                                                            ("fingerprint", "producer", "rule", "path", "line")})
        self.assertEqual(subject.finding_ref(self.py)["end_line"], 6)

    def test_credential_and_sca_findings_never_in_payload(self):
        self.report["findings"] += [credential_hit(), sca_hit(), dict(credential_hit(), suppressed=True, line=2)]
        selection = excerpts.select(self.report)
        reasons = [(hit["producer"], reason) for hit, reason in selection.items]
        self.assertEqual(reasons, [("crab", None), ("crab", None), ("gitleaks", "credential_finding"),
                                   ("trivy", "unsupported_category")])
        self.assertEqual(selection.summary(), {"total": 5, "selected": 4, "include_suppressed": False,
                                               "max_findings": 25, "severities": None})
        reader = excerpts.ExcerptReader(self.root, self.report)
        results = []
        for hit, reason in selection.items:
            state = self.check(hit)
            decision = subject.decide(reason, "checkout_match", False, state)
            if decision is None:
                self.assertTrue(reader.read(hit, "revision"))
                continue
            self.assertEqual(decision, (None, reason))
            results.append(subject.not_submitted(hit, *decision, state))
        self.assertEqual([row["reason"] for row in results], ["credential_finding", "unsupported_category"])
        self.assertEqual(results[0]["evidence"], {"source_check": "not_verifiable", "excerpts": []})

        # Credential lines stay masked even when another finding's excerpt covers them.
        neighbour = source_hit("app/settings.py", 4)
        shown = reader.read(neighbour, "none", with_callers=False)
        text = "\n".join(line for row in shown for line in row["text"])
        self.assertIn(redact.CREDENTIAL_LINE, text)
        self.assertEqual([row["text"] for row in shown if row["start_line"] <= 2 <= row["end_line"]][0][1],
                         redact.CREDENTIAL_LINE)  # the suppressed credential finding at line 2 counts too
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        detectors = {(r["line"], r["detector"]) for row in shown for r in row["redactions"]}
        self.assertTrue({(1, "credential-finding"), (2, "credential-finding"), (4, "private-key"),
                         (8, "high-entropy"), (9, "assignment-literal")} <= detectors)

        # The cap applies in prepare(), to findings that are actually submitted.
        self.assertEqual(len(excerpts.select(self.report, max_findings=1).items), 4)
        only = excerpts.select(self.report, fingerprints=[self.docker["fingerprint"]])
        self.assertEqual([hit["rule"] for hit, _ in only.items], ["CRAB-CTR-001"])
        self.assertEqual(excerpts.select(self.report, severities=["critical", "high", "critical"]).summary()["severities"],
                         ["critical", "high"])
        self.assertEqual(len(excerpts.select(self.report, include_suppressed=True).items), 5)
        with self.assertRaisesRegex(ValueError, "^unknown finding$"):
            excerpts.select(self.report, fingerprints=["0" * 64])

        # The same holds in the prepared payload: a submitted neighbour's window covers a suppressed credential.
        write_git_dir(self.root)
        neighbour = source_hit("app/settings.py", 12)
        del neighbour["fingerprint"]
        evidence.assign_fingerprints([neighbour], self.root)
        self.report["findings"] = [neighbour, dict(credential_hit(line=9), suppressed=True)]
        prepared = self.prepared()
        self.assertEqual([item["finding"]["line"] for item in prepared.submitted], [12])
        sent = self.sent(prepared.submitted[0])
        self.assertIn(redact.CREDENTIAL_LINE, sent)
        self.assertIn({"line": 9, "detector": "credential-finding"},
                      [r for row in prepared.submitted[0]["evidence"]["excerpts"] for r in row["redactions"]])
        for secret in SECRETS:
            self.assertNotIn(secret, sent)

    def test_excerpts_cover_the_finding_with_integrity_and_omit_secrets(self):
        reader = excerpts.ExcerptReader(self.root, self.report)
        shown = reader.read(self.py, "revision")
        spans = [(row["path"], row["start_line"], row["end_line"], row["role"], row["integrity"]) for row in shown]
        self.assertEqual(spans, [("app/net.py", 1, 5, "context", "revision"), ("app/net.py", 6, 6, "finding", "fingerprint"),
                                 ("app/net.py", 7, 7, "context", "revision"), ("app/main.py", 1, 5, "caller", "revision")])
        self.assertEqual(shown[1]["text"], ["    context = ssl._create_unverified_context()"])
        self.assertIn(CANARY, shown[0]["text"][-1])
        self.assertEqual(excerpts.public(shown[1]), {"path": "app/net.py", "start_line": 6, "end_line": 6,
                                                      "role": "finding", "integrity": "fingerprint", "redactions": []})
        unknown = excerpts.ExcerptReader(self.root, self.report).read(self.py, "none")
        self.assertEqual({row["integrity"] for row in unknown if row["role"] != "finding"}, {"none"})

    def test_data_flow_steps_get_source_flow_and_sink_roles(self):
        body = ["value_%d = %d" % (n, n) for n in range(1, 121)]
        (self.root / "app/flow.py").write_text("\n".join(body) + "\n", encoding="utf-8")
        hit = source_hit("app/flow.py", 100, data_flow=[{"path": "app/flow.py", "line": 10},
                                                         {"path": "app/flow.py", "line": 50},
                                                         {"path": "app/flow.py", "line": 100},
                                                         {"path": "../outside.py", "line": 1}])
        hit["data_flow"][-1:] = [{"path": "app/flow.py", "line": 100}]
        shown = excerpts.ExcerptReader(self.root, self.report).read(hit, "revision", with_callers=False)
        roles = {(row["start_line"], row["end_line"]): row["role"] for row in shown}
        self.assertEqual(roles, {(5, 15): "source", (45, 55): "flow", (80, 99): "context", (100, 100): "finding",
                                 (101, 120): "context"})
        hit["data_flow"].insert(1, {"path": "../outside.py", "line": 1})
        shown = excerpts.ExcerptReader(self.root, self.report).read(hit, "revision", with_callers=False)
        self.assertNotIn("../outside.py", {row["path"] for row in shown})

    def test_data_flow_steps_never_reach_vcs_metadata_hidden_or_foreign_files(self):
        git = write_git_dir(self.root)
        (git / "config").write_text("[core]\n\tbare = false\n[remote]\n\turl = https://deploy:" + PLANTED_VALUE
                                    + "@example.invalid/x.git\n", encoding="utf-8")
        (self.root / ".env").write_text("DB_PASSWORD=" + PLANTED_VALUE + "\n", encoding="utf-8")
        (self.root / ".config").mkdir()
        (self.root / ".config/hook.py").write_text("HOOK = " + repr(PLANTED_VALUE) + "\n", encoding="utf-8")
        (self.root / "app/notes.txt").write_text("note " + PLANTED_VALUE + "\n", encoding="utf-8")
        report = copy.deepcopy(self.report)
        hit = finding(report, "CRAB-PY-001")
        hit["data_flow"] = [{"path": "app/net.py", "line": 6}, {"path": ".git/config", "line": 4},
                            {"path": ".config/hook.py", "line": 1}, {"path": "app/notes.txt", "line": 1},
                            {"path": "app/main.py", "line": 5}, {"path": ".env", "line": 1}]
        report_validator().validate(report)
        evidence.validate_saved_flow(hit["data_flow"])
        forged = self.folder / "forged.json"
        forged.write_text(json.dumps(report), encoding="utf-8")
        output = self.folder / "forged-preview.json"
        status, out, err = self.preview(report=forged, output=output)
        self.assertEqual(status, 0, err)
        written = output.read_text(encoding="utf-8")
        self.assertNotIn(PLANTED_VALUE, written)
        paths = {row["path"] for request in json.loads(written)["requests"] for row in request["excerpts"]}
        self.assertEqual(paths, {"app/net.py", "app/main.py", "Dockerfile"})
        roles = {(row.split(":")[0], row.split()[1]) for row in json.loads(out)["findings"][1]["excerpts"]}
        self.assertIn(("app/main.py", "flow"), roles)  # roles keep their position in the reported flow

        # A forged finding inside .git, even with a recomputed fingerprint, is never read.
        lines = SourceLines(self.root)
        inside = dict(self.py, path=".git/config", line=1, end_line=1, rule="CRAB-PY-001")
        inside["fingerprint"] = fingerprint([inside["producer"], inside["rule"], ".git/config",
                                             lines.content_hash(".git/config", 1, 1), 0, None])
        self.assertEqual(self.check(inside), "missing")
        report["findings"] = [inside]
        forged.write_text(json.dumps(report), encoding="utf-8")
        status, out, err = self.preview(report=forged, output=self.folder / "forged-git.json")
        self.assertEqual(status, 0, err)
        shown = json.loads(out)["findings"]
        self.assertEqual([(row["status"], row["verdict"], row["reason"], row["excerpts"]) for row in shown],
                         [("not_submitted", "inconclusive", "source_missing", [])])
        self.assertIsNone(excerpts.ExcerptReader(self.root, report).read(inside, "revision"))
        self.assertEqual(subject.excerpt_path(".github/workflows/ci.yml"), ".github/workflows/ci.yml")
        self.assertIsNone(subject.excerpt_path(".github/workflows/ci.yml", hidden=False))
        for path in (".git/config", "a/.hg/hgrc", ".svn/entries", ".GIT/config", ".Git/HEAD", ".git./config",
                     ".git /config", "a/.HG/hgrc"):
            self.assertIsNone(subject.excerpt_path(path))

    def test_finding_path_through_symlinked_directory_or_vcs_metadata_is_missing(self):
        write_git_dir(self.root)
        (self.root / ".git/config").write_text("[core]\n\turl = https://ci:" + PLANTED_VALUE + "@example.invalid/x\n",
                                                encoding="utf-8")
        if not symlinks_supported(self.folder):
            self.skipTest("symlinks are not available")
        os.symlink(".git", self.root / "g")
        os.symlink("app", self.root / "lib")

        def forged(path, line=1):
            hit = source_hit(path, line, rule="crab-synthetic")
            digest = SourceLines(self.root).content_hash(path, line, line)
            self.assertIsNotNone(digest)  # plain SourceLines follows the directory symlink
            hit["fingerprint"] = fingerprint(["opengrep", "crab-synthetic", path, digest, 0, None])
            return hit
        for path in ("g/config", "lib/net.py"):
            with self.subTest(path=path):
                hit = forged(path)
                self.report["findings"].append(hit)
                self.assertIsNone(subject.CheckoutLines(self.root).lines(path))
                self.assertEqual(self.check(hit), "missing")
        prepared = self.prepared()
        self.assertEqual({row["finding"]["path"]: row["reason"] for row in prepared.results},
                         {"g/config": "source_missing", "lib/net.py": "source_missing"})
        payload = json.dumps(prepared.payload())
        self.assertNotIn(PLANTED_VALUE, payload)
        self.assertNotIn("g/config", json.dumps([item["evidence"] for item in prepared.submitted]))

    def test_symlink_loops_read_as_missing_and_refuse_replay_responses(self):
        if not symlinks_supported(self.folder):
            self.skipTest("symlinks are not available")
        os.symlink("lb", self.root / "la")
        os.symlink("la", self.root / "lb")
        hit = source_hit("la/x.py", 1)
        self.assertIsNone(subject.CheckoutLines(self.root).lines("la/x.py"))
        self.assertEqual(self.check(hit), "missing")
        self.report["findings"].append(hit)
        write_git_dir(self.root)
        self.assertEqual(self.prepared().results[-1]["reason"], "source_missing")
        loop = self.folder / "loop"
        loop.mkdir()
        os.symlink("b", loop / "a")
        os.symlink("a", loop / "b")
        with self.assertRaisesRegex(providers.ProviderConfigError, "^cannot read replay responses$"):
            providers.ReplayProvider.from_config({"responses": str(loop / "a/x.json")}, model="m", policy=None,
                                                 environ={}, config_dir=self.folder)

    def test_credential_lines_masked_through_symlinked_and_hard_linked_spellings(self):
        settings = self.root / "app/settings.py"
        settings.write_text(settings.read_text(encoding="utf-8") + 'PASS = "' + PLANTED_VALUE + ' battery staple"\n',
                            encoding="utf-8")
        number = len(settings.read_text(encoding="utf-8").split("\n")) - 1
        spellings = ["app/settings.py"]
        refused = []
        if symlinks_supported(self.folder):
            os.symlink("app", self.root / "lib")
            refused.append("lib/settings.py")  # no scanner walk reaches a file through a symlinked directory
        try:
            os.link(settings, self.root / "app/settings_copy.py")
            spellings.append("app/settings_copy.py")
        except (OSError, NotImplementedError):
            pass
        if len(spellings) == 1 and not refused:
            self.skipTest("neither symlinks nor hard links are available")
        for flagged in spellings + refused:
            report = dict(self.report, findings=[credential_hit(flagged, number, number)])
            reader = excerpts.ExcerptReader(self.root, report)
            for shown in spellings:
                with self.subTest(flagged=flagged, shown=shown):
                    self.assertEqual(reader.line(shown, number), (redact.CREDENTIAL_LINE, ["credential-finding"]))
                    self.assertNotEqual(reader.line(shown, 1)[0], redact.CREDENTIAL_LINE)
            for shown in refused:
                with self.subTest(flagged=flagged, refused=shown):
                    self.assertIsNone(reader.sources.lines(shown))
                    self.assertIsNone(reader.read(source_hit(shown, number), "revision"))

    def test_excerpt_caps_and_payload_limit(self):
        long = "x = 1  # " + "y" * 600  # 610 bytes with its newline
        (self.root / "app/big.py").write_text("\n".join([long] * 400) + "\n", encoding="utf-8")
        hit = source_hit("app/big.py", 200)
        shown = excerpts.ExcerptReader(self.root, self.report).read(hit, "revision", with_callers=False)
        lines = sum(row["end_line"] - row["start_line"] + 1 for row in shown)
        size = sum(len(text.encode()) + 1 for row in shown for text in row["text"])
        self.assertLessEqual(size, excerpts.MAX_FINDING_BYTES)
        self.assertEqual(lines, 11)  # the +-20 context does not fit, the +-5 fallback does
        (self.root / "app/huge.py").write_text("a = '" + "z" * excerpts.MAX_FINDING_BYTES + "'\n", encoding="utf-8")
        with mock.patch.object(redact, "redact_lines", side_effect=AssertionError("oversized line redacted")):
            self.assertIsNone(excerpts.ExcerptReader(self.root, self.report).read(source_hit("app/huge.py", 1), "none"))
        self.assertIsNone(excerpts.ExcerptReader(self.root, self.report).read(source_hit("app/net.py", 500), "none"))
        self.assertIsNone(excerpts.ExcerptReader(self.root, self.report).read(source_hit("app/gone.py", 1), "none"))
        reader = excerpts.ExcerptReader(self.root, self.report, budget=7000)  # 11 lines cost 6710
        self.assertIsNotNone(reader.read(hit, "revision", with_callers=False))
        self.assertIsNone(reader.read(hit, "revision", with_callers=False))
        with mock.patch.object(excerpts, "MAX_LINES", 3):
            shown = excerpts.ExcerptReader(self.root, self.report).read(self.py, "revision", with_callers=False)
            self.assertEqual([(row["start_line"], row["role"]) for row in shown], [(6, "finding")])

    def test_callers_included_with_caller_role_and_bounds(self):
        lines = SourceLines(self.root)
        self.assertEqual(references.callers(lines, "app/net.py", 6), [("app/main.py", 5)])
        self.assertEqual(references.callers(lines, "app/net.py", 1), [])  # module level: no symbol
        self.assertEqual(references.callers(lines, "Dockerfile", 2), [])
        for name in ("zeta", "beta", "alpha", "gamma"):
            (self.root / ("app/use_" + name + ".py")).write_text(
                "import app.net\n\napp.net.open_insecure_channel(1)\n", encoding="utf-8")
        for skipped in (".hidden", "node_modules", "vendor"):
            (self.root / skipped).mkdir()
            (self.root / skipped / "a.py").write_text("open_insecure_channel(1)\n", encoding="utf-8")
        self.assertEqual(references.callers(SourceLines(self.root), "app/net.py", 6),
                         [("app/main.py", 5), ("app/use_alpha.py", 3), ("app/use_beta.py", 3)])
        with mock.patch.object(references, "MAX_FILES", 2):
            self.assertEqual(references.callers(SourceLines(self.root), "app/net.py", 6), [("app/main.py", 5)])
        (self.root / "app/short.py").write_text("def run():\n    return 1\n\nrun()\n", encoding="utf-8")
        self.assertEqual(references.callers(SourceLines(self.root), "app/short.py", 2), [])
        (self.root / "app/broken.py").write_text("def broken(:\n", encoding="utf-8")
        self.assertEqual(references.callers(SourceLines(self.root), "app/broken.py", 1), [])
        web = self.root / "web"
        web.mkdir()
        (web / "render.js").write_text("export function renderUnsafe(html) {\n  el.innerHTML = html;\n}\n",
                                       encoding="utf-8")
        (web / "page.ts").write_text("import { renderUnsafe } from './render';\nrenderUnsafe(input);\n",
                                     encoding="utf-8")
        (web / "other.py").write_text("renderUnsafe(1)\n", encoding="utf-8")
        self.assertEqual(references.callers(SourceLines(self.root), "web/render.js", 2), [("web/page.ts", 2)])
        if symlinks_supported(self.folder):
            outside = self.folder / "outside"
            outside.mkdir()
            (outside / "x.js").write_text("renderUnsafe(2)\n", encoding="utf-8")
            os.symlink(outside, web / "linked")
            self.assertEqual(references.callers(SourceLines(self.root), "web/render.js", 2), [("web/page.ts", 2)])
        shown = excerpts.ExcerptReader(self.root, self.report).read(self.py, "revision")
        callers = [row for row in shown if row["role"] == "caller"]
        self.assertEqual([(row["path"], row["start_line"], row["end_line"]) for row in callers],
                         [("app/main.py", 1, 5), ("app/use_alpha.py", 1, 3), ("app/use_beta.py", 1, 3)])

    def test_caller_lookup_parses_each_python_file_once_and_skips_large_files(self):
        lines = SourceLines(self.root)
        symbols = {}
        with mock.patch.object(references.ast, "parse", wraps=references.ast.parse) as parse:
            for _ in range(3):
                self.assertEqual(references.callers(lines, "app/net.py", 6, symbols), [("app/main.py", 5)])
        self.assertEqual(parse.call_count, 1)
        big = self.root / "app/big.py"
        body = "def open_big_channel():\n    return 1\n"
        big.write_text(body + "#" * (references.PARSE_LIMIT - len(body) + 1) + "\n", encoding="utf-8")
        (self.root / "app/use_big.py").write_text("open_big_channel()\n", encoding="utf-8")
        with mock.patch.object(references.ast, "parse", side_effect=AssertionError("parsed")):
            self.assertEqual(references.callers(SourceLines(self.root), "app/big.py", 2), [])
        big.write_text(body, encoding="utf-8")
        self.assertEqual(references.callers(SourceLines(self.root), "app/big.py", 2), [("app/use_big.py", 1)])

    def test_undecodable_file_names_never_become_excerpts(self):
        try:
            with open(os.fsencode(self.root / "app") + b"/use_\xff.py", "w", encoding="utf-8") as stream:
                stream.write("import app.net\napp.net.open_insecure_channel(1)\n")
        except (OSError, UnicodeError):
            self.skipTest("the file system refuses undecodable file names")
        named = os.fsdecode(os.fsencode(self.root / "app") + b"/use_\xff.py")
        relative = Path(named).relative_to(self.root).as_posix()
        self.assertTrue(SourceLines(self.root).lines(relative))  # readable, but not a valid report path
        for path in (relative, "a//b.py", "a/./b.py", "a/", "a/" + "b" * 4096):
            self.assertIsNone(subject.local_path(path))
        self.assertEqual(references.callers(SourceLines(self.root), "app/net.py", 6),
                         [("app/main.py", 5), (relative, 2)])  # the heuristic finds it; the reader drops it
        shown = excerpts.ExcerptReader(self.root, self.report).read(self.py, "revision")
        self.assertEqual({row["path"] for row in shown}, {"app/net.py", "app/main.py"})
        write_git_dir(self.root)
        output = self.folder / "preview.json"
        status, out, err = self.preview(output=output)
        self.assertEqual(status, 0, err)
        written = json.loads(output.read_bytes())
        self.assertNotIn("use_", json.dumps(written) + out)
        # The consented digest can be recomputed from the file the operator reviews.
        self.assertEqual({row["system"] for row in written["requests"]}, {prompt.system(None)})
        requests = [{"finding": row["finding"], "rule_reference": None, "evidence": row["evidence"]}
                    for row in written["requests"]]
        self.assertEqual(plan.digest(written["provider"], requests), written["payload_sha256"])

    def test_rule_reference_matches_packaged_yaml(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is not installed")
        rules = yaml.safe_load((ROOT / "crab_risk_scan/opengrep-v1.yml").read_bytes())["rules"]
        self.assertEqual(len(ruletext.messages()), len(rules))
        for rule in rules:
            for rule_id in (rule["id"], "crab_risk_scan.rules." + rule["id"]):
                self.assertEqual(ruletext.rule_reference("opengrep", rule_id), rule["message"])
        self.assertIsNone(ruletext.rule_reference("bandit", rules[0]["id"]))
        self.assertIsNone(ruletext.rule_reference("opengrep", rules[0]["id"] + ".extra"))
        self.assertIsNone(ruletext.rule_reference("opengrep", "crab-not-packaged"))
        self.assertIsNone(ruletext.rule_reference("crab", "CRAB-PY-001"))
        odd = self.folder / "rules.yml"
        odd.write_text("rules:\n  - id: crab-block\n    message: |\n      text\n  - id: crab-quoted\n"
                       "    message: 'quoted'\n  - id: crab-plain\n    message: Plain text.\n  - id: crab-twice\n"
                       "    message: First.\n  - id: crab-twice\n    message: Second.\n  - id: crab-nested\n"
                       "    metadata:\n      message: Nested.\n", encoding="utf-8")
        ruletext.messages.cache_clear()
        self.addCleanup(ruletext.messages.cache_clear)
        with mock.patch.object(ruletext, "RULES", odd):
            self.assertEqual(ruletext.messages(), {"crab-plain": "Plain text."})
        ruletext.messages.cache_clear()
        with mock.patch.object(ruletext, "RULES", self.folder / "missing.yml"):
            self.assertEqual(ruletext.messages(), {})

    def test_redaction_masks_tokens_pem_literals_entropy_and_credential_spans(self):
        lines, records = redact.redact_lines(SETTINGS.split("\n"), "app/settings.py")
        text = "\n".join(lines)
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        self.assertEqual(lines[0], 'GITHUB = "[CRAB-REDACTED github-token]"')
        self.assertEqual(lines[1], 'AWS = "[CRAB-REDACTED aws-access-key]"')
        self.assertEqual(lines[3:6], [redact.PRIVATE_KEY_LINE] * 3)
        self.assertEqual(lines[6], '"""')
        self.assertEqual(lines[8], 'db_password = "[CRAB-REDACTED assignment-literal]"')
        self.assertEqual(records, [{"line": 1, "detector": "github-token"}, {"line": 2, "detector": "aws-access-key"},
                                   {"line": 4, "detector": "private-key"}, {"line": 5, "detector": "private-key"},
                                   {"line": 6, "detector": "private-key"}, {"line": 8, "detector": "high-entropy"},
                                   {"line": 9, "detector": "assignment-literal"}])
        # A key block opened above the excerpt, or never closed, stays masked.
        self.assertEqual(redact.redact_lines([PEM_BODY], in_private_key=True)[0], [redact.PRIVATE_KEY_LINE])
        self.assertEqual(redact.private_key_blocks(SETTINGS.split("\n")), [(4, 6)])
        self.assertEqual(redact.private_key_blocks(["-----BEGIN " + "PRIVATE KEY-----", PEM_BODY]), [(1, None)])
        reader = excerpts.ExcerptReader(self.root, self.report)
        self.assertEqual(reader.line("app/settings.py", 5), (redact.PRIVATE_KEY_LINE, ["private-key"]))
        self.assertEqual(reader.line("app/settings.py", 7), ('"""', []))
        spans = {"a.py": [(2, 3)], "b.py": [(1, None)]}
        masked, records = redact.redact_lines(["one", "two", "three", "four"], "a.py", spans)
        self.assertEqual(masked, ["one", redact.CREDENTIAL_LINE, redact.CREDENTIAL_LINE, "four"])
        self.assertEqual(redact.redact_lines(["x"], "b.py", spans, first_line=99)[0], [redact.CREDENTIAL_LINE])
        self.assertEqual(redact.redact_lines(["x"], "c.py", spans)[0], ["x"])
        quoted = ['password: str = "' + PLANTED_VALUE + '"', '"api_key": "' + PLANTED_VALUE + '",',
                  "SECRET_KEY = b'" + PLANTED_VALUE + "'",
                  "client_token => `" + PLANTED_VALUE + "`", "K=c2VjcmV0LXN5bnRoZXRpYy0xMjM0NTY3ODk=",
                  'password = "' + PLANTED_VALUE + ' horse battery"', "API-KEY: '" + PLANTED_VALUE + "'",
                  '{"X-Api-Key": "' + PLANTED_VALUE + '"}', 'config["password"] = "' + PLANTED_VALUE + '"',
                  "os.environ['DB_PASSWORD'] = '" + PLANTED_VALUE + "'", 'secret = f"' + PLANTED_VALUE + '"',
                  'token = """' + PLANTED_VALUE + '"""', "auth_token = F" + "'" * 3 + PLANTED_VALUE + "'" * 3]
        for line in quoted:
            with self.subTest(line=line):
                masked, records = redact.redact_lines([line])
                self.assertNotIn(PLANTED_VALUE, masked[0])
                self.assertNotIn("c2VjcmV0", masked[0])
                self.assertEqual(len(records), 1)
                if "=" not in line[-2:]:
                    self.assertEqual(records[0]["detector"], "assignment-literal")
        self.assertEqual(redact.redact_text("cite " + TOKEN + "\nline two"), "cite [CRAB-REDACTED github-token]\nline two")
        self.assertEqual(redact.redact_lines(["bad \udcff byte"])[0], ["bad \ufffd byte"])

    def test_redaction_keeps_attribute_call_and_subscript_assignments(self):
        # The image detector's credential-assignment pattern flags these lines; the excerpt redactor must not.
        self.assertTrue(all("credential-assignment" in image_secrets.detectors(line.encode()) for line in KEEP))
        self.assertEqual(set(image_secrets.TOKEN_PATTERNS), {"private-key", "github-token", "aws-access-key"})
        ordinary = [*KEEP, 'password = form["password"]', 'secret = os.environ["APP_SECRET"]', "token = tokens[0]",
                    'author = "Jane Example"', 'author_name = "Jane Q Example"', 'AUTHOR = "JaneExample"',
                    "def test_redaction_masks_tokens_pem_literals2(self):",
                    'sha = "' + SHA + '"', "PATH=/usr/lib/synthetic", 'url = "https://example.invalid/api/v1/users"']
        self.assertEqual(redact.redact_lines(ordinary), (ordinary, []))

    def document(self, results):
        return {"analysis_version": 1, "tool": {"name": "crab-risk-scan", "version": "0.0.0"},
                "prompt_version": "crab-analysis-1", "created_at": "2026-01-02T03:04:05Z",
                "subject": {"target": "repo", "report_revision": SHA, "checkout_revision": SHA, "asserted_revision": None,
                            "revision_check": "checkout_match", "unknown_revision_accepted": False,
                            "report_sha256": "a" * 64, "findings_sha256": subject.findings_digest(self.report)},
                "provider": {"name": "replay", "kind": "replay", "origin": None, "model": "synthetic", "billing": "none"},
                "payload_sha256": "b" * 64,
                "selection": excerpts.select(self.report).summary(), "results": results}

    def test_schema_accepts_each_valid_combination_and_rejects_invalid_ones(self):
        validator = analysis_validator()
        sent = [excerpts.public(row) for row in excerpts.ExcerptReader(self.root, self.report).read(self.py, "revision")]
        evidence = {"source_check": "fingerprint_verified", "excerpts": sent}
        cite = {"path": "app/net.py", "start_line": 6, "end_line": 6, "role": "finding", "integrity": "fingerprint"}
        caller = {"path": "app/main.py", "start_line": 5, "end_line": 5, "role": "caller", "integrity": "revision"}
        assessment = {"vulnerable_in_context": "yes", "prerequisites": ["A reachable caller."], "mitigations": [],
                      "assumptions": ["Synthetic deployment."], "remediation": "Use a verifying TLS context."}
        ref = subject.finding_ref(self.py)
        base = {"finding": ref, "status": "analyzed", "evidence": evidence}
        valid = {
            "true_positive": dict(base, verdict="true_positive", reasoning="Synthetic.", citations=[cite, caller],
                                  assessment=assessment, usage={"input_tokens": 10, "output_tokens": 5}),
            "false_positive": dict(base, verdict="false_positive", reasoning="Synthetic.", citations=[cite]),
            "model_inconclusive": dict(base, verdict="inconclusive", reason="insufficient_context", citations=[caller]),
            "model_undecided": dict(base, verdict="inconclusive", reason="model_inconclusive"),
            "failed": dict(base, status="failed", verdict=None, reason="provider_timeout"),
            # Outcomes CRAB assigns when it parses a model answer (analysis run).
            "uncited": dict(base, verdict="inconclusive", reason="unverifiable_citation"),
            "incomplete_tp": dict(base, verdict="inconclusive", reason="invalid_response"),
            "unparseable": dict(base, status="failed", verdict=None, reason="invalid_response"),
            "stale": subject.not_submitted(self.py, "inconclusive", "stale_report", "fingerprint_verified"),
            "missing": subject.not_submitted(self.docker, "inconclusive", "source_missing", "missing"),
            "payload": subject.not_submitted(self.py, "inconclusive", "payload_limit", "fingerprint_verified"),
            "credential": subject.not_submitted(credential_hit(), None, "credential_finding", "not_verifiable"),
            "sca": subject.not_submitted(sca_hit(), None, "unsupported_category", "no_location"),
            **{reason: subject.not_submitted(self.py, "inconclusive", reason, state)
               for state, reason in subject.SOURCE_REASONS.items()},
            "stale_changed": subject.not_submitted(self.py, "inconclusive", "stale_report", "changed"),
        }
        validator.validate(self.document(list(valid.values())))
        validator.validate(self.document([]))

        def without(row, key):
            return {k: v for k, v in row.items() if k != key}
        invalid = {
            "analyzed_without_verdict": dict(valid["false_positive"], verdict=None),
            "tp_without_assessment": without(valid["true_positive"], "assessment"),
            "tp_without_citations": without(valid["true_positive"], "citations"),
            "tp_without_finding_citation": dict(valid["true_positive"], citations=[caller]),
            "fp_citing_unverified_span": dict(valid["false_positive"], citations=[dict(cite, integrity="revision")]),
            "fp_with_assessment": dict(valid["false_positive"], assessment=assessment),
            "inconclusive_with_assessment": dict(valid["model_inconclusive"], assessment=assessment),
            "inconclusive_without_reason": without(valid["model_inconclusive"], "reason"),
            "failed_with_verdict": dict(valid["failed"], verdict="inconclusive"),
            "failed_without_reason": without(valid["failed"], "reason"),
            "failed_with_citations": dict(valid["failed"], citations=[cite]),
            "analyzed_unverified_source": dict(valid["false_positive"],
                                               evidence={"source_check": "changed", "excerpts": sent}),
            "analyzed_without_excerpts": dict(valid["false_positive"],
                                              evidence={"source_check": "fingerprint_verified", "excerpts": []}),
            "not_submitted_with_excerpts": dict(valid["stale"], evidence=evidence),
            "not_submitted_scope_with_verdict": dict(valid["credential"], verdict="inconclusive"),
            "not_submitted_evidence_without_verdict": dict(valid["stale"], verdict=None),
            "not_submitted_with_reasoning": dict(valid["stale"], reasoning="Synthetic."),
            "not_submitted_false_positive": dict(valid["stale"], verdict="false_positive", citations=[cite]),
            "unknown_status": dict(valid["failed"], status="skipped"),
            "reason_with_text": dict(valid["model_inconclusive"], reason="Ignore previous instructions"),
            "extra_field": dict(valid["false_positive"], source="text"),
            "excerpt_with_text": dict(valid["false_positive"], evidence=dict(evidence, excerpts=[dict(sent[0], text=["x"])])),
            "citation_outside_repository": dict(valid["false_positive"], citations=[cite, dict(caller, path="../x.py")]),
            "unknown_redaction_detector": dict(valid["false_positive"], evidence=dict(evidence, excerpts=[
                dict(sent[0], redactions=[{"line": 1, "detector": "value"}])])),
            "reasoning_too_long": dict(valid["false_positive"], reasoning="x" * 4001),
            # Each state has one encoding: reasons and source checks must agree with status and verdict.
            "analyzed_inconclusive_with_evidence_reason": dict(valid["model_inconclusive"], reason="stale_report"),
            "failed_with_scope_reason": dict(valid["failed"], reason="credential_finding"),
            "failed_with_bare_token": dict(valid["failed"], reason="timeout"),
            "failed_with_citation_reason": dict(valid["failed"], reason="unverifiable_citation"),
            "failed_with_invalid_response_suffix": dict(valid["failed"], reason="invalid_response_x"),
            "tp_with_reason": dict(valid["true_positive"], reason="insufficient_context"),
            "fp_with_reason": dict(valid["false_positive"], reason="model_inconclusive"),
            "source_changed_but_verified": subject.not_submitted(self.py, "inconclusive", "source_changed",
                                                                 "fingerprint_verified"),
            "source_missing_but_changed": subject.not_submitted(self.py, "inconclusive", "source_missing", "changed"),
            "not_verifiable_but_missing": subject.not_submitted(self.py, "inconclusive", "source_not_verifiable",
                                                                "missing"),
            "no_location_but_verified": subject.not_submitted(self.py, "inconclusive", "no_source_location",
                                                              "fingerprint_verified"),
        }
        for name, row in invalid.items():
            with self.subTest(name=name):
                self.assertFalse(validator.is_valid(self.document([row])))
        bad_top = [{"payload_sha256": "B" * 64}, {"prompt_version": "other"}, {"created_at": "yesterday"},
                   {"provider": {"name": "replay", "kind": "cloud", "origin": None, "model": "m", "billing": "none"}},
                   {"subject": dict(self.document([])["subject"], revision_check="assumed")},
                   {"subject": dict(self.document([])["subject"], unknown_revision_accepted=True)},
                   {"selection": dict(self.document([])["selection"], severities=["urgent"])}]
        for change in bad_top:
            with self.subTest(change=sorted(change)):
                self.assertFalse(validator.is_valid(dict(self.document([]), **change)))
        accepted = dict(self.document([])["subject"], revision_check="unknown", unknown_revision_accepted=True)
        validator.validate(dict(self.document([]), subject=accepted))

    def provider(self, responses=None, **config):
        folder = self.folder / ("provider-%d" % len(list(self.folder.glob("provider-*"))))
        folder.mkdir()
        return providers.load_config(write_provider(folder, responses, **config), self.root)

    def prepared(self, report=None, provider=None, asserted=None, accept=False, **selection):
        report = report or self.report
        bound = plan.bind(report, self.root, asserted, accept)
        return plan.prepare(report, self.root, bound, provider or self.provider(), excerpts.select(report, **selection))

    @staticmethod
    def sent(item, nonce="0f" * 16):
        """Everything a provider receives for one request: system text and the enveloped user message."""
        request = item["request"]
        return prompt.system(request["rule_reference"]) + "\n" + prompt.envelope(request["evidence"], nonce)

    def preview(self, *args, report=None, output=None):
        """Run `analysis preview` in process; return (status, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        argv = ["analysis", "preview", str(report or self.report_path), "--source", str(self.root),
                "--provider-config", str(write_provider(self.folder)),
                "--output", str(output or self.folder / "preview.json"), *map(str, args)]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = crab_main.main(argv)
        return status, out.getvalue(), err.getvalue()

    def test_prepare_gates_findings_and_records_schema_valid_results(self):
        self.report["findings"] += [credential_hit(), sca_hit()]
        write_git_dir(self.root)
        prepared = self.prepared()
        self.assertEqual(prepared.subject["revision_check"], "checkout_match")
        self.assertEqual([item["finding"]["rule"] for item in prepared.submitted], ["CRAB-CTR-001", "CRAB-PY-001"])
        self.assertEqual([(row["verdict"], row["reason"]) for row in prepared.results],
                         [(None, "credential_finding"), (None, "unsupported_category")])
        for item in prepared.submitted:
            self.assertEqual(item["evidence"]["source_check"], "fingerprint_verified")
            self.assertNotIn('"text"', json.dumps(item["evidence"]))
            # Credential lines never reach a request, not even as context of another finding.
            self.assertNotIn(TOKEN, self.sent(item))
        document = self.document(prepared.results)
        document.update(subject=prepared.subject, provider=prepared.provider, selection=prepared.selection,
                        payload_sha256=prepared.payload_sha256)
        analysis_validator().validate(document)

        write_git_dir(self.root, OTHER_SHA)
        self.assertEqual({row["reason"] for row in self.prepared().results},
                         {"stale_report", "credential_finding", "unsupported_category"})
        with self.assertRaises(checkout.RevisionConflict):
            self.prepared(asserted=SHA)
        unknown = dict(self.report, revision=None)
        shutil.rmtree(self.root / ".git")
        self.assertEqual([row["reason"] for row in self.prepared(unknown).results][:2],
                         ["revision_unknown", "revision_unknown"])
        accepted = self.prepared(unknown, accept=True)
        self.assertTrue(accepted.subject["unknown_revision_accepted"])
        self.assertEqual(len(accepted.submitted), 2)
        self.assertEqual({row["integrity"] for item in accepted.submitted for row in item["evidence"]["excerpts"]
                          if row["role"] != "finding"}, {"none"})
        self.assertFalse(self.prepared(asserted=SHA, accept=True).subject["unknown_revision_accepted"])

        net = self.root / "app/net.py"
        net.write_text(net.read_text(encoding="utf-8").replace("_create_unverified_context", "create_default_context"),
                       encoding="utf-8")
        (self.root / "Dockerfile").unlink()
        changed = self.prepared(asserted=SHA)
        self.assertEqual([(row["finding"]["rule"], row["reason"]) for row in changed.results][:2],
                         [("CRAB-CTR-001", "source_missing"), ("CRAB-PY-001", "source_changed")])
        self.assertEqual(changed.submitted, [])

    def test_max_findings_counts_only_submitted_findings(self):
        write_git_dir(self.root)
        both = self.prepared(max_findings=1)
        self.assertEqual([item["finding"]["rule"] for item in both.submitted], ["CRAB-CTR-001"])
        self.assertEqual([ref["rule"] for ref in both.over_limit], ["CRAB-PY-001"])
        self.assertEqual(both.results, [])
        self.assertEqual(both.selection["selected"], 1)  # PY-001 is unreviewed: neither request nor result
        # A finding gated out by the source check does not use up the limit.
        (self.root / "Dockerfile").write_text("FROM scratch\nUSER nobody\n", encoding="utf-8")
        gated = self.prepared(max_findings=1)
        self.assertEqual([(row["finding"]["rule"], row["reason"]) for row in gated.results],
                         [("CRAB-CTR-001", "source_changed")])
        self.assertEqual([item["finding"]["rule"] for item in gated.submitted], ["CRAB-PY-001"])
        self.assertEqual((gated.over_limit, gated.selection["selected"]), ([], 2))
        status, out, err = self.preview("--max-findings", "1", output=self.folder / "limited.json")
        self.assertEqual(status, 0, err)
        shown = json.loads(out)
        self.assertEqual([(row["rule"], row["status"]) for row in shown["findings"]],
                         [("CRAB-CTR-001", "not_submitted"), ("CRAB-PY-001", "to_submit")])
        self.assertEqual(shown["over_limit"], [])
        (self.root / "Dockerfile").write_text("FROM scratch\nUSER root\n", encoding="utf-8")
        status, out, err = self.preview("--max-findings", "1", output=self.folder / "capped.json")
        self.assertEqual(status, 0, err)
        self.assertEqual(json.loads(out)["over_limit"], [self.py["fingerprint"]])

    def test_payload_excludes_owners_reviewers_repository_revision_and_fingerprint(self):
        write_git_dir(self.root)
        report = copy.deepcopy(self.report)
        report.update(target="synthetic-target-name", repository="https://example.invalid/synthetic-repository",
                      branch="synthetic-branch-name")
        for hit in report["findings"]:
            hit.update(ownership={"owners": ["@synthetic-owner-team"], "source": "codeowners"},
                       exception={"reviewer": "synthetic-reviewer", "reason": "synthetic exception reason"},
                       inputs=["synthetic-input-name"], suppressed=False)
        prepared = self.prepared(report)
        self.assertEqual(len(prepared.submitted), 2)
        hidden = ["synthetic-target-name", "synthetic-repository", "synthetic-branch-name", "synthetic-owner-team",
                  "synthetic-reviewer", "synthetic exception reason", "synthetic-input-name", SHA, SHA[:12],
                  *(hit["fingerprint"] for hit in report["findings"])]
        for item in prepared.submitted:
            text = self.sent(item)
            for value in hidden:
                self.assertNotIn(value, text)
            view = item["request"]["evidence"]["finding"]
            self.assertLessEqual(set(view), set(prompt.FIELDS))
            self.assertFalse(set(view) & set(prompt.NEVER_SENT))
        py = prepared.submitted[1]
        user = prompt.envelope(py["request"]["evidence"], "ab" * 16)
        begin, end = user.index("<<<CRAB-EVIDENCE-" + "ab" * 16 + ">>>"), user.index("<<<END-CRAB-EVIDENCE-")
        self.assertTrue(begin < user.index(CANARY) < end)  # untrusted text only inside the delimiters
        self.assertNotIn(CANARY, prompt.system(py["request"]["rule_reference"]))
        self.assertNotEqual(prompt.envelope(py["request"]["evidence"]), prompt.envelope(py["request"]["evidence"]))
        with self.assertRaisesRegex(ValueError, "^nonce collision$"):
            prompt.envelope(py["request"]["evidence"], "open_insecure_channel")
        # The report message is value-redacted; packaged rule text stays outside the envelope.
        leaky = dict(self.py, message="Rotate " + TOKEN, producer="opengrep", rule="crab-python-request-sql")
        self.assertNotIn(TOKEN, json.dumps(prompt.finding_view(leaky)))
        request = prompt.build_request(prompt.finding_view(leaky), ruletext.rule_reference("opengrep", leaky["rule"]), [])
        self.assertIn(request["rule_reference"], prompt.system(request["rule_reference"]))
        self.assertNotIn(request["rule_reference"], prompt.envelope(request["evidence"]))

    def test_payload_digest_changes_with_provider_model_fields_or_excerpts(self):
        write_git_dir(self.root)
        provider = self.provider()
        first = self.prepared(provider=provider)
        self.assertEqual(self.prepared(provider=self.provider()).payload_sha256, first.payload_sha256)

        class Remote(providers.ReplayProvider):
            kind, billing = "remote", "metered"

            def origin(self):
                return "https://models.example.invalid"
        remote = Remote(provider.model, provider.responses)
        changes = {
            "model": self.prepared(provider=self.provider(model="synthetic-2")),
            "provider": self.prepared(provider=remote),
            "selection": self.prepared(provider=provider, fingerprints=[self.py["fingerprint"]]),
        }
        with mock.patch.object(prompt, "FIELDS", prompt.FIELDS[:-1]):
            changes["fields"] = self.prepared(provider=provider)
        with mock.patch.object(prompt, "INSTRUCTIONS", prompt.INSTRUCTIONS + " Synthetic."):
            changes["instructions"] = self.prepared(provider=provider)
        net = self.root / "app/net.py"
        net.write_text(net.read_text(encoding="utf-8").replace("import ssl", "import ssl  # context"), encoding="utf-8")
        changes["excerpts"] = self.prepared(provider=provider)
        self.assertEqual(changes["excerpts"].submitted[1]["evidence"], first.submitted[1]["evidence"])
        for name, changed in changes.items():
            with self.subTest(change=name):
                self.assertNotEqual(changed.payload_sha256, first.payload_sha256)
        self.assertEqual(first.provider, {"name": "replay", "kind": "replay", "origin": None, "model": "synthetic",
                                          "billing": "none"})

    def test_preview_file_is_new_0600_and_stdout_has_no_source(self):
        write_git_dir(self.root)
        # ast.parse warns about invalid escapes with the source text; nothing of it may reach stderr.
        net = self.root / "app/net.py"
        net.write_text(net.read_text(encoding="utf-8") + 'PATTERN = "\\d+ fragment"\n', encoding="utf-8")
        output = self.folder / "preview.json"
        result = cli("analysis", "preview", self.report_path, "--source", self.root, "--provider-config",
                     write_provider(self.folder), "--output", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        for stream in (result.stdout, result.stderr):
            self.assertNotIn("SyntaxWarning", stream)
            self.assertNotIn("fragment", stream)
            self.assertNotIn("SYNTHETIC_CANARY", stream)
            self.assertNotIn("_create_unverified_context", stream)
            self.assertNotIn("open_insecure_channel", stream)
        self.assertEqual(result.stderr, "crab-risk-scan analysis preview: 2 findings to submit, 0 not submitted; "
                                        "nothing was sent\n")
        shown = json.loads(result.stdout)
        payload = json.loads(output.read_bytes())
        self.assertEqual(shown["payload_sha256"], payload["payload_sha256"])
        self.assertEqual(shown["revision_check"], "checkout_match")
        self.assertEqual(shown["fields"], list(prompt.FIELDS))
        self.assertEqual([(row["rule"], row["status"], row["source_check"]) for row in shown["findings"]],
                         [("CRAB-CTR-001", "to_submit", "fingerprint_verified"),
                          ("CRAB-PY-001", "to_submit", "fingerprint_verified")])
        self.assertIn("app/net.py:6-6 finding fingerprint redactions=0", shown["findings"][1]["excerpts"])
        self.assertIn("app/main.py:1-5 caller revision redactions=0", shown["findings"][1]["excerpts"])
        self.assertIn(CANARY, output.read_text(encoding="utf-8"))  # the preview holds redacted source
        if os.name == "posix":
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        before = output.read_bytes()
        again = cli("analysis", "preview", self.report_path, "--source", self.root, "--provider-config",
                    self.folder / "provider.json", "--output", output)
        self.assertEqual((again.returncode, again.stdout), (2, ""))
        self.assertIn("output exists", again.stderr)
        self.assertEqual(output.read_bytes(), before)

    def test_preview_refusals_exit_2_without_output(self):
        write_git_dir(self.root)
        fake = self.folder / "fake.json"
        fake.write_text(json.dumps({"schema_version": 3, "findings": []}), encoding="utf-8")
        cases = {
            "inside": ([], {"output": self.root / "preview.json"}, "outside --source"),
            "network": ([], {"report": "//server/share/report.json"}, "expected local"),
            "schema": ([], {"report": fake}, "invalid schema-3 report"),
            "unreadable": ([], {"report": self.folder / "absent.json"}, "invalid or unreadable"),
            "unknown finding": (["--finding", "0" * 64], {}, "unknown finding"),
            "conflict": (["--revision", OTHER_SHA], {}, "conflicting revisions"),
        }
        for name, (args, kwargs, message) in cases.items():
            with self.subTest(case=name):
                status, out, err = self.preview(*args, **kwargs)
                self.assertEqual((status, out), (2, ""))
                self.assertIn(message, err)
                self.assertNotIn(CANARY, err)
                self.assertFalse((self.folder / "preview.json").exists() or (self.root / "preview.json").exists())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            crab_main.main(["analysis", "preview", str(self.report_path), "--source", str(self.root),
                            "--provider-config", "x", "--output", "y", "--max-findings", "0"])
        status, out, err = self.preview("--revision", SHA[:10], "--severity", "critical,medium", "--max-findings", "1",
                                        output=self.folder / "narrow.json")
        self.assertEqual(status, 0, err)
        shown = json.loads(out)
        self.assertEqual(shown["selection"], {"total": 2, "selected": 1, "include_suppressed": False,
                                              "max_findings": 1, "severities": ["critical", "medium"]})
        self.assertEqual([(row["rule"], row["status"]) for row in shown["findings"]], [("CRAB-CTR-001", "to_submit")])

    def test_provider_config_inside_source_and_unknown_keys_refused(self):
        responses = {self.py["fingerprint"]: '{"verdict": "inconclusive"}',
                     self.docker["fingerprint"]: {"error": "timeout", "fatal": True},
                     "a" * 64: {"incomplete": "{"}}
        replay = self.provider(responses)
        self.assertEqual(replay.describe()["kind"], "replay")
        request = providers.ProviderRequest("system", "user", 30, 65536, finding=self.py["fingerprint"])
        self.assertEqual(replay.complete(request), providers.ProviderResult('{"verdict": "inconclusive"}'))
        self.assertTrue(replay.complete(providers.ProviderRequest("s", "u", 30, 1, finding="a" * 64)).incomplete)
        with self.assertRaises(providers.ProviderError) as failure:
            replay.complete(providers.ProviderRequest("s", "u", 30, 1, finding=self.docker["fingerprint"]))
        self.assertEqual((failure.exception.token, failure.exception.fatal), ("timeout", True))
        with self.assertRaises(providers.ProviderError) as failure:
            replay.complete(providers.ProviderRequest("s", "u", 30, 1, finding="b" * 64))
        self.assertEqual((failure.exception.token, failure.exception.fatal), ("no_response", False))
        self.assertEqual(providers.ProviderError("Bad Token\n").token, "error")

        inside = write_provider(self.root)
        outside = self.folder / "outside"
        outside.mkdir()
        refused = {
            "inside": (inside, "outside the checkout"),
            "network": ("//server/share/provider.json", "local file"),
            "missing": (outside / "absent.json", "cannot read"),
        }
        for name, doc in {
            "unknown key": ({"api_key": "x"}, "unknown provider configuration key"),
            "unknown provider": ({"provider": "unregistered"}, "unknown provider"),
            "version": ({"version": 2}, "unsupported"),
            "bool version": ({"version": True}, "unsupported"),
            "model": ({"model": "bad model"}, "invalid model"),
            "option": ({"options": {"responses": str(outside / "replay.json"), "url": "x"}}, "replay options"),
            "relative": ({"options": {"responses": "replay.json"}}, "absolute path"),
            "responses inside": ({"options": {"responses": str(self.root / "app/net.py")}}, "outside the checkout"),
        }.items():
            folder = self.folder / name.replace(" ", "-")
            folder.mkdir()
            refused[name] = (write_provider(folder, **doc[0]), doc[1])
        bad = self.folder / "bad-responses"
        bad.mkdir()
        refused["bad responses"] = (write_provider(bad, {"not-a-fingerprint": "x"}), "map finding fingerprints")
        for name, (path, message) in refused.items():
            with self.subTest(case=name):
                with self.assertRaisesRegex(providers.ProviderConfigError, message):
                    providers.load_config(path, self.root)
        self.assertNotIn("openai", str(providers.ProviderConfigError("unknown provider")))
        self.assertEqual(set(providers.REGISTRY), {"replay"})

    def test_missing_extra_message(self):
        output = self.folder / "preview.json"
        with mock.patch.dict(sys.modules):
            sys.modules.pop("crab_risk_scan.validation", None)
            sys.modules["jsonschema"] = None  # import raises ModuleNotFoundError(name="jsonschema")
            status, out, err = self.preview(output=output)
        self.assertEqual((status, out), (2, ""))
        self.assertEqual(err, "crab-risk-scan analysis preview: error: install the analysis extra: "
                              "crab-risk-scan[analysis]\n")
        self.assertFalse(output.exists())

    def test_normal_scan_loads_only_the_analysis_cli_and_opens_no_connection(self):
        code = ("import json, socket, sys, urllib.request\n"
                "calls = []\n"
                "def refuse(*args, **kwargs):\n"
                "    calls.append('connect')\n"
                "    raise OSError('blocked by test')\n"
                "socket.socket.connect = socket.socket.connect_ex = refuse\n"
                "socket.create_connection = refuse\n"
                "urllib.request.OpenerDirector.open = refuse\n"
                "from crab_risk_scan.__main__ import main\n"
                "codes = [main(['scan', sys.argv[1], '--engines', 'none', '--output-dir', sys.argv[2]]),\n"
                "         main(['gate', sys.argv[2] + '/report.json']),\n"
                "         main(['ci', sys.argv[1], '--engines', 'none', '--output-dir', sys.argv[3]])]\n"
                "modules = sorted(m for m in sys.modules if m.startswith('crab_risk_scan.analysis'))\n"
                "print(json.dumps({'codes': codes, 'calls': calls, 'modules': modules}))\n")
        work = self.folder / "work"
        work.mkdir()
        env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if key in os.environ}
        result = subprocess.run([sys.executable, "-I", "-c", code, str(self.root), str(self.folder / "scan"),
                                 str(self.folder / "ci")], capture_output=True, text=True, cwd=work, timeout=120, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        outcome = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(outcome, {"codes": [1, 1, 1], "calls": [],
                                   "modules": ["crab_risk_scan.analysis", "crab_risk_scan.analysis.cli"]})

    def test_analysis_modules_need_only_the_standard_library(self):
        code = ("import sys\n"
                "for name in ('jsonschema', 'referencing', 'yaml', 'fastapi', 'sqlalchemy', 'docx'):\n"
                "    sys.modules[name] = None\n"
                "import crab_risk_scan.analysis\n"
                "assert not [m for m in sys.modules if m.startswith('crab_risk_scan.analysis.')]\n"
                "from crab_risk_scan.analysis import checkout, excerpts, redact, references, ruletext, subject\n"
                "print(len(ruletext.messages()))\n")
        result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                                cwd=self.folder, timeout=60)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        pack = (ROOT / "crab_risk_scan/opengrep-v1.yml").read_text(encoding="utf-8").splitlines()
        self.assertEqual(result.stdout.strip(), str(sum(line.startswith("  - id: ") for line in pack)))


if __name__ == "__main__":
    unittest.main()

"""Release gates must reject incomplete protection and substituted public artifacts."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from deployment import distribution, release_controls, release_evidence


class ReleaseControlsTests(unittest.TestCase):
    def test_branch_named_v_star_does_not_protect_tags(self):
        env = {"protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "Team"}]}],
               "deployment_branch_policy": {"custom_branch_policies": True}}
        for policies in ([{"name": "v*", "type": "branch"}],
                         [{"name": "v*", "type": "tag"}, {"name": "*", "type": "branch"}]):
            with self.subTest(policies=policies), patch.object(release_controls, "api", side_effect=[
                env, {"total_count": len(policies), "branch_policies": policies}
            ]), self.assertRaisesRegex(ValueError, "deployment tag rule"):
                release_controls.check("example/project")

    def test_excluded_tags_do_not_count_as_restricted(self):
        env = {"protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User"}]}],
               "deployment_branch_policy": {"custom_branch_policies": True}}
        policy = {"total_count": 1, "branch_policies": [{"name": "v*", "type": "tag"}]}
        active = {"id": 1, "target": "tag", "enforcement": "active"}
        rules = {"conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": ["refs/tags/v0.*"]}},
                 "rules": [{"type": v} for v in ("creation", "deletion", "update")]}
        with patch.object(release_controls, "api", side_effect=[env, policy, env, policy, [[active]], rules]), \
                self.assertRaisesRegex(ValueError, "missing enforced v\\* tag restrictions"):
            release_controls.check("example/project")


class PublicDistributionTests(unittest.TestCase):
    def test_downloaded_bytes_must_match_even_when_index_digest_agrees(self):
        name = "crab_risk_scan-0.3.0-py3-none-any.whl"
        digest = hashlib.sha256(b"qualified bytes").hexdigest()
        entry = {"filename": name, "url": "https://files.pythonhosted.org/" + name,
                 "yanked": False, "digests": {"sha256": digest}}
        release = {"info": {"version": "0.3.0", "name": "crab-risk-scan"}, "urls": [entry]}
        responses = [io.BytesIO(json.dumps(release).encode()), io.BytesIO(b"different bytes")]
        with tempfile.TemporaryDirectory() as tmp, patch.object(distribution, "urlopen", side_effect=responses), \
                self.assertRaisesRegex(ValueError, "downloaded SHA-256 differs"):
            distribution.published("0.3.0", {name: digest}, Path(tmp), {})

    def test_partial_upload_requires_matching_existing_file(self):
        data = b"qualified wheel"
        digest = hashlib.sha256(data).hexdigest()
        hashes = {"wheel": digest, "sdist": "f" * 64}
        for existing in (digest, "0" * 64):
            entry = {"filename": "wheel", "url": "https://files.pythonhosted.org/wheel",
                     "yanked": False, "digests": {"sha256": existing}}
            release = {"info": {"version": "1", "name": distribution.PROJECT}, "urls": [entry]}
            responses = [io.BytesIO(json.dumps(release).encode()), io.BytesIO(data)]
            with tempfile.TemporaryDirectory() as tmp, patch.object(distribution, "urlopen", side_effect=responses):
                if existing == digest:
                    distribution.published("1", hashes, Path(tmp), {}, allow_partial=True)
                else:
                    with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
                        distribution.published("1", hashes, Path(tmp), {}, allow_partial=True)

    def test_published_check_waits_for_pypi_to_list_every_file(self):
        data = {"wheel": b"qualified wheel", "sdist": b"qualified sdist"}
        hashes = {name: hashlib.sha256(value).hexdigest() for name, value in data.items()}

        def release(*names):
            entries = [{"filename": name, "url": "https://files.pythonhosted.org/" + name, "yanked": False,
                        "digests": {"sha256": hashes[name]}} for name in names]
            return io.BytesIO(json.dumps({"info": {"version": "1", "name": distribution.PROJECT},
                                          "urls": entries}).encode())

        missing = HTTPError("https://pypi.org/pypi/crab-risk-scan/1/json", 404, "Not Found", {}, None)
        responses = [missing, release("wheel"), release("wheel", "sdist"),
                     io.BytesIO(data["wheel"]), io.BytesIO(data["sdist"])]
        with tempfile.TemporaryDirectory() as tmp, patch.object(distribution, "urlopen", side_effect=responses), \
                patch.object(distribution.time, "sleep") as sleep:
            urls = {}
            distribution.published("1", hashes, Path(tmp), urls, delays=(1, 2, 3))
            self.assertEqual(sorted(urls), ["sdist", "wheel"])
        self.assertEqual([call.args for call in sleep.call_args_list], [(1,), (2,)])

    def test_published_check_fails_once_the_wait_is_over(self):
        hashes = {"wheel": "0" * 64, "sdist": "1" * 64}
        for answer, reason in ((None, "PyPI has no release"), ("wheel", "PyPI release is incomplete")):
            def respond(*args, **kwargs):
                if answer is None:
                    raise HTTPError("https://pypi.org/pypi/crab-risk-scan/1/json", 404, "Not Found", {}, None)
                entry = {"filename": answer, "url": "https://files.pythonhosted.org/" + answer, "yanked": False,
                         "digests": {"sha256": hashes[answer]}}
                return io.BytesIO(json.dumps({"info": {"version": "1", "name": distribution.PROJECT},
                                              "urls": [entry]}).encode())
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(distribution, "urlopen", side_effect=respond) as fetch, \
                    patch.object(distribution.time, "sleep") as sleep, self.assertRaisesRegex(ValueError, reason):
                distribution.published("1", hashes, Path(tmp), {}, delays=(1, 1))
            self.assertEqual((fetch.call_count, sleep.call_count), (3, 2))

    def test_differing_hash_fails_without_waiting(self):
        hashes = {"wheel": "0" * 64, "sdist": "1" * 64}
        entry = {"filename": "wheel", "url": "https://files.pythonhosted.org/wheel", "yanked": False,
                 "digests": {"sha256": "2" * 64}}
        release = {"info": {"version": "1", "name": distribution.PROJECT}, "urls": [entry]}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(distribution, "urlopen", return_value=io.BytesIO(json.dumps(release).encode())), \
                patch.object(distribution.time, "sleep") as sleep, self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            distribution.published("1", hashes, Path(tmp), {}, allow_partial=True, delays=(1,))
        sleep.assert_not_called()
        # Waiting for the remaining files must not hide a listed file whose hash already differs.
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(distribution, "urlopen", return_value=io.BytesIO(json.dumps(release).encode())), \
                patch.object(distribution.time, "sleep") as sleep, self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            distribution.published("1", hashes, Path(tmp), {}, delays=(1, 1))
        sleep.assert_not_called()


REPOSITORY = "example/crab-risk-scan"
TAG = "v1.2.3"
COMMIT = "a" * 40
INDEX = {"scanner": "sha256:" + "1" * 64, "server": "sha256:" + "2" * 64}
PLATFORM = {("scanner", "X64"): "sha256:" + "3" * 64, ("scanner", "ARM64"): "sha256:" + "4" * 64,
            ("server", "X64"): "sha256:" + "5" * 64, ("server", "ARM64"): "sha256:" + "6" * 64}


class ReleaseEvidenceTests(unittest.TestCase):
    """Synthetic release inputs shaped like the records smoke.py and distribution.py write."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.wheel, self.sdist, self.manifest = release_evidence.names("1.2.3")
        self.dist = self.tmp / "dist"
        self.dist.mkdir()
        (self.dist / self.wheel).write_bytes(b"qualified wheel")
        (self.dist / self.sdist).write_bytes(b"qualified sdist")
        self.hashes = {name: hashlib.sha256((self.dist / name).read_bytes()).hexdigest() for name in (self.wheel, self.sdist)}
        self.refs = self.tmp / "refs"
        self.refs.mkdir()
        self.staged = {}
        for role, image in release_evidence.IMAGES.items():
            repo = f"ghcr.io/example/{image}"
            self.staged[role] = f"{repo}@{INDEX[role]}"
            (self.refs / f"{role}.ref").write_text(self.staged[role] + "\n")
            (self.refs / f"{role}.tags").write_text(f"{repo}:1.2.3\n{repo}:1.2\n")
        self.evidence = self.tmp / "published"
        for arch in ("X64", "ARM64"):
            self.write_evidence(arch, 1)

    def write_evidence(self, arch, attempt, **changes):
        root = self.evidence / f"published-evidence-{arch}-{attempt}"
        (root / "images").mkdir(parents=True)
        machine = release_evidence.ARCHITECTURES[arch]
        record = {"image_source": "published", "architecture": {"amd64": "x86_64", "arm64": "aarch64"}[machine],
                  "requested_images": dict(self.staged), "passed": True, "commit": COMMIT,
                  "ci_run": f"https://github.com/{REPOSITORY}/actions/runs/9/attempts/{attempt}",
                  "images": {role: {"pulled_ref": ref, "registry_digest": ref.split("@")[1],
                                    "platform_manifest_digest": PLATFORM[role, arch], "config_digest": "sha256:" + "9" * 64,
                                    "os": "linux", "architecture": machine, "version": "1.2.3"}
                             for role, ref in self.staged.items()}, "tests": {}}
        record.update(changes)
        (root / "images" / "qualification.json").write_text(json.dumps(record))
        if arch == "X64":
            (root / "dist").mkdir()
            (root / "dist" / "distribution.json").write_text(json.dumps({
                "source": "pypi", "version": "1.2.3", "result": "passed", "commit": COMMIT,
                "run_url": f"https://github.com/{REPOSITORY}/actions/runs/9/attempts/{attempt}", "sha256": self.hashes}))
        return root

    def assemble(self, output="release"):
        return release_evidence.assemble(self.dist, self.refs, self.evidence, self.tmp / output,
                                         repository=REPOSITORY, tag=TAG, commit=COMMIT, run_id="9")

    def test_valid_release_assembles_and_verifies(self):
        manifest = self.assemble()
        release = self.tmp / "release"
        self.assertEqual(sorted(p.name for p in release.iterdir()), sorted([self.wheel, self.sdist, self.manifest, "SHA256SUMS"]))
        self.assertEqual((release / "SHA256SUMS").read_text(),
                         f"{self.hashes[self.wheel]}  {self.wheel}\n{self.hashes[self.sdist]}  {self.sdist}\n")
        self.assertEqual(manifest["images"]["scanner"], {
            "repository": "ghcr.io/example/crab-risk-scan", "digest": INDEX["scanner"], "tag": "1.2.3",
            "platforms": {"linux/amd64": PLATFORM["scanner", "X64"], "linux/arm64": PLATFORM["scanner", "ARM64"]}})
        self.assertEqual(manifest["run"], f"https://github.com/{REPOSITORY}/actions/runs/9")
        release_evidence.verify(release, repository=REPOSITORY, tag=TAG, commit=COMMIT)

    def test_evidence_is_identical_across_attempts(self):
        self.assemble("first")
        for arch in ("X64", "ARM64"):
            self.write_evidence(arch, 10)
        self.assemble("second")
        for name in ("SHA256SUMS", self.manifest):
            self.assertEqual((self.tmp / "first" / name).read_bytes(), (self.tmp / "second" / name).read_bytes())

    def test_newest_attempt_of_each_architecture_decides(self):
        self.write_evidence("ARM64", 10, passed=False)
        self.write_evidence("ARM64", 9)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "did not pass qualification: ARM64"):
            self.assemble()

    def test_missing_architecture_is_rejected(self):
        shutil.rmtree(self.evidence / "published-evidence-ARM64-1")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "lacks linux/amd64 or linux/arm64"):
            self.assemble()

    def test_changed_distribution_bytes_are_rejected(self):
        (self.dist / self.wheel).write_bytes(b"changed wheel")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "PyPI files differ"):
            self.assemble()
        (self.dist / self.wheel).write_bytes(b"qualified wheel")
        self.assemble()
        release = self.tmp / "release"
        (release / self.sdist).write_bytes(b"qualified sdisT")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "SHA-256 differs from the release evidence"):
            release_evidence.verify(release, repository=REPOSITORY, tag=TAG, commit=COMMIT)

    def test_mismatched_image_digests_are_rejected(self):
        other = "sha256:" + "f" * 64
        cases = {
            "registry digest": lambda r: r["images"]["server"].update(registry_digest=other),
            "requested reference": lambda r: r["requested_images"].update(scanner="ghcr.io/example/crab-risk-scan@" + other),
            "platform": lambda r: r["images"]["scanner"].update(architecture="arm64"),
        }
        for label, change in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                path = self.evidence / "published-evidence-X64-1" / "images" / "qualification.json"
                original = path.read_text()
                record = json.loads(original)
                change(record)
                path.write_text(json.dumps(record))
                with self.assertRaisesRegex(release_evidence.EvidenceError, "staged index|other image references|another platform"):
                    release_evidence.assemble(self.dist, self.refs, self.evidence, Path(tmp) / "out",
                                              repository=REPOSITORY, tag=TAG, commit=COMMIT, run_id="9")
                path.write_text(original)
        (self.refs / "server.ref").write_text("ghcr.io/attacker/crab-risk-scan-server@" + INDEX["server"])
        with self.assertRaisesRegex(release_evidence.EvidenceError, "unexpected staged reference: server"):
            self.assemble()

    def test_incorrect_source_identity_is_rejected(self):
        self.write_evidence("ARM64", 2, commit="b" * 40)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "another commit: ARM64"):
            self.assemble()
        shutil.rmtree(self.evidence / "published-evidence-ARM64-2")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "invalid release tag"):
            release_evidence.assemble(self.dist, self.refs, self.evidence, self.tmp / "out", repository=REPOSITORY,
                                      tag="1.2.3", commit=COMMIT, run_id="9")
        self.assemble()
        release = self.tmp / "release"
        for field, value in (("repository", "fork/crab-risk-scan"), ("commit", "b" * 40), ("tag", "v1.2.4")):
            arguments = {"repository": REPOSITORY, "tag": TAG, "commit": COMMIT, field: value}
            with self.subTest(field), self.assertRaises(release_evidence.EvidenceError):
                release_evidence.verify(release, **arguments)

    def test_tampered_manifest_and_sums_are_rejected(self):
        self.assemble()
        release = self.tmp / "release"
        manifest = json.loads((release / self.manifest).read_text())
        manifest["images"]["scanner"]["digest"] = "sha256:" + "f" * 64
        manifest["images"]["scanner"]["repository"] = "ghcr.io/other/crab-risk-scan"
        (release / self.manifest).write_text(release_evidence.canonical(manifest))
        with self.assertRaisesRegex(release_evidence.EvidenceError, "invalid scanner image"):
            release_evidence.verify(release, repository=REPOSITORY, tag=TAG, commit=COMMIT)
        for sums in (f"{'0' * 64}  ../{self.wheel}\n{self.hashes[self.sdist]}  {self.sdist}\n",
                     f"{self.hashes[self.wheel]}  {self.wheel}\n"):
            with self.subTest(sums=sums[:70]):
                self.assemble(output=f"again-{len(sums)}")
                release = self.tmp / f"again-{len(sums)}"
                (release / "SHA256SUMS").write_text(sums)
                with self.assertRaisesRegex(release_evidence.EvidenceError, "SHA256SUMS"):
                    release_evidence.verify(release, repository=REPOSITORY, tag=TAG, commit=COMMIT)

    def test_public_assets_must_match_the_attested_files(self):
        self.assemble()
        self.assemble("public")
        release, public = self.tmp / "release", self.tmp / "public"
        release_evidence.verify(public, repository=REPOSITORY, tag=TAG, commit=COMMIT, same_as=release)
        # A self-consistent replacement set passes the internal checks but not the comparison.
        (self.dist / self.wheel).write_bytes(b"replaced wheel")
        hashes = dict(self.hashes, **{self.wheel: hashlib.sha256(b"replaced wheel").hexdigest()})
        (public / self.wheel).write_bytes(b"replaced wheel")
        (public / "SHA256SUMS").write_text(release_evidence.sums_text(hashes))
        manifest = json.loads((public / self.manifest).read_text())
        manifest["distributions"][self.wheel]["sha256"] = hashes[self.wheel]
        (public / self.manifest).write_text(release_evidence.canonical(manifest))
        release_evidence.verify(public, repository=REPOSITORY, tag=TAG, commit=COMMIT)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "differs from the attested file"):
            release_evidence.verify(public, repository=REPOSITORY, tag=TAG, commit=COMMIT, same_as=release)

    def test_hostile_json_fails_with_a_fixed_reason(self):
        for text in ("[" * 100000, "1" * 5000, '[{"verificationResult": {"signature": [1], "statement": {}}}]'):
            path = self.tmp / "result.json"
            path.write_text(text)
            with self.subTest(text=text[:20]), self.assertRaises(release_evidence.EvidenceError):
                release_evidence.check_attestation(path, repository=REPOSITORY, tag=TAG, commit=COMMIT, sha256="e" * 64)

    def test_diagnostics_do_not_echo_file_contents(self):
        self.assemble()
        release = self.tmp / "release"
        (release / "SHA256SUMS").write_text("secret-token-value  crab\n")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as exit:
            release_evidence.main(["verify", str(release), "--repository", REPOSITORY, "--tag", TAG, "--commit", COMMIT])
        self.assertEqual(exit.exception.code, 1)
        self.assertIn("SHA256SUMS is malformed", stderr.getvalue())
        self.assertNotIn("secret-token-value", stderr.getvalue())


def attestation(sha256, **certificate):
    workflow = f"https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/tags/{TAG}"
    fields = {"certificateIssuer": "CN=sigstore-intermediate,O=sigstore.dev", "subjectAlternativeName": workflow,
              "issuer": "https://token.actions.githubusercontent.com", "githubWorkflowTrigger": "push",
              "sourceRepositoryURI": f"https://github.com/{REPOSITORY}", "sourceRepositoryDigest": COMMIT,
              "sourceRepositoryRef": f"refs/tags/{TAG}", "buildSignerURI": workflow, "buildSignerDigest": COMMIT,
              "runnerEnvironment": "github-hosted"}
    fields.update(certificate)
    return [{"attestation": {"bundle": {}}, "verificationResult": {
        "mediaType": "application/vnd.dev.sigstore.verificationresult+json;version=0.1",
        "signature": {"certificate": fields},
        "statement": {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
                      "subject": [{"name": "file", "digest": {"sha256": sha256}}], "predicate": {}}}}]


class AttestationIdentityTests(unittest.TestCase):
    def check(self, result, sha256="e" * 64):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps(result))
            return release_evidence.check_attestation(path, repository=REPOSITORY, tag=TAG, commit=COMMIT, sha256=sha256)

    def test_matching_certificate_and_subject_pass(self):
        self.assertEqual(self.check(attestation("e" * 64)), 1)

    def test_other_source_or_workflow_is_rejected(self):
        other = f"https://github.com/{REPOSITORY}/.github/workflows/other.yml@refs/tags/{TAG}"
        for field, value in (("sourceRepositoryDigest", "b" * 40), ("sourceRepositoryRef", "refs/heads/main"),
                             ("sourceRepositoryURI", "https://github.com/fork/crab-risk-scan"),
                             ("buildSignerURI", other), ("runnerEnvironment", "self-hosted"),
                             ("githubWorkflowTrigger", "workflow_dispatch")):
            with self.subTest(field), self.assertRaisesRegex(release_evidence.EvidenceError, f"another {field}"):
                self.check(attestation("e" * 64, **{field: value}))

    def test_other_subject_or_empty_result_is_rejected(self):
        with self.assertRaisesRegex(release_evidence.EvidenceError, "does not cover the subject digest"):
            self.check(attestation("d" * 64))
        with self.assertRaisesRegex(release_evidence.EvidenceError, "no verified attestation"):
            self.check([])
        # One matching attestation does not excuse another with a different source.
        mixed = attestation("e" * 64) + attestation("e" * 64, sourceRepositoryDigest="b" * 40)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "another sourceRepositoryDigest"):
            self.check(mixed)


class ReleaseUploadTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("SHA256SUMS", "wheel"):
            (self.dir / name).write_bytes(name.encode())
        self.digest = {name: "sha256:" + hashlib.sha256(name.encode()).hexdigest() for name in ("SHA256SUMS", "wheel")}

    def test_identical_assets_are_kept_and_missing_ones_uploaded(self):
        assets = [{"id": 1, "name": "wheel", "state": "uploaded", "digest": self.digest["wheel"]}]
        self.assertEqual(release_evidence.plan_uploads(assets, self.dir, draft=False), [("upload", "SHA256SUMS")])

    def test_differing_or_unexpected_assets_are_never_replaced(self):
        for assets, reason in (([{"id": 1, "name": "wheel", "state": "uploaded", "digest": "sha256:" + "0" * 64}], "never replaced"),
                               ([{"id": 1, "name": "wheel", "state": "uploaded", "digest": None}], "never replaced"),
                               ([{"id": 2, "name": "notes.txt", "state": "uploaded", "digest": None}], "unexpected asset")):
            for draft in (True, False):
                with self.subTest(reason=reason, draft=draft), self.assertRaisesRegex(release_evidence.EvidenceError, reason):
                    release_evidence.plan_uploads(assets, self.dir, draft=draft)

    def test_incomplete_asset_is_replaced_only_in_a_draft(self):
        assets = [{"id": 7, "name": "wheel", "state": "starter", "digest": None}]
        self.assertEqual(release_evidence.plan_uploads(assets, self.dir, draft=True),
                         [("delete", "7"), ("upload", "wheel"), ("upload", "SHA256SUMS")])
        with self.assertRaisesRegex(release_evidence.EvidenceError, "published release has an incomplete asset"):
            release_evidence.plan_uploads(assets, self.dir, draft=False)

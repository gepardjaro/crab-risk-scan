"""Release gates must reject incomplete protection and substituted public artifacts."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from deployment import distribution, release_controls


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

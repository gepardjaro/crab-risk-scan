"""Release gates must reject incomplete protection and substituted public artifacts."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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

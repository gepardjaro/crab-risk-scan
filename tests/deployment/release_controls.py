"""Read the GitHub release controls before requesting either publishing environment."""
import argparse
import json
import subprocess


REQUIRED = {"creation", "update", "deletion"}


def api(path, *options):
    return json.loads(subprocess.check_output(["gh", "api", path, *options], text=True))


def check(repository):
    root = f"repos/{repository}"
    for name in ("pypi", "release"):
        path = f"{root}/environments/{name}"
        env = api(path)
        if not any(r["type"] == "required_reviewers" and r.get("reviewers")
                   for r in env.get("protection_rules", [])):
            raise ValueError(f"{name}: at least one required reviewer is needed")
        if not (env.get("deployment_branch_policy") or {}).get("custom_branch_policies"):
            raise ValueError(f"{name}: unrestricted environment")
        policy = api(f"{path}/deployment-branch-policies")
        if policy["total_count"] != 1 or [(p["type"], p["name"]) for p in policy["branch_policies"]] != [("tag", "v*")]:
            raise ValueError(f"{name}: allow only the v* deployment tag rule")

    covered = set()
    pages = api(f"{root}/rulesets?targets=tag&includes_parents=true", "--paginate", "--slurp")
    for page in pages:
        for entry in page:
            if entry["target"] != "tag" or entry["enforcement"] != "active":
                continue
            ruleset = api(f"{root}/rulesets/{entry['id']}?includes_parents=true")
            refs = ruleset["conditions"]["ref_name"]
            if not refs["exclude"] and {"refs/tags/v*", "~ALL"}.intersection(refs["include"]):
                covered.update(rule["type"] for rule in ruleset["rules"])
    if REQUIRED - covered:
        raise ValueError("missing enforced v* tag restrictions: " + ", ".join(sorted(REQUIRED - covered)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="GitHub owner/repository")
    try:
        check(parser.parse_args().repository)
    except (ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"release control check failed: {exc}\n")
    print("Release environment reviewers, deployment tags and tag rules verified. Confirm bypass actors and the PyPI publisher as maintainer.")

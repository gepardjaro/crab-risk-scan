"""Exercise the installed scanner from a trusted workdir in a network-isolated Linux environment."""
import argparse
import json
import subprocess
from importlib.resources import files
from pathlib import Path
from socket import if_nameindex
from urllib.parse import quote


FIXTURES = Path(__file__).resolve().with_name("milestone")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sarif_locations(result):
    for location in result["locations"]:
        physical = location["physicalLocation"]
        yield (result["properties"]["kind"], physical["artifactLocation"]["uri"], physical["region"]["startLine"])


def verify(outputs, code, mode, version, expected, positive):
    report = read_json(outputs / "report.json")
    engine = expected["engine"]
    require(report["errors"] == [], report["errors"])
    imports = [(i["producer"], i["origin"], i["status"], i["producer_version"]) for i in report["imports"]]
    require(imports == [(engine, "engine", "complete", version)], f"engine evidence: {imports}")
    policy_exit = 0 if report["policy"]["passed"] else 1
    require(code == policy_exit and (not positive or code == 1), f"exit {code}, policy {policy_exit}")
    if mode == "ci":
        run = read_json(outputs / "crab-run.json")
        require(run["scan_exit_code"] == run["exit_code"] == code, "CI run-record exit mismatch")

    sarif = read_json(outputs / "report.sarif")
    sarif_run, = sarif["runs"]
    require(sarif["version"] == "2.1.0" and sarif_run["invocations"][0]["executionSuccessful"],
            "incomplete SARIF run")
    for observation in expected["findings"]:
        rule = observation["rule"]
        hits = [f for f in report["findings"] if (f["producer"], f["rule"]) == (engine, rule)]
        results = [r for r in sarif_run["results"] if r["ruleId"] == f"{engine}/{rule}"]
        if not positive:
            require(not hits and not results, f"corrected fixture still reports {engine}/{rule}")
            continue
        require(any(observation.items() <= hit.items() for hit in hits), f"missing JSON observation {observation}")
        locations = (loc for result in results for loc in sarif_locations(result))
        location = (observation["kind"], quote(observation["path"], safe="/"), observation["line"])
        require(location in locations, f"missing SARIF location for {rule}: {location}")


def main(evidence):
    require({name for _, name in if_nameindex()} == {"lo"}, "run inside --network none")
    engines = read_json(files("crab_risk_scan").joinpath("engines.lock.json"))["engines"]
    evidence.mkdir(parents=True, exist_ok=False)
    for name in ("bandit-templates", "cloudformation", "dom-react", "kubernetes"):
        case = FIXTURES / name
        expected = read_json(case / "expected.json")
        engine = expected["engine"]
        require(expected["findings"], f"empty expectations: {case.name}")
        for variant in ("positive", "corrected"):
            target = case / variant
            for observation in expected["findings"]:
                require((target / observation["path"]).is_file(), f"missing fixture input in {target}: {observation['path']}")
            for mode in ("scan", "ci"):
                out = evidence / case.name / variant / mode
                out.mkdir(parents=True)
                args = ["crab-risk-scan", mode, str(target), "--engines", engine]
                if mode == "scan":
                    args += ["--output", str(out / "report.json"), "--output", str(out / "report.sarif")]
                else:
                    args += ["--output-dir", str(out)]
                result = subprocess.run(args, cwd=evidence, check=False)
                try:
                    verify(out, result.returncode, mode, engines[engine]["version"], expected, variant == "positive")
                except (KeyError, ValueError, OSError) as exc:
                    raise RuntimeError(f"{case.name}/{variant}/{mode}: {exc}") from exc
                print(f"PASS {case.name}/{variant}/{mode}: exit {result.returncode}, {engine} complete", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="new directory for the raw scan and CI artifacts")
    main(parser.parse_args().evidence.resolve())

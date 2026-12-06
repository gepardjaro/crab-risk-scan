"""Exercise the installed scanner from a trusted workdir in a network-isolated Linux environment."""
import argparse
import json
import subprocess
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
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
    if engine == "crab":
        require(not imports and report["files_scanned"] == 1, "template-only checkout was not evaluated")
    else:
        require(imports == [(engine, "engine", "complete", version)], f"engine evidence: {imports}")
    if "frameworks" in expected:
        rows = {r["framework"]: r for r in report["imports"][0]["frameworks"]}
        for framework, status in expected["frameworks"].items():
            require(rows[framework]["status"] == status, rows[framework])
        require(rows["helm"]["reason"] == "offline" and "findings" not in rows["helm"], rows["helm"])
        if not positive:
            require(rows["kubernetes"]["findings"] == 0, rows["kubernetes"])
    policy_exit = 0 if report["policy"]["passed"] else 1
    require(code == policy_exit and (not positive or code == 1), f"exit {code}, policy {policy_exit}")
    if mode == "ci":
        run = read_json(outputs / "crab-run.json")
        require(run["scan_exit_code"] == run["exit_code"] == code, "CI run-record exit mismatch")

    sarif = read_json(outputs / "report.sarif")
    sarif_run, = sarif["runs"]
    require(sarif["version"] == "2.1.0" and sarif_run["invocations"][0]["executionSuccessful"],
            "incomplete SARIF run")
    if positive:
        absent = set(expected.get("absent_positive", []))
        require(not any(f["rule"] in absent for f in report["findings"]), "duplicate sink-use warning")
    for observation in expected["findings"]:
        rule = observation["rule"]
        hits = [f for f in report["findings"] if (f["producer"], f["rule"]) == (engine, rule)]
        results = [r for r in sarif_run["results"] if r["ruleId"] == f"{engine}/{rule}"]
        if not positive:
            require(not hits and not results, f"corrected fixture still reports {engine}/{rule}")
            continue
        fields = {k: v for k, v in observation.items() if k != "trace"}
        matched = [f for f in hits if fields.items() <= f.items()]
        require(len(matched) == 1, f"expected one JSON observation {fields}")
        location = (observation["kind"], quote(observation["path"], safe="/"), observation["line"])
        matches = [r for r in results if location in sarif_locations(r)]
        require(len(matches) == 1, f"expected one SARIF location for {rule}: {location}")
        if "trace" in observation:
            steps = [[p["path"], p["line"]] for p in matched[0]["data_flow"]]
            require(steps == observation["trace"], f"unexpected JSON trace: {steps}")
            flow, = matches[0]["codeFlows"]
            thread, = flow["threadFlows"]
            physical = [step["location"]["physicalLocation"] for step in thread["locations"]]
            sarif_steps = [[p["artifactLocation"]["uri"], p["region"]["startLine"]] for p in physical]
            require(sarif_steps == steps, f"SARIF trace differs: {sarif_steps}")


def main(evidence):
    interfaces = Path("/proc/self/net/dev").read_text().splitlines()[2:]
    require({line.split(":")[0].strip() for line in interfaces} == {"lo"}, "run inside --network none")
    engines = read_json(files("crab_risk_scan").joinpath("engines.lock.json"))["engines"]
    evidence.mkdir(parents=True, exist_ok=False)
    # Keep deliberately unsafe examples as inert text in the checkout. Only the
    # offline scanner sees the original TSX extension, outside the source tree.
    with TemporaryDirectory() as tmp:
        browser = Path(tmp) / "positive"
        browser.mkdir()
        fixture = FIXTURES / "browser-flow/positive/view.tsx.txt"
        (browser / "view.tsx").write_bytes(fixture.read_bytes())
        run_cases(evidence, engines, browser)


def run_cases(evidence, engines, browser):
    for case in sorted(FIXTURES.iterdir()):
        expected = read_json(case / "expected.json")
        engine = expected["engine"]
        require(expected["findings"], f"empty expectations: {case.name}")
        for variant in ("positive", "corrected"):
            target = browser if (case.name, variant) == ("browser-flow", "positive") else case / variant
            for observation in expected["findings"]:
                require((target / observation["path"]).is_file(), f"missing fixture input in {target}: {observation['path']}")
            for mode in ("scan", "ci"):
                out = evidence / case.name / variant / mode
                out.mkdir(parents=True)
                args = ["crab-risk-scan", mode, str(target), "--engines", "none" if engine == "crab" else engine]
                if mode == "scan":
                    args += ["--output", str(out / "report.json"), "--output", str(out / "report.sarif")]
                else:
                    args += ["--output-dir", str(out)]
                result = subprocess.run(args, cwd=evidence, check=False)
                try:
                    verify(out, result.returncode, mode, None if engine == "crab" else engines[engine]["version"], expected, variant == "positive")
                except (KeyError, ValueError, OSError) as exc:
                    raise RuntimeError(f"{case.name}/{variant}/{mode}: {exc}") from exc
                print(f"PASS {case.name}/{variant}/{mode}: exit {result.returncode}, {engine} complete", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="new directory for the raw scan and CI artifacts")
    main(parser.parse_args().evidence.resolve())

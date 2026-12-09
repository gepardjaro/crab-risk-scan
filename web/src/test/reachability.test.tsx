import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { DependencyPaths, Finding, Reachability } from "../api/types";
import { FindingDetail } from "../components/FindingDetail";
import { MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

const finding: Finding = {
  fingerprint: "f".repeat(64),
  producer: "osv",
  producer_version: "2.2.3",
  rule_pack: null,
  module: "Shell",
  category: "sca",
  kind: "vulnerability",
  rule: "PYSEC-2099-1",
  severity: "high",
  original_severity: "HIGH",
  message: "Review the installed dependency against this advisory.",
  path: "services/api/requirements.txt",
  line: null,
  package: { ecosystem: "PyPI", name: "widgetlib", version: "1.0.0", purl: "pkg:pypi/widgetlib@1.0.0" },
  manifest: "services/api/requirements.txt",
  suppressed: false,
};

const base: Reachability = {
  status: "not_observed",
  analysis: "first_party_direct_calls",
  scope: "services/api",
  files: 12,
  metadata: { source: "synthetic-feed", as_of: "2099-01-01", advisories: ["PYSEC-2099-1"] },
  symbols: ["widgetlib.parse"],
  symbol_count: 1,
  calls: [],
  call_count: 0,
  reasons: [],
};

const app = { ref: "app", name: "app", version: null };
const parent = { ref: "parent", name: "parent", version: "2.0.0" };
const widget = { ref: "pkg:pypi/widgetlib@1.0.0", name: "widgetlib", version: "1.0.0" };

function renderDetail(reachability?: Reachability, dependencyPaths?: DependencyPaths) {
  const { client } = fakeClient(() => jsonResponse({ detail: "Not found" }, 404));
  const value: Finding = { ...finding };
  if (reachability) value.reachability = reachability;
  if (dependencyPaths) value.dependency_paths = dependencyPaths;
  renderRoute(<FindingDetail finding={value} canTriage={false} />, { path: "/", url: "/", client, user: MEMBER });
}

function section() {
  return screen.getByRole("region", { name: "Reachability" });
}

describe("finding detail reachability", () => {
  it("lists observed calls as path:line:column with the metadata source", () => {
    renderDetail({
      ...base,
      status: "observed",
      symbols: ["widgetlib.parse", "widgetlib.load"],
      symbol_count: 5,
      calls: [{ symbol: "widgetlib.parse", path: "services/api/app.py", line: 3, column: 10 }],
      call_count: 4,
      reasons: ["dynamic_code"],
    });
    expect(section()).toHaveTextContent("Observed call");
    const calls = within(section()).getByRole("list", { name: "Observed calls" });
    expect(within(calls).getByText("services/api/app.py:3:10")).toBeInTheDocument();
    expect(section()).toHaveTextContent("3 more calls not listed.");
    expect(section()).toHaveTextContent("synthetic-feed as of 2099-01-01");
    expect(section()).toHaveTextContent("PYSEC-2099-1");
    expect(section()).toHaveTextContent("+3 more");
    expect(section()).toHaveTextContent("Other analysis limits in scope");
    expect(section()).toHaveTextContent("Code is executed dynamically (exec, eval or compile).");
  });

  it("states the limits of no observed call and shows the scope", () => {
    renderDetail(base);
    expect(section()).toHaveTextContent("No observed direct call from application code in the analyzed scope");
    expect(section()).toHaveTextContent("Calls made by other dependencies are not analyzed.");
    expect(section()).toHaveTextContent("services/api");
    expect(section()).toHaveTextContent("12 Python files");
    expect(within(section()).queryByRole("list", { name: "Observed calls" })).not.toBeInTheDocument();
    expect(within(section()).queryByRole("list", { name: "Reachability reasons" })).not.toBeInTheDocument();
  });

  it("maps unknown reasons to sentences and keeps unrecognized tokens as plain text", () => {
    renderDetail({ ...base, status: "unknown", metadata: null, symbols: [], symbol_count: 0, reasons: ["dynamic_import", "<b>future_reason</b>"] });
    expect(section()).toHaveTextContent("Unknown");
    const reasons = within(section()).getByRole("list", { name: "Reachability reasons" });
    expect(reasons).toHaveTextContent("Modules are imported dynamically.");
    expect(within(reasons).getByText("<b>future_reason</b>")).toBeInTheDocument();
    expect(section().querySelector("b")).toBeNull();
    expect(section()).not.toHaveTextContent("Other analysis limits in scope");
    expect(section()).not.toHaveTextContent("Symbol metadata");
  });

  it("renders without dependency paths and without their caveat", () => {
    renderDetail(base);
    expect(section()).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Dependency paths" })).not.toBeInTheDocument();
    expect(screen.queryByText(/not a call path/)).not.toBeInTheDocument();
    expect(section()).not.toHaveTextContent("This package is transitive");
  });

  it("renders both sections and notes a transitive package", () => {
    renderDetail(base, { status: "available", paths: [[app, parent, widget]] });
    expect(screen.getByRole("region", { name: "Dependency paths" })).toHaveTextContent("not a call path");
    expect(section()).toHaveTextContent("This package is transitive; it is normally reached through other dependencies.");
  });

  it("does not call a direct dependency transitive", () => {
    renderDetail(base, { status: "available", paths: [[app, widget], [app, parent, widget]] });
    expect(section()).not.toHaveTextContent("This package is transitive");
  });

  it("renders no section for reports without either field", () => {
    renderDetail();
    expect(screen.queryByRole("region", { name: "Reachability" })).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Dependency paths" })).not.toBeInTheDocument();
  });
});

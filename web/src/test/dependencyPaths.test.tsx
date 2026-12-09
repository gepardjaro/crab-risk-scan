import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { DependencyPaths, Finding } from "../api/types";
import { FindingDetail } from "../components/FindingDetail";
import { MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

const finding: Finding = {
  fingerprint: "e".repeat(64),
  producer: "osv",
  producer_version: "2.2.3",
  rule_pack: null,
  module: "Shell",
  category: "sca",
  kind: "vulnerability",
  rule: "GHSA-test",
  severity: "high",
  original_severity: "HIGH",
  message: "Review the installed dependency against this advisory.",
  path: "package-lock.json",
  line: null,
  package: { ecosystem: "npm", name: "widget", version: "1.0.0", purl: "pkg:npm/widget@1.0.0" },
  manifest: "package-lock.json",
  suppressed: false,
};

const app = { ref: "app-ref", name: "app", version: null };
const widget = { ref: "pkg:npm/widget@1.0.0", name: "widget", version: "1.0.0" };

function renderDetail(dependencyPaths?: DependencyPaths) {
  const { client } = fakeClient(() => jsonResponse({ detail: "Not found" }, 404));
  const value: Finding = dependencyPaths ? { ...finding, dependency_paths: dependencyPaths } : finding;
  renderRoute(<FindingDetail finding={value} canTriage={false} />, { path: "/", url: "/", client, user: MEMBER });
}

function section() {
  return screen.getByRole("region", { name: "Dependency paths" });
}

describe("finding detail dependency paths", () => {
  it("lists ordered paths with arrows and keeps each reference as a title", () => {
    renderDetail({
      status: "available",
      paths: [
        [app, widget],
        [app, { ref: "parent", name: "parent", version: "5.0.0" }, widget],
      ],
    });
    const items = within(section()).getAllByRole("listitem");
    const [first, second] = items as [HTMLElement, HTMLElement];
    expect(items.map((item) => item.textContent)).toEqual(["app → widget@1.0.0", "app → parent@5.0.0 → widget@1.0.0"]);
    expect(within(second).getByText("parent@5.0.0")).toHaveAttribute("title", "parent");
    expect(within(first).getByText("app")).toHaveAttribute("title", "app-ref");
    expect(within(section()).getByRole("list", { name: "Dependency paths" })).toBeInTheDocument();
    expect(section()).toHaveTextContent("Installed components only; not a call path or a verified parent upgrade.");
  });

  it("says when limits stopped the search", () => {
    renderDetail({ status: "truncated", paths: [[app, widget]] });
    expect(section()).toHaveTextContent("More paths may exist; limits stopped the search");
    expect(within(section()).getAllByRole("listitem")).toHaveLength(1);
  });

  it("explains a missing graph without a list", () => {
    renderDetail({ status: "not_supplied", paths: [] });
    expect(section()).toHaveTextContent("No dependency graph was supplied for this manifest");
    expect(within(section()).queryByRole("list")).not.toBeInTheDocument();
  });

  it("shows an unknown status token as plain text", () => {
    renderDetail({ status: "<b>future_status</b>", paths: [] });
    expect(within(section()).getByText("<b>future_status</b>")).toBeInTheDocument();
    expect(section().querySelector("b")).toBeNull();
  });

  it("renders no section for older reports without the field", () => {
    renderDetail();
    expect(screen.queryByRole("region", { name: "Dependency paths" })).not.toBeInTheDocument();
    expect(screen.getByText("Manifest").closest("div")).toHaveTextContent("package-lock.json");
  });
});

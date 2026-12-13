import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { EMPTY_FILTERS } from "../api/types";
import { filtersFromParams, filtersToParams } from "../lib/filters";
import Findings, { FindingFiltersForm } from "../pages/Findings";
import { MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

describe("finding filter state", () => {
  it("round-trips through URL parameters and drops unknown values", () => {
    const filters = filtersFromParams(new URLSearchParams("severity=high&category=bogus&status=open&kind=review&new=true&q=app.py&producer=bandit"));
    expect(filters).toEqual({ ...EMPTY_FILTERS, severity: "high", status: "open", producer: "bandit", kind: "review", new: "true", q: "app.py" });
    expect(filtersToParams(filters, 2).toString()).toBe("severity=high&status=open&producer=bandit&kind=review&new=true&q=app.py&page=2");
    expect(filtersToParams(EMPTY_FILTERS).toString()).toBe("");
  });

  it("round-trips the ownership filters and drops an unknown ownership state", () => {
    const filters = filtersFromParams(new URLSearchParams("ownership=shared&owner=none&service=payments"));
    expect(filters).toEqual({ ...EMPTY_FILTERS, service: "payments", owner: "none", ownership: "shared" });
    expect(filtersToParams(filters).toString()).toBe("service=payments&owner=none&ownership=shared");
    expect(filtersFromParams(new URLSearchParams("ownership=everyone&owner=%40org%2Fteam")).ownership).toBe("");
    expect(filtersFromParams(new URLSearchParams("owner=%40org%2Fteam")).owner).toBe("@org/team");
  });

  it("offers service and owner facets with an Unowned choice only when the scan has ownership", () => {
    const onChange = vi.fn();
    const { rerender } = render(<FindingFiltersForm filters={EMPTY_FILTERS} producers={[]} onChange={onChange} />);
    expect(screen.queryByLabelText("Owner")).not.toBeInTheDocument();
    rerender(<FindingFiltersForm filters={EMPTY_FILTERS} producers={[]} ownership={{ services: ["billing", "payments"], owners: ["@org/pay"] }} onChange={onChange} />);
    expect(screen.getAllByRole("option", { name: "payments" })).toHaveLength(1);
    fireEvent.change(screen.getByLabelText("Owner"), { target: { value: "none" } });
    expect(onChange).toHaveBeenLastCalledWith({ ...EMPTY_FILTERS, owner: "none" });
    fireEvent.change(screen.getByLabelText("Service"), { target: { value: "billing" } });
    expect(onChange).toHaveBeenLastCalledWith({ ...EMPTY_FILTERS, service: "billing" });
    fireEvent.change(screen.getByLabelText("Ownership"), { target: { value: "unmatched" } });
    expect(onChange).toHaveBeenLastCalledWith({ ...EMPTY_FILTERS, ownership: "unmatched" });
  });

  it("applies selects immediately and text on submit", async () => {
    const onChange = vi.fn();
    render(<FindingFiltersForm filters={EMPTY_FILTERS} producers={["bandit", "gitleaks"]} onChange={onChange} />);
    fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "critical" } });
    expect(onChange).toHaveBeenLastCalledWith({ ...EMPTY_FILTERS, severity: "critical" });
    fireEvent.change(screen.getByLabelText("Producer"), { target: { value: "gitleaks" } });
    expect(onChange).toHaveBeenLastCalledWith({ ...EMPTY_FILTERS, producer: "gitleaks" });
    await userEvent.type(screen.getByLabelText("Text"), "  config/app.env ");
    expect(onChange).toHaveBeenCalledTimes(2);
    await userEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(onChange).toHaveBeenLastCalledWith({ ...EMPTY_FILTERS, q: "config/app.env" });
  });

  it("requests findings with the filters from the URL and refetches on change", async () => {
    const { client, fetchSpy } = fakeClient((url) => {
      if (url.pathname === "/api/v1/scans/7") return jsonResponse({ id: 7, project: "demo", imports: [{ input: 1, producer: "sarif" }], producers: ["gosec"] });
      if (url.pathname === "/api/v1/projects/demo") return jsonResponse({ key: "demo", name: "Demo", role: "viewer" });
      return jsonResponse({ items: [], total: 0 });
    });
    renderRoute(<Findings />, { path: "/scans/:id/findings", url: "/scans/7/findings?severity=high&q=app", client, user: MEMBER });
    const findingUrls = () =>
      fetchSpy.mock.calls.map((call) => new URL(String(call[0]), "http://localhost")).filter((url) => url.pathname === "/api/v1/scans/7/findings");
    await waitFor(() => expect(findingUrls()).toHaveLength(1));
    expect(findingUrls()[0]?.searchParams.get("severity")).toBe("high");
    expect(findingUrls()[0]?.searchParams.get("q")).toBe("app");

    fireEvent.change(screen.getByLabelText("Category"), { target: { value: "secrets" } });
    await waitFor(() => expect(findingUrls()).toHaveLength(2));
    const second = findingUrls()[1];
    expect(second?.searchParams.get("category")).toBe("secrets");
    expect(second?.searchParams.get("severity")).toBe("high");
    expect(await screen.findByText("No findings match.")).toBeInTheDocument();
  });

  it("shows the Service column and sends ownership filters when the scan has ownership", async () => {
    const { client, fetchSpy } = fakeClient((url) => {
      if (url.pathname === "/api/v1/scans/7")
        return jsonResponse({ id: 7, project: "demo", producers: [], stream_id: 3, ownership: { root_prefix: "", service_map: null, codeowners: null, services: ["payments"], owners: ["@org/pay"] } });
      if (url.pathname === "/api/v1/projects/demo") return jsonResponse({ key: "demo", name: "Demo", role: "viewer" });
      return jsonResponse({
        items: [{ fingerprint: "a".repeat(64), rule: "R1", severity: "high", category: "sast", kind: "vulnerability", producer: "semgrep", path: "pay/app.py", line: 3, suppressed: false, ownership: { service: "shared", services: ["billing", "payments"], owners: [], owner_source: null } }],
        total: 1,
      });
    });
    renderRoute(<Findings />, { path: "/scans/:id/findings", url: "/scans/7/findings?owner=none", client, user: MEMBER });
    expect(await screen.findByRole("columnheader", { name: "Service" })).toBeInTheDocument();
    expect(screen.getByText("billing, payments")).toBeInTheDocument();
    const findingUrl = fetchSpy.mock.calls.map((call) => new URL(String(call[0]), "http://localhost")).find((url) => url.pathname === "/api/v1/scans/7/findings");
    expect(findingUrl?.searchParams.get("owner")).toBe("none");
    expect(screen.getByLabelText("Owner")).toHaveValue("none");
  });
});

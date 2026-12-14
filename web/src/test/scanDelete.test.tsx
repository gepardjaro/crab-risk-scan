import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ScanDetail as Scan, User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import ScanDetail from "../pages/ScanDetail";
import { ADMIN, MAINTAINER, fakeClient, jsonResponse } from "./helpers";

const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };

const SCAN: Scan = {
  id: 5,
  project: "demo",
  revision: null,
  branch: "main",
  source: "upload",
  status: "passed",
  created_at: "2026-12-01T00:00:00Z",
  counts,
  categories: { sast: 0, secrets: 0, iac: 0, sca: 0, container: 0 },
  total: 0,
  suppressed: 0,
  new: null,
  policy: {
    passed: true,
    source: "default",
    minimum_severity: "high",
    new_only: false,
    include_review: false,
    actionable: 0,
    suppressed: 0,
    disabled_findings: 0,
    violations: [],
    expired_exceptions: [],
    stale_exceptions: [],
  },
  imports: [],
  errors: [],
  comparison: null,
  target: "demo",
  repository: null,
  tool: { name: "crab-risk-scan", version: "9.9.9" },
  has_sbom: false,
  producers: [],
  stream_id: 1,
  scanned_at: "2026-12-01T00:00:00Z",
  ownership: null,
};

function renderScan(user: User, deleteStatus = 204) {
  const { client, fetchSpy } = fakeClient((url, init) => {
    if (init.method === "DELETE") return deleteStatus === 204 ? jsonResponse(null, 204) : jsonResponse({ detail: "this action requires the admin role" }, deleteStatus);
    if (url.pathname === "/api/v1/scans/5") return jsonResponse(SCAN);
    return jsonResponse({ items: [], total: 0 });
  });
  render(
    <MemoryRouter initialEntries={["/scans/5"]}>
      <AuthProvider client={client} initialUser={user}>
        <Routes>
          <Route path="/scans/:id" element={<ScanDetail />} />
          <Route path="/projects/:key/scans" element={<p>Scan list</p>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  return () => fetchSpy.mock.calls.filter(([, init]) => init?.method === "DELETE").map(([url]) => new URL(String(url), "http://localhost").pathname);
}

describe("scan deletion", () => {
  afterEach(() => vi.restoreAllMocks());

  it("lets an administrator delete the scan after confirming, then shows the project's scans", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const deletes = renderScan(ADMIN);
    const button = await screen.findByRole("button", { name: "Delete scan" });
    expect(screen.getByText(/forgets what it learned only from scans that retention already deleted/)).toBeInTheDocument();
    await userEvent.click(button);
    expect(confirm).toHaveBeenCalledWith(
      "Delete scan #5 of demo? Its findings, report and SBOM are deleted, and the finding history of its stream is recalculated from the remaining scans.",
    );
    expect(await screen.findByText("Scan list")).toBeInTheDocument();
    expect(deletes()).toEqual(["/api/v1/scans/5"]);
  });

  it("sends nothing when the administrator cancels", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const deletes = renderScan(ADMIN);
    await userEvent.click(await screen.findByRole("button", { name: "Delete scan" }));
    expect(deletes()).toEqual([]);
    expect(screen.getByRole("heading", { name: /Scan #5/ })).toBeInTheDocument();
  });

  it("stays on the scan and shows the error when the server refuses", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderScan(ADMIN, 403);
    await userEvent.click(await screen.findByRole("button", { name: "Delete scan" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("this action requires the admin role");
    expect(screen.queryByText("Scan list")).not.toBeInTheDocument();
  });

  it("hides the control from project maintainers", async () => {
    renderScan(MAINTAINER);
    await waitFor(() => expect(screen.getByRole("heading", { name: /Scan #5/ })).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Delete scan" })).not.toBeInTheDocument();
  });
});

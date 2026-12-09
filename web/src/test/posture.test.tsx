import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { describe, expect, it, vi } from "vitest";
import type { Dashboard as DashboardData, PostureGap, Project, ProjectDashboard, ScanSummary, User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import Dashboard from "../pages/Dashboard";
import ProjectOverview from "../pages/ProjectOverview";
import Projects from "../pages/Projects";
import { ADMIN, MAINTAINER, MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

const ZERO = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
const CATEGORIES = { sast: 0, iac: 0, secrets: 0, dependency: 0, container: 0 };

function scan(id: number, critical: number, status: ScanSummary["status"] = "incomplete"): ScanSummary {
  return {
    id,
    project: "demo",
    revision: null,
    branch: null,
    source: "upload",
    status,
    created_at: `2026-12-0${id}T10:00:00Z`,
    counts: { ...ZERO, critical },
    total: critical,
    suppressed: 0,
    new: null,
    policy: { passed: false, violations: [] },
  } as unknown as ScanSummary;
}

const FULL = scan(1, 7);
const NARROW = scan(2, 0);

function projectDashboard(gap: PostureGap | null, posture: ScanSummary = FULL): ProjectDashboard {
  return {
    project: "demo",
    latest_scan: NARROW,
    posture_scan: posture,
    posture_gap: gap,
    counts: posture.counts,
    categories: CATEGORIES,
    policy: { passed: 0, failed: 0, incomplete: 1 },
    trend: [],
    top_rules: [],
    top_packages: [],
    recent_scans: [NARROW, FULL],
  } as unknown as ProjectDashboard;
}

function renderOverview(user: User, gap: PostureGap | null, canMaintain = false, putResponse?: () => Response) {
  // Once a PUT succeeded, the chosen scan is the posture scan, as the server would answer.
  let chosen = false;
  const { client, fetchSpy } = fakeClient((url, init) => {
    if (url.pathname.endsWith("/remediation")) {
      return jsonResponse({ items: [], total: 0, pending: false, unowned: 0, insufficient_history: 0 });
    }
    if (init.method === "PUT") {
      const response = putResponse ? putResponse() : jsonResponse({ key: "demo", name: "Demo" });
      chosen = response.ok;
      return response;
    }
    return jsonResponse(chosen ? projectDashboard(null, NARROW) : projectDashboard(gap));
  });
  const project: Project = { key: "demo", name: "Demo", latest_scan: NARROW, posture_scan: FULL };
  const reloadProject = vi.fn();
  const context: ProjectContext = { project, canMaintain, reloadProject };
  const view = render(
    <MemoryRouter initialEntries={["/projects/demo"]}>
      <AuthProvider client={client} initialUser={user}>
        <Routes>
          <Route element={<Outlet context={context} />}>
            <Route path="/projects/:key" element={<ProjectOverview />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  return { ...view, fetchSpy, reloadProject };
}

describe("posture scan", () => {
  it("shows the posture scan's figures on the organization dashboard and marks the newer scan", async () => {
    const data = {
      projects: 1,
      scans: 2,
      counts: FULL.counts,
      categories: CATEGORIES,
      policy: { passed: 0, failed: 0, incomplete: 1 },
      projects_summary: [{ key: "demo", name: "Demo", latest_scan: NARROW, posture_scan: FULL }],
      trend: [],
      top_rules: [],
      top_packages: [],
    } as unknown as DashboardData;
    const { client } = fakeClient(() => jsonResponse(data));
    renderRoute(<Dashboard />, { path: "/", url: "/", client, user: ADMIN });
    expect(await screen.findByText(/posture scan/)).toBeInTheDocument();
    expect(screen.getByTitle("critical")).toHaveTextContent("C7");
    expect(screen.getByRole("link", { name: "scan #2" })).toHaveAttribute("href", "/scans/2");
  });

  it("explains why the latest scan does not count, as text", async () => {
    const { container } = renderOverview(MEMBER, { reasons: ["missing_producers"], missing_producers: ["bandit", "<img src=x onerror=alert(1)>"] });
    const notice = await screen.findByRole("status");
    expect(notice).toHaveTextContent("did not evaluate bandit, <img src=x onerror=alert(1)>");
    expect(notice).toHaveTextContent("figures come from scan #1");
    expect(container.querySelector("img")).toBeNull();
    expect(screen.queryByRole("button", { name: /for figures/ })).not.toBeInTheDocument();
    expect(screen.getByTestId("severity-critical")).toHaveTextContent("7");
  });

  it("falls back to a generic reason when the gap is missing", async () => {
    renderOverview(MEMBER, null);
    expect(await screen.findByRole("status")).toHaveTextContent("did not replace the posture scan");
  });

  it("lets maintainers use the latest scan for figures", async () => {
    const { fetchSpy, reloadProject } = renderOverview(MAINTAINER, { reasons: ["branch"], missing_producers: [] }, true);
    expect(await screen.findByRole("status")).toHaveTextContent("is not on the default branch");
    await userEvent.click(screen.getByRole("button", { name: "Use scan #2 for figures" }));
    await waitFor(() => expect(fetchSpy.mock.calls.some(([, init]) => init?.method === "PUT")).toBe(true));
    const [url, init] = fetchSpy.mock.calls.find(([, init]) => init?.method === "PUT")!;
    expect(String(url)).toContain("/projects/demo/posture");
    expect(JSON.parse(String(init?.body))).toEqual({ scan_id: 2 });
    // The page reloads its figures and the project after the choice.
    await waitFor(() => expect(screen.queryByRole("status")).not.toBeInTheDocument());
    expect(screen.getByTestId("severity-critical")).toHaveTextContent("0");
    expect(reloadProject).toHaveBeenCalledTimes(1);
  });

  it("shows a refused choice and keeps the button usable", async () => {
    const { reloadProject } = renderOverview(MAINTAINER, { reasons: ["branch"], missing_producers: [] }, true, () =>
      jsonResponse({ detail: "older scans are still waiting for a posture decision; try again later" }, 409),
    );
    await userEvent.click(await screen.findByRole("button", { name: "Use scan #2 for figures" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("still waiting for a posture decision");
    expect(screen.getByRole("button", { name: "Use scan #2 for figures" })).toBeEnabled();
    expect(screen.getByRole("status")).toHaveTextContent("figures come from scan #1");
    expect(screen.getByTestId("severity-critical")).toHaveTextContent("7");
    expect(reloadProject).not.toHaveBeenCalled();
  });

  it("lists each project with its posture scan's figures and marks the newer scan", async () => {
    const { client } = fakeClient(() =>
      jsonResponse({ items: [{ key: "demo", name: "Demo", role: "viewer", latest_scan: NARROW, posture_scan: FULL }], total: 1 }),
    );
    renderRoute(<Projects />, { path: "/projects", url: "/projects", client, user: MEMBER });
    expect(await screen.findByRole("columnheader", { name: "Posture scan" })).toBeInTheDocument();
    expect(screen.getByTitle("critical")).toHaveTextContent("C7");
    expect(screen.getByText(/not counted/)).toHaveTextContent("Newer scan #2 not counted");
    expect(screen.getByRole("link", { name: "scan #2" })).toHaveAttribute("href", "/scans/2");
  });

  it("marks incomplete coverage on the posture scan, not on the newer scan", async () => {
    const posture = { ...scan(1, 7, "failed"), coverage_complete: false } as ScanSummary;
    const latest = { ...scan(2, 0, "passed"), coverage_complete: true } as ScanSummary;
    const items = [{ key: "demo", name: "Demo", role: "viewer", latest_scan: latest, posture_scan: posture }];
    const { client } = fakeClient(() => jsonResponse({ items, total: 1 }));
    renderRoute(<Projects />, { path: "/projects", url: "/projects", client, user: MEMBER });
    expect(await screen.findByText("coverage incomplete")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument();
    expect(screen.queryByText("passed")).not.toBeInTheDocument();
  });

  it("marks incomplete coverage on the dashboard's posture scan", async () => {
    const posture = { ...scan(1, 7, "failed"), coverage_complete: false } as ScanSummary;
    const data = {
      projects: 1,
      scans: 2,
      counts: posture.counts,
      categories: CATEGORIES,
      policy: { passed: 0, failed: 1, incomplete: 0 },
      projects_summary: [{ key: "demo", name: "Demo", latest_scan: NARROW, posture_scan: posture }],
      trend: [],
      top_rules: [],
      top_packages: [],
    } as unknown as DashboardData;
    const { client } = fakeClient(() => jsonResponse(data));
    renderRoute(<Dashboard />, { path: "/", url: "/", client, user: ADMIN });
    expect(await screen.findByText("coverage incomplete")).toBeInTheDocument();
  });
});

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Outlet, Route, Routes, useLocation, useParams } from "react-router";
import { describe, expect, it } from "vitest";
import type { ScanSummary } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import ScanHistory from "../pages/ScanHistory";
import { MEMBER, fakeClient, jsonResponse } from "./helpers";

function scan(id: number, created_at: string, project = "demo"): ScanSummary {
  return {
    id,
    project,
    revision: null,
    branch: "main",
    source: "upload",
    status: "passed",
    created_at,
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
    categories: { sast: 0, secrets: 0, iac: 0, sca: 0, container: 0 },
    total: 0,
    suppressed: 0,
    new: 0,
    policy: { passed: true, violations: [] },
  };
}

// Three history pages, newest first as the server sorts them; ids do not follow creation time.
const DEMO = [[scan(3, "2026-03-02T10:00:00Z")], [scan(50, "2026-01-01T10:00:00Z")], [scan(70, "2025-12-01T10:00:00Z")]];

/** Stands in for ProjectLayout: the project comes from the URL and the outlet stays mounted across projects. */
function ProjectRoute() {
  const { key = "" } = useParams();
  const context: ProjectContext = { project: { key, name: key, role: "viewer" }, canMaintain: false, reloadProject: () => undefined };
  return (
    <>
      <Link to="/projects/other/scans">Other project</Link>
      <Outlet context={context} />
    </>
  );
}

function ComparePage() {
  const { pathname, search } = useLocation();
  return <p>{pathname + search}</p>;
}

/** History page of project demo; page N of a project's history holds `history[key][N - 1]` and stands for 50 scans. */
function renderHistory(history: Record<string, ScanSummary[][]>) {
  const { client } = fakeClient((url) => {
    const pages = history[/\/projects\/([^/]+)\/scans$/.exec(url.pathname)?.[1] ?? ""] ?? [];
    return jsonResponse({ items: pages[Number(url.searchParams.get("page")) - 1] ?? [], total: pages.length * 50 });
  });
  render(
    <MemoryRouter initialEntries={["/projects/demo/scans"]}>
      <AuthProvider client={client} initialUser={MEMBER}>
        <Routes>
          <Route path="/projects/:key" element={<ProjectRoute />}>
            <Route path="scans" element={<ScanHistory />} />
          </Route>
          <Route path="/scans/:id/compare" element={<ComparePage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

/** The checkbox of a scan, once its history page has loaded. */
function box(id: number) {
  return screen.findByRole("checkbox", { name: `Select scan ${id}` });
}

async function tick(id: number) {
  await userEvent.click(await box(id));
}

/** Turn the page; pagination shows once the first page has loaded. */
async function turn(direction: "Previous" | "Next") {
  await userEvent.click(await screen.findByRole("button", { name: direction }));
}

async function compare() {
  await userEvent.click(screen.getByRole("button", { name: "Compare selected" }));
}

describe("scan history comparison", () => {
  it("compares the newer scan against an older one ticked on another page", async () => {
    renderHistory({ demo: DEMO });
    await tick(3);
    await turn("Next");
    await tick(50);
    await compare();
    expect(await screen.findByText("/scans/3/compare?base=50")).toBeInTheDocument();
  });

  it("orders by creation time, not by click order, when neither pick is on the current page", async () => {
    renderHistory({ demo: DEMO });
    await turn("Next");
    await tick(50);
    await turn("Previous");
    await tick(3);
    await turn("Next");
    await turn("Next");
    await box(70);
    await compare();
    expect(await screen.findByText("/scans/3/compare?base=50")).toBeInTheDocument();
  });

  it("takes the higher id as the head of two scans created in the same second", async () => {
    renderHistory({ demo: [[scan(10, "2026-03-02T10:00:00Z")], [scan(9, "2026-03-02T10:00:00Z")]] });
    await turn("Next");
    await tick(9);
    await turn("Previous");
    await tick(10);
    await compare();
    expect(await screen.findByText("/scans/10/compare?base=9")).toBeInTheDocument();
  });

  it("replaces the earliest pick with a third one, wherever the earliest is", async () => {
    renderHistory({ demo: DEMO });
    await turn("Next");
    await tick(50);
    await turn("Previous");
    await tick(3);
    await turn("Next");
    await turn("Next");
    await tick(70);
    expect(screen.getByText("2/2 selected: #3, #70")).toBeInTheDocument();
    // Reloaded pages tick the remaining picks and can untick them.
    await turn("Previous");
    expect(await box(50)).not.toBeChecked();
    await turn("Previous");
    expect(await box(3)).toBeChecked();
    await tick(3);
    expect(screen.getByText("1/2 selected: #70")).toBeInTheDocument();
    await tick(3);
    await compare();
    expect(await screen.findByText("/scans/3/compare?base=70")).toBeInTheDocument();
  });

  it("lists picks from other pages and clears them", async () => {
    renderHistory({ demo: DEMO });
    await tick(3);
    await turn("Next");
    await tick(50);
    await turn("Next");
    await box(70);
    // No ticked row is on this page.
    const count = screen.getByText("2/2 selected: #3, #50");
    const focused: (string | null)[] = [];
    count.addEventListener("focus", () => focused.push(count.textContent));
    await userEvent.click(screen.getByRole("button", { name: "Clear selection" }));
    expect(focused).toEqual(["0/2 selected"]);
    expect(count).toHaveFocus();
    expect(screen.getByRole("button", { name: "Compare selected" })).toBeDisabled();
    await turn("Previous");
    expect(await box(50)).not.toBeChecked();
    await turn("Previous");
    expect(await box(3)).not.toBeChecked();
  });

  it("starts another project's history on its first page with nothing selected", async () => {
    renderHistory({ demo: DEMO, other: [[scan(100, "2026-03-03T10:00:00Z", "other")]] });
    await tick(3);
    await turn("Next");
    await tick(50);
    await userEvent.click(screen.getByRole("link", { name: "Other project" }));
    expect(screen.getByText("0/2 selected")).toBeInTheDocument();
    expect(await box(100)).not.toBeChecked();
  });
});

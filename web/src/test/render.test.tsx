import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { describe, expect, it } from "vitest";
import { SeverityCards } from "../components/charts";
import { CoverageMarker, ScanTable } from "../components/scans";
import { ExternalLink } from "../components/ui";
import { safeHref } from "../lib/safe";
import type { Project, ScanDetail, ScanSummary } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import Compare from "../pages/Compare";
import Dashboard from "../pages/Dashboard";
import ProjectOverview from "../pages/ProjectOverview";
import Projects from "../pages/Projects";
import { Coverage } from "../pages/ScanDetail";
import { ADMIN, MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

describe("severity summary", () => {
  it("renders a card per severity in order with counts", () => {
    render(<SeverityCards counts={{ critical: 2, high: 5, medium: 0, low: 1, info: 0, unknown: 3 }} />);
    const cards = screen.getAllByRole("listitem");
    expect(cards.map((card) => card.textContent)).toEqual(["2critical", "5high", "0medium", "1low", "0info", "3unknown"]);
    expect(screen.getByTestId("severity-unknown")).toHaveTextContent("3");
  });

  it("shows zero for missing counts", () => {
    render(<SeverityCards counts={undefined} />);
    expect(screen.getByTestId("severity-critical")).toHaveTextContent("0");
  });
});

describe("untrusted strings", () => {
  it("allows only http and https links", () => {
    expect(safeHref("https://example.com/a")).toBe("https://example.com/a");
    expect(safeHref("javascript:alert(1)")).toBeNull();
    expect(safeHref("data:text/html,x")).toBeNull();
    expect(safeHref("/relative")).toBeNull();
    render(<ExternalLink href="javascript:alert(1)" />);
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
  });

  it("renders markup in API strings as text", async () => {
    const { client } = fakeClient(() => jsonResponse({ items: [{ key: "x", name: "<img src=x onerror=alert(1)>", repository_url: "javascript:alert(1)", latest_scan: null, role: "viewer" }], total: 1 }));
    const { container } = renderRoute(<Projects />, { path: "/projects", url: "/projects", client, user: MEMBER });
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector('a[href^="javascript"]')).toBeNull();
  });
});

describe("role-gated controls", () => {
  const projects = () => fakeClient(() => jsonResponse({ items: [], total: 0 }));

  it("shows project creation to administrators", async () => {
    renderRoute(<Projects />, { path: "/projects", url: "/projects", client: projects().client, user: ADMIN });
    expect(await screen.findByRole("button", { name: "Create project" })).toBeInTheDocument();
  });

  it("hides project creation from members", async () => {
    renderRoute(<Projects />, { path: "/projects", url: "/projects", client: projects().client, user: MEMBER });
    await waitFor(() => expect(screen.getByText(/not a member of any project/)).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Create project" })).not.toBeInTheDocument();
  });
});

describe("scan coverage", () => {
  const scan = (parser_coverage?: ScanDetail["parser_coverage"]) =>
    ({ imports: [], tool: { name: "crab-risk-scan", version: "9.9.9" }, parser_coverage }) as unknown as ScanDetail;
  const skipped = { status: "skipped", targets: 0, findings: 0, reasons: ["not_applicable"] };

  it("lists built-in parser families that skipped applicable files", () => {
    render(<Coverage scan={scan({ sql: { ...skipped, reasons: ["parser_not_installed"] }, mojo: skipped, jinja: skipped })} />);
    expect(screen.getByText("crab/sql")).toBeInTheDocument();
    expect(screen.getByText("parser_not_installed")).toBeInTheDocument();
    expect(screen.queryByText("crab/mojo")).not.toBeInTheDocument();
  });

  it("lists a Compose scope skipped for a missing parser beside the families", () => {
    const view = {
      ...scan({ sql: skipped, mojo: skipped, jinja: skipped }),
      container_coverage: {
        dockerfile: skipped,
        compose: { ...skipped, reasons: ["parser_not_installed"] },
        "image-config": { ...skipped, reasons: ["no_image_archive"] },
      },
    } as ScanDetail;
    render(<Coverage scan={view} />);
    expect(screen.getByText("crab/compose")).toBeInTheDocument();
    expect(screen.getByText("parser_not_installed")).toBeInTheDocument();
    expect(screen.queryByText("crab/dockerfile")).not.toBeInTheDocument();
    expect(screen.queryByText("crab/image-config")).not.toBeInTheDocument();
    expect(screen.queryByText("No engines or imports were recorded.")).not.toBeInTheDocument();
  });

  it("stays empty without inputs or applicable built-in families", () => {
    render(<Coverage scan={scan({ sql: skipped, mojo: skipped, jinja: skipped })} />);
    expect(screen.getByText("No engines or imports were recorded.")).toBeInTheDocument();
  });
});

describe("scan coverage marker", () => {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  const categories = { sast: 0, secrets: 0, iac: 0, sca: 0, container: 0 };
  const summary = (id: number, extra: Partial<ScanSummary> = {}): ScanSummary => ({
    id,
    project: "demo",
    revision: null,
    branch: "main",
    source: "upload",
    status: "passed",
    created_at: "2026-01-01T00:00:00Z",
    counts,
    categories,
    total: 0,
    suppressed: 0,
    new: 0,
    policy: { passed: true, violations: [] },
    ...extra,
  });
  const marker = () => screen.queryByText("coverage incomplete");
  const breakdown = { counts, categories, policy: { passed: 1, failed: 0, incomplete: 0 }, trend: [], top_rules: [], top_packages: [] };

  it("marks a passed scan whose coverage is incomplete", () => {
    render(<CoverageMarker scan={summary(1, { coverage_complete: false })} />);
    expect(marker()).toHaveClass("badge", "badge-partial");
    expect(marker()).toHaveAttribute("title", expect.stringMatching(/^Coverage incomplete/));
  });

  it.each([true, null, undefined])("shows nothing for coverage_complete %s", (value) => {
    render(<CoverageMarker scan={summary(1, { coverage_complete: value })} />);
    expect(marker()).toBeNull();
  });

  it("does not repeat the incomplete status of a scan with errors", () => {
    render(<CoverageMarker scan={summary(1, { status: "incomplete", coverage_complete: false })} />);
    expect(marker()).toBeNull();
  });

  it("marks only the affected rows of a scan table", () => {
    render(
      <MemoryRouter>
        <ScanTable scans={[summary(1, { coverage_complete: false }), summary(2, { coverage_complete: true }), summary(3)]} />
      </MemoryRouter>,
    );
    expect(screen.getAllByText("coverage incomplete")).toHaveLength(1);
    expect(marker()?.closest("tr")).toHaveTextContent("#1");
  });

  it("shows a notice on the scan detail coverage section", () => {
    const scan = { ...summary(1, { coverage_complete: false }), imports: [], errors: [], tool: { name: "crab-risk-scan", version: "9.9.9" } } as unknown as ScanDetail;
    const { rerender } = render(<Coverage scan={scan} />);
    expect(screen.getByText(/^Coverage is incomplete/)).toBeInTheDocument();
    rerender(<Coverage scan={{ ...scan, coverage_complete: true }} />);
    expect(screen.queryByText(/^Coverage is incomplete/)).not.toBeInTheDocument();
    rerender(<Coverage scan={{ ...scan, status: "incomplete" }} />);
    expect(screen.queryByText(/^Coverage is incomplete/)).not.toBeInTheDocument();
  });

  it("marks the compared scans", async () => {
    const body = { base: summary(1, { coverage_complete: true }), head: summary(2, { coverage_complete: false }), new: [], fixed: [], unverified: [], unchanged: 0 };
    const { client } = fakeClient(() => jsonResponse(body));
    renderRoute(<Compare />, { path: "/scans/:id/compare", url: "/scans/2/compare?base=1", client, user: ADMIN });
    expect(await screen.findByText("coverage incomplete")).toBeInTheDocument();
    expect(screen.getAllByText("coverage incomplete")).toHaveLength(1);
    expect(marker()?.closest(".card")).toHaveTextContent("Head");
  });

  it("marks the latest scan on the dashboard and the projects list", async () => {
    const latest = summary(1, { coverage_complete: false });
    const dashboard = fakeClient(() => jsonResponse({ ...breakdown, projects: 1, scans: 1, projects_summary: [{ key: "demo", name: "Demo", latest_scan: latest }] }));
    const { unmount } = renderRoute(<Dashboard />, { path: "/", url: "/", client: dashboard.client, user: ADMIN });
    expect(await screen.findByText("coverage incomplete")).toBeInTheDocument();
    unmount();
    const projects = fakeClient(() => jsonResponse({ items: [{ key: "demo", name: "Demo", repository_url: null, latest_scan: latest, role: "viewer" }], total: 1 }));
    renderRoute(<Projects />, { path: "/projects", url: "/projects", client: projects.client, user: MEMBER });
    expect(await screen.findByText("coverage incomplete")).toBeInTheDocument();
  });

  it("marks the latest scan on the project overview", async () => {
    const latest = summary(1, { coverage_complete: false });
    const project = { key: "demo", name: "Demo", repository_url: null, default_branch: "main", latest_scan: latest, role: "viewer" } satisfies Project;
    const { client } = fakeClient((url) => url.pathname.endsWith("/remediation")
      ? jsonResponse({ items: [], total: 0, pending: false, unowned: 0, insufficient_history: 0 })
      : jsonResponse({ ...breakdown, project: "demo", latest_scan: latest, recent_scans: [latest] }));
    render(
      <MemoryRouter initialEntries={["/projects/demo"]}>
        <AuthProvider client={client} initialUser={MEMBER}>
          <Routes>
            <Route path="/projects/:key" element={<Outlet context={{ project, reloadProject: () => undefined }} />}>
              <Route index element={<ProjectOverview />} />
            </Route>
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );
    // Facts, policy status and the recent scans table each mark the latest scan.
    await waitFor(() => expect(screen.getAllByText("coverage incomplete")).toHaveLength(3));
  });
});

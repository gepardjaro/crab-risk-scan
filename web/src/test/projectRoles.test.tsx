import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../api/client";
import type { Finding, Job, Project, User } from "../api/types";
import App from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { ADMIN, MAINTAINER, MEMBER, fakeClient, jsonResponse } from "./helpers";

type Role = NonNullable<Project["role"]>;

const NOTICE = /available to project maintainers/;

const RUNNING: Job = {
  id: 5,
  project: "demo",
  status: "running",
  source: { type: "path", path: "/srv/repos/demo" },
  options: {},
  worker: "worker-1",
  attempts: 1,
  created_at: "2026-12-01T10:00:00Z",
  started_at: "2026-12-01T10:00:05Z",
  finished_at: null,
  scan_id: null,
  error: null,
};

/** A fake API for project "demo" that answers like the server for the caller's role, which a test can
 * change between requests, as an administrator would. User 3 (MAINTAINER) may change their own role. */
function fakeServer(role: Role, jobs: Job[] = []) {
  const state = { role };
  const maintainer = () => state.role === "admin" || state.role === "maintainer";
  const forbidden = () => jsonResponse({ detail: "this action requires the maintainer role on the project" }, 403);
  const { client, fetchSpy } = fakeClient((url, init) => {
    switch (`${init.method} ${url.pathname}`) {
      case "GET /api/v1/projects/demo":
        return jsonResponse({ key: "demo", name: "Demo", repository_url: null, default_branch: "main", scan_path: "/srv/repos/demo", role: state.role });
      case "GET /api/v1/projects/demo/remediation-policy":
        return jsonResponse({ windows: { critical: 7 } });
      case "GET /api/v1/projects/demo/jobs":
        return maintainer() ? jsonResponse({ items: jobs, total: jobs.length }) : forbidden();
      case "GET /api/v1/projects/demo/schedules":
        return maintainer() ? jsonResponse({ items: [], total: 0 }) : forbidden();
      case "GET /api/v1/projects/demo/members":
        return maintainer()
          ? jsonResponse({ items: [{ user_id: 3, username: "lead", role: "maintainer" }, { user_id: 2, username: "dev", role: "viewer" }], total: 2 })
          : forbidden();
      case "PUT /api/v1/projects/demo/members/3": {
        if (!maintainer()) return forbidden();
        state.role = JSON.parse(String(init.body)).role;
        return jsonResponse({ user_id: 3, username: "lead", role: state.role });
      }
      case "GET /api/v1/tokens":
        return maintainer() ? jsonResponse({ items: [], total: 0 }) : forbidden();
      case "GET /api/v1/users":
        return state.role === "admin" ? jsonResponse({ items: [{ id: 4, username: "newcomer", role: "member", active: true }], total: 1 }) : forbidden();
      default:
        return jsonResponse({ detail: "Not Found" }, 404);
    }
  });
  /** `METHOD /path` of every request so far. */
  const requests = () => fetchSpy.mock.calls.map(([input, init]) => `${init?.method} ${new URL(String(input), "http://localhost").pathname}`);
  return { client, state, requests };
}

function renderApp(url: string, user: User, client: ApiClient) {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <AuthProvider client={client} initialUser={user}>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
}

const tabs = () => within(screen.getByRole("navigation", { name: "Project" })).getAllByRole("link").map((link) => link.textContent);
const count = (requests: string[], request: string) => requests.filter((made) => made === request).length;

describe("project pages for viewers", () => {
  it("offer the readable tabs and a read-only Settings page without members or tokens", async () => {
    const api = fakeServer("viewer");
    renderApp("/projects/demo/settings", MEMBER, api.client);
    const critical = await screen.findByLabelText("critical");
    expect(critical).toHaveValue(7);
    expect(critical).toBeDisabled();
    expect(tabs()).toEqual(["Overview", "Scans", "Exceptions", "Settings"]);
    expect(screen.getByLabelText("Name")).toBeDisabled();
    expect(screen.getByLabelText(/^Scan path/)).toBeDisabled();
    expect(screen.queryByRole("button", { name: /^Save/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Members" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Project tokens" })).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(api.requests()).toEqual(["GET /api/v1/projects/demo", "GET /api/v1/projects/demo/remediation-policy"]);
  });

  it.each(["jobs", "schedules"])("show a notice at /projects/demo/%s and request nothing for it", async (page) => {
    const api = fakeServer("viewer");
    renderApp(`/projects/demo/${page}`, MEMBER, api.client);
    expect(await screen.findByText(NOTICE)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to the project overview" })).toHaveAttribute("href", "/projects/demo");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(api.requests()).toEqual(["GET /api/v1/projects/demo"]);
  });
});

describe("project pages for maintainers", () => {
  it.each([
    ["jobs", "Jobs", "No jobs."],
    ["schedules", "Schedules", "No schedules."],
  ])("open /projects/demo/%s", async (page, heading, empty) => {
    const api = fakeServer("maintainer");
    renderApp(`/projects/demo/${page}`, MAINTAINER, api.client);
    expect(await screen.findByText(empty)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: heading })).toBeInTheDocument();
    expect(tabs()).toEqual(["Overview", "Scans", "Exceptions", "Jobs", "Schedules", "Settings"]);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it.each([
    ["an administrator", ADMIN, "admin" as const],
    ["a signed-in administrator whom the server now reports as a maintainer", ADMIN, "maintainer" as const],
    ["a maintainer", MAINTAINER, "maintainer" as const],
  ])("decide the administrator controls in Settings for %s from the project role", async (_, user, role) => {
    const api = fakeServer(role);
    renderApp("/projects/demo/settings", user, api.client);
    expect(await screen.findByRole("heading", { name: "Members" })).toBeInTheDocument();
    if (role === "admin") {
      expect(screen.getByLabelText(/^Scan path/)).toBeEnabled();
      expect(screen.getByRole("button", { name: "Delete project" })).toBeInTheDocument();
      expect(await screen.findByRole("option", { name: "newcomer" })).toBeInTheDocument();
    } else {
      expect(screen.getByLabelText(/^Scan path/)).toBeDisabled();
      expect(screen.queryByRole("button", { name: "Delete project" })).not.toBeInTheDocument();
      expect(screen.getByLabelText("User ID")).toBeInTheDocument();
      expect(api.requests()).not.toContain("GET /api/v1/users");
    }
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("the project role", () => {
  it.each([
    ["a maintainer at sign-in whom the server now reports as a viewer", MAINTAINER, "viewer" as const, false],
    ["a viewer at sign-in whom the server now reports as a maintainer", MEMBER, "maintainer" as const, true],
  ])("comes from the server for %s", async (_, user, role, maintains) => {
    const api = fakeServer(role);
    renderApp("/projects/demo/jobs", user, api.client);
    expect(await screen.findByText(maintains ? "No jobs." : NOTICE)).toBeInTheDocument();
    expect(tabs().includes("Jobs")).toBe(maintains);
    expect(api.requests().includes("GET /api/v1/projects/demo/jobs")).toBe(maintains);
  });

  it("is read again when another page of the project opens", async () => {
    const api = fakeServer("maintainer");
    renderApp("/projects/demo/settings", MAINTAINER, api.client);
    expect(await screen.findByRole("heading", { name: "Members" })).toBeInTheDocument();
    api.state.role = "viewer";
    await userEvent.click(screen.getByRole("link", { name: "Jobs" }));
    expect(await screen.findByText(NOTICE)).toBeInTheDocument();
    expect(tabs()).toEqual(["Overview", "Scans", "Exceptions", "Settings"]);
    expect(api.requests()).not.toContain("GET /api/v1/projects/demo/jobs");
    expect(count(api.requests(), "GET /api/v1/projects/demo")).toBe(2);
  });

  it("is read again, instead of the member list, after maintainers make themselves viewers", async () => {
    const api = fakeServer("maintainer");
    renderApp("/projects/demo/settings", MAINTAINER, api.client);
    await userEvent.selectOptions(await screen.findByLabelText("Role for lead"), "viewer");
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Members" })).not.toBeInTheDocument());
    expect(screen.getByLabelText("Name")).toBeDisabled();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(count(api.requests(), "PUT /api/v1/projects/demo/members/3")).toBe(1);
    expect(count(api.requests(), "GET /api/v1/projects/demo/members")).toBe(1);
    expect(count(api.requests(), "GET /api/v1/projects/demo")).toBe(2);
  });
});

describe("the jobs page", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("gives way to the notice when the server refuses the job list while it polls", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = fakeServer("maintainer", [RUNNING]);
    renderApp("/projects/demo/jobs", MAINTAINER, api.client);
    expect(await screen.findByText(/^Refreshing every few seconds/)).toBeInTheDocument();
    api.state.role = "viewer";
    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(await screen.findByText(NOTICE)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(count(api.requests(), "GET /api/v1/projects/demo")).toBe(2);
  });
});

describe("the findings triage controls", () => {
  const finding: Finding = {
    fingerprint: "f".repeat(64),
    producer: "semgrep",
    producer_version: null,
    rule_pack: null,
    module: "sast",
    category: "sast",
    kind: "vulnerability",
    rule: "python.sql-injection",
    severity: "high",
    original_severity: "high",
    message: "Query built from input",
    path: "app/db.py",
    line: 12,
    suppressed: true,
    status: "suppressed",
    exception: { status: "accepted", reason: "Synthetic example", reviewer: "lead" },
  };

  /** The findings page of scan 7 of "demo"; the project lookup is answered only by `answer`. */
  function renderFindings(user: User) {
    // Executor form: the ES2023 lib of tsconfig has no Promise.withResolvers.
    let respond: (response: Response) => void = () => undefined;
    const response = new Promise<Response>((resolve) => {
      respond = resolve;
    });
    const { client } = fakeClient((url) => {
      if (url.pathname === "/api/v1/scans/7") return jsonResponse({ id: 7, project: "demo", producers: ["semgrep"], stream_id: null, ownership: null });
      if (url.pathname === "/api/v1/scans/7/findings") return jsonResponse({ items: [finding], total: 1 });
      if (url.pathname === "/api/v1/projects/demo") return response;
      return jsonResponse({ detail: "Not Found" }, 404);
    });
    const lookups = vi.spyOn(client, "project");
    renderApp("/scans/7/findings", user, client);
    return {
      lookups,
      /** Answer the lookup with `role` and wait until the page has applied it. */
      answer: (role: Role) =>
        act(async () => {
          respond(jsonResponse({ key: "demo", name: "Demo", role }));
          await lookups.mock.results[0]?.value;
        }),
    };
  }

  it.each([
    ["a viewer at sign-in whom the server reports as a maintainer", MEMBER, "maintainer" as const, true],
    ["a maintainer at sign-in whom the server reports as a viewer", MAINTAINER, "viewer" as const, false],
  ])("follow the server's role for %s", async (_, user, role, offered) => {
    const page = renderFindings(user);
    await userEvent.click(await screen.findByRole("button", { name: finding.rule }));
    const drawer = within(screen.getByRole("dialog", { name: finding.rule }));
    await waitFor(() => expect(page.lookups).toHaveBeenCalledWith("demo"));
    expect(drawer.queryByRole("button", { name: "Save exception" })).not.toBeInTheDocument();
    expect(drawer.queryByRole("button", { name: "Remove exception" })).not.toBeInTheDocument();
    await page.answer(role);
    expect(drawer.queryByRole("button", { name: "Save exception" }) !== null).toBe(offered);
    expect(drawer.queryByRole("button", { name: "Remove exception" }) !== null).toBe(offered);
  });
});

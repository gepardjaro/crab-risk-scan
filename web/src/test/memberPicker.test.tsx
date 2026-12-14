import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { describe, expect, it } from "vitest";
import type { Project, User } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import ProjectSettings from "../pages/ProjectSettings";
import { ADMIN, MAINTAINER, fakeClient, jsonResponse } from "./helpers";

const PROJECT: Project = { key: "demo", name: "Demo", role: "maintainer" };
// Synthetic users: "lead" (id 3) is the signed-in maintainer and already a member.
const USERS = [
  { id: 3, username: "lead" },
  { id: 11, username: "alice" },
  { id: 12, username: "alina" },
  { id: 13, username: "bob" },
];

type Delay = (q: string) => Promise<void> | void;

function renderSettings(user: User, { delay }: { delay?: Delay } = {}) {
  const members = [{ user_id: 3, username: "lead", role: "maintainer" }];
  const { client, fetchSpy } = fakeClient(async (url, init) => {
    const method = init.method ?? "GET";
    if (url.pathname.endsWith("/projects/demo/candidates")) {
      const q = url.searchParams.get("q") ?? "";
      await delay?.(q);
      return jsonResponse({ items: USERS.filter((u) => u.username.startsWith(q.toLowerCase())) });
    }
    if (url.pathname.endsWith("/projects/demo/members") && method === "GET") return jsonResponse({ items: members, total: members.length });
    const put = url.pathname.match(/\/projects\/demo\/members\/(\d+)$/);
    if (put && method === "PUT") {
      const found = USERS.find((u) => String(u.id) === put[1])!;
      const role = JSON.parse(String(init.body)).role;
      members.push({ user_id: found.id, username: found.username, role });
      return jsonResponse({ user_id: found.id, username: found.username, role });
    }
    if (url.pathname.endsWith("/users")) return jsonResponse({ items: [...USERS.map((u) => ({ ...u, role: "member", active: true }))], total: USERS.length });
    if (url.pathname.endsWith("/remediation-policy")) return jsonResponse({ windows: {} });
    return jsonResponse({ items: [], total: 0 });
  });
  const context: ProjectContext = { project: { ...PROJECT, role: user.role === "admin" ? "admin" : "maintainer" }, canMaintain: true, reloadProject: () => undefined };
  render(
    <MemoryRouter initialEntries={["/projects/demo/settings"]}>
      <AuthProvider client={client} initialUser={user}>
        <Routes>
          <Route element={<Outlet context={context} />}>
            <Route path="/projects/:key/settings" element={<ProjectSettings />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  const calls = () => fetchSpy.mock.calls.map(([input, init]) => ({ url: new URL(String(input), "http://localhost"), method: init?.method ?? "GET", body: init?.body }));
  return { calls };
}

function membersSection() {
  return within(screen.getByRole("region", { name: "Members" }));
}

async function optionNames() {
  const select = membersSection().getByRole("combobox", { name: "User" });
  await waitFor(() => expect(select).toBeEnabled());
  return within(select)
    .getAllByRole("option")
    .map((option) => option.textContent);
}

describe("member picker for maintainers", () => {
  it("finds users by name through the candidates endpoint, never /users", async () => {
    const { calls } = renderSettings(MAINTAINER);
    const section = membersSection();
    expect(section.queryByLabelText("User ID")).toBeNull();

    // The empty query lists the first users at once, without the existing member.
    expect(await optionNames()).toEqual(["Select a user", "alice", "alina", "bob"]);

    await userEvent.type(section.getByRole("searchbox", { name: "Find user" }), "ali");
    await waitFor(() => expect(calls().some((c) => c.url.pathname.endsWith("/candidates") && c.url.searchParams.get("q") === "ali")).toBe(true));
    expect(await optionNames()).toEqual(["Select a user", "alice", "alina"]);

    await userEvent.selectOptions(section.getByRole("combobox", { name: "User" }), "alina");
    await userEvent.selectOptions(section.getByRole("combobox", { name: "Role" }), "maintainer");
    await userEvent.click(section.getByRole("button", { name: "Add member" }));

    await waitFor(() => expect(calls().some((c) => c.method === "PUT")).toBe(true));
    const put = calls().find((c) => c.method === "PUT")!;
    expect(put.url.pathname).toMatch(/\/projects\/demo\/members\/12$/);
    expect(JSON.parse(String(put.body))).toEqual({ role: "maintainer" });

    // The new member leaves the list and the selection is reset.
    await waitFor(() => expect(section.getByRole("cell", { name: "alina" })).toBeInTheDocument());
    expect(await optionNames()).toEqual(["Select a user", "alice"]);
    expect(section.getByRole("combobox", { name: "User" })).toHaveValue("");
    expect(calls().some((c) => c.url.pathname.endsWith("/users"))).toBe(false);
  });

  it("drops the selection when the search changes", async () => {
    renderSettings(MAINTAINER);
    const section = membersSection();
    await optionNames();
    await userEvent.selectOptions(section.getByRole("combobox", { name: "User" }), "bob");
    await userEvent.type(section.getByRole("searchbox", { name: "Find user" }), "a");
    expect(section.getByRole("combobox", { name: "User" })).toHaveValue("");
    expect(await optionNames()).toEqual(["Select a user", "alice", "alina"]);
  });

  it("shows only the results of the latest search when replies arrive out of order", async () => {
    let releaseSlow: () => void = () => undefined;
    const slow = new Promise<void>((resolve) => (releaseSlow = resolve));
    renderSettings(MAINTAINER, { delay: (q) => (q === "al" ? slow : undefined) });
    const section = membersSection();
    await optionNames();
    const search = section.getByRole("searchbox", { name: "Find user" });
    await userEvent.type(search, "al");
    // Let the debounce fire for "al", then replace it with "b" before "al" answers.
    await new Promise((resolve) => setTimeout(resolve, 300));
    await userEvent.clear(search);
    await userEvent.type(search, "b");
    expect(await optionNames()).toEqual(["Select a user", "bob"]);
    releaseSlow();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(await optionNames()).toEqual(["Select a user", "bob"]);
  });
});

describe("member picker for administrators", () => {
  it("keeps the full user list from /users", async () => {
    const { calls } = renderSettings(ADMIN);
    const section = membersSection();
    const select = section.getByRole("combobox", { name: "User" });
    await waitFor(() => expect(within(select).getByRole("option", { name: "alice" })).toBeInTheDocument());
    expect(section.queryByRole("searchbox", { name: "Find user" })).toBeNull();
    expect(calls().some((c) => c.url.pathname.endsWith("/users"))).toBe(true);
    expect(calls().some((c) => c.url.pathname.endsWith("/candidates"))).toBe(false);
  });
});

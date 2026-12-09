import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { describe, expect, it } from "vitest";
import type { Project, Schedule, ScheduleInput } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import Schedules, { changedScheduleFields } from "../pages/Schedules";
import { MAINTAINER, fakeClient, jsonResponse } from "./helpers";

const PROJECT: Project = { key: "demo", name: "Demo", scan_path: "/srv/repos/demo", role: "maintainer" };

const STORED: Schedule = {
  id: 7,
  project: "demo",
  cron: "0 3 * * *",
  source: { type: "path", path: "/srv/repos/other" },
  options: { engines: "auto", sbom: false },
  enabled: true,
  next_run_at: "2026-12-09T03:00:00Z",
  last_run_at: null,
};

function renderSchedules() {
  const { client, fetchSpy } = fakeClient(async (url, init) => {
    if (init.method === "PATCH") return jsonResponse({ ...STORED, ...JSON.parse(String(init.body)) });
    if (url.pathname.endsWith("/projects/demo/schedules")) return jsonResponse({ items: [STORED], total: 1 });
    return jsonResponse({});
  });
  const context: ProjectContext = { project: PROJECT, canMaintain: true, reloadProject: () => undefined };
  render(
    <MemoryRouter initialEntries={["/projects/demo/schedules"]}>
      <AuthProvider client={client} initialUser={MAINTAINER}>
        <Routes>
          <Route element={<Outlet context={context} />}>
            <Route path="/projects/:key/schedules" element={<Schedules />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  // Bodies of the PATCH requests sent so far.
  return () => fetchSpy.mock.calls.filter(([, init]) => init?.method === "PATCH").map(([, init]) => JSON.parse(String(init?.body)));
}

async function openEditor() {
  await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
  return within(screen.getByRole("dialog", { name: "Edit schedule" }));
}

describe("schedule editing", () => {
  it("sends only the cron when only the cron changed", async () => {
    const patchBodies = renderSchedules();
    const dialog = await openEditor();
    const cron = dialog.getByLabelText(/^Cron/);
    await userEvent.clear(cron);
    await userEvent.type(cron, "0 4 * * *");
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ cron: "0 4 * * *" });
  });

  it("sends the source, and not the cron, when only the path changed", async () => {
    const patchBodies = renderSchedules();
    const dialog = await openEditor();
    const path = dialog.getByLabelText(/^Path inside/);
    await userEvent.clear(path);
    await userEvent.type(path, "/srv/repos/demo");
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
    await waitFor(() => expect(patchBodies()).toHaveLength(1));
    expect(patchBodies()[0]).toEqual({ source: { type: "path", path: "/srv/repos/demo" } });
  });

  it("skips the request when nothing changed", async () => {
    const patchBodies = renderSchedules();
    const dialog = await openEditor();
    await userEvent.click(dialog.getByRole("button", { name: "Save schedule" }));
    expect(await screen.findByText("Schedule saved.")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(patchBodies()).toHaveLength(0);
  });
});

describe("changedScheduleFields", () => {
  const before: ScheduleInput = { cron: "0 3 * * *", enabled: true, source: { type: "git", url: "https://git.example.com/r.git" }, options: { engines: "auto", sbom: false } };

  it("is empty for identical inputs", () => {
    expect(changedScheduleFields(before, structuredClone(before))).toEqual({});
  });

  it("keeps each changed field and drops the others", () => {
    expect(changedScheduleFields(before, { ...before, enabled: false })).toEqual({ enabled: false });
    expect(changedScheduleFields(before, { ...before, options: { engines: "auto", sbom: true } })).toEqual({ options: { engines: "auto", sbom: true } });
    const source = { type: "git" as const, url: "https://git.example.com/r.git", ref: "main" };
    expect(changedScheduleFields(before, { ...before, cron: "0 4 * * *", source })).toEqual({ cron: "0 4 * * *", source });
  });
});

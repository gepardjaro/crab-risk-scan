import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Outlet, Route, Routes } from "react-router";
import { describe, expect, it } from "vitest";
import type { Project, ProjectException } from "../api/types";
import { AuthProvider } from "../auth/AuthContext";
import type { ProjectContext } from "../components/Layout";
import Exceptions from "../pages/Exceptions";
import { MAINTAINER, fakeClient, jsonResponse } from "./helpers";

const PROJECT: Project = { key: "demo", name: "Demo", scan_path: "/srv/repos/demo", role: "maintainer" };
const KEYED = "a".repeat(64);
const KEYLESS = "b".repeat(64);
const REJECTED = "exceptions do not apply to credential findings without a credential identity";

function stored(fingerprint: string): ProjectException {
  return {
    fingerprint,
    status: "accepted",
    justification: null,
    reason: "Rotated",
    reviewer: "lead",
    expires: null,
    ticket: null,
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-01T10:00:00Z",
  };
}

function renderExceptions() {
  const { client } = fakeClient(async (url, init) => {
    if (init.method === "PUT") {
      return url.pathname.endsWith(KEYLESS) ? jsonResponse({ detail: REJECTED }, 422) : jsonResponse(stored(KEYED));
    }
    if (url.pathname.endsWith("/projects/demo/exceptions")) return jsonResponse({ items: [stored(KEYED), stored(KEYLESS)], total: 2 });
    return jsonResponse({});
  });
  const context: ProjectContext = { project: PROJECT, canMaintain: true, reloadProject: () => undefined };
  render(
    <MemoryRouter initialEntries={["/projects/demo/exceptions"]}>
      <AuthProvider client={client} initialUser={MAINTAINER}>
        <Routes>
          <Route element={<Outlet context={context} />}>
            <Route path="/projects/:key/exceptions" element={<Exceptions />} />
          </Route>
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

async function saveEdit(fingerprint: string) {
  const row = await screen.findByRole("row", { name: new RegExp(fingerprint.slice(0, 16)) });
  await userEvent.click(within(row).getByRole("button", { name: "Edit" }));
  const dialog = within(screen.getByRole("dialog", { name: "Edit exception" }));
  await userEvent.click(dialog.getByRole("button", { name: "Save exception" }));
  return dialog;
}

describe("exception editing", () => {
  it("does not keep an earlier success notice next to a rejected edit", async () => {
    renderExceptions();
    await saveEdit(KEYED);
    expect(await screen.findByText("Exception saved.")).toBeInTheDocument();
    const dialog = await saveEdit(KEYLESS);
    expect(await dialog.findByRole("alert")).toHaveTextContent(REJECTED);
    expect(screen.queryByText("Exception saved.")).not.toBeInTheDocument();
  });
});

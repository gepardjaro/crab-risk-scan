import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { RemediationPanel } from "../components/RemediationPanel";
import { MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

describe("remediation response handling", () => {
  it("reports an invalid successful response without crashing the page", async () => {
    const { client } = fakeClient(() => jsonResponse({ project: "demo" }));
    renderRoute(<RemediationPanel project="demo" />, { path: "/", url: "/", client, user: MEMBER });
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid remediation response");
    expect(screen.getByRole("heading", { name: "Remediation deadlines" })).toBeInTheDocument();
    expect(screen.queryByText("0 matching")).not.toBeInTheDocument();
  });

  it("renders a valid empty response", async () => {
    const { client } = fakeClient(() => jsonResponse({
      items: [], total: 0, pending: false, unowned: 0, insufficient_history: 0,
    }));
    renderRoute(<RemediationPanel project="demo" />, { path: "/", url: "/", client, user: MEMBER });
    expect(await screen.findByText(/0 matching/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

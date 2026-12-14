import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Finding, FindingHistory, FindingHistoryEntry } from "../api/types";
import { FindingDetail } from "../components/FindingDetail";
import { MAINTAINER, MEMBER, fakeClient, jsonResponse, renderRoute } from "./helpers";

const FP = "f".repeat(64);

const finding: Finding = {
  fingerprint: FP,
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
  path: "services/pay/db.py",
  line: 12,
  suppressed: false,
  ownership: { service: "shared", services: ["billing", "payments"], owners: ["@org/pay", "ops@example.com"], owner_source: "codeowners" },
};

function entry(streamId: number, branch: string, overrides: Partial<FindingHistoryEntry> = {}): FindingHistoryEntry {
  return {
    fingerprint: FP,
    stream: { id: streamId, target: "repo", repository: null, branch, scan_root: "" },
    status: "open",
    identity: "stable",
    first_seen: { scan_id: 10, at: "2026-11-01T10:00:00Z" },
    last_seen: { scan_id: 14, at: "2026-11-04T10:00:00Z" },
    absent_since: null,
    resolved: null,
    reopened: 0,
    events: [{ event: "detected", scan_id: 10, at: "2026-11-01T10:00:00Z" }],
    events_truncated: false,
    rule: finding.rule,
    producer: finding.producer,
    severity: "high",
    category: "sast",
    path: finding.path,
    review: null,
    ...overrides,
  };
}

function renderDetail(handler: Parameters<typeof fakeClient>[0], streamId: number | null = 2) {
  const { client, fetchSpy } = fakeClient(handler);
  renderRoute(<FindingDetail finding={finding} canTriage={false} project="demo" streamId={streamId} />, { path: "/", url: "/", client, user: MEMBER });
  return fetchSpy;
}

describe("finding detail ownership and history", () => {
  it("shows the shared services and owners with their source", async () => {
    renderDetail(() => jsonResponse({ detail: "Finding not found" }, 404));
    const service = screen.getByText("Service").closest("div");
    expect(service).toHaveTextContent("billing, payments (shared)");
    const owners = screen.getByText("Owners").closest("div");
    expect(owners).toHaveTextContent("@org/pay, ops@example.com (from CODEOWNERS)");
    expect(await screen.findByText("No history yet.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("lists every stream with the current scan's stream first and links events to scans", async () => {
    const history: FindingHistory = {
      fingerprint: FP,
      review: null,
      streams: [
        entry(1, "release", { status: "resolved", resolved: { scan_id: 9, at: "2026-10-02T10:00:00Z" } }),
        entry(2, "main", {
          status: "unverified",
          reopened: 1,
          absent_since: { scan_id: 15, at: "2026-11-05T10:00:00Z" },
          events: [
            { event: "detected", scan_id: 10, at: "2026-11-01T10:00:00Z" },
            { event: "resolved", scan_id: 12, at: "2026-11-02T10:00:00Z" },
            { event: "reopened", scan_id: 14, at: "2026-11-04T10:00:00Z" },
            { event: "missing", scan_id: 15, at: "2026-11-05T10:00:00Z" },
          ],
          events_truncated: true,
        }),
      ],
    };
    const fetchSpy = renderDetail((url) => (url.pathname === `/api/v1/projects/demo/findings/${FP}` ? jsonResponse(history) : jsonResponse({}, 404)));
    const section = await screen.findByRole("region", { name: "History" });
    const streams = within(section).getAllByRole("region");
    expect(streams.map((stream) => stream.getAttribute("aria-label"))).toEqual(["branch main · repo", "branch release · repo"]);
    const current = streams[0]!;
    expect(within(current).getByText("this scan")).toBeInTheDocument();
    expect(within(current).getByText("Absent since").closest("div")).toHaveTextContent("Scan #15");
    expect(within(current).getByText("Reopened").closest("div")).toHaveTextContent("1 time");
    const events = within(within(current).getByRole("list", { name: "Events" })).getAllByRole("listitem");
    expect(events.map((item) => item.textContent?.split(" ")[0])).toEqual(["detected", "resolved", "reopened", "missing"]);
    expect(within(events[3]!).getByRole("link", { name: "Scan #15" })).toHaveAttribute("href", "/scans/15");
    expect(within(current).getByText("Older events are not kept.")).toBeInTheDocument();
    expect(within(streams[1]!).getByText("Resolved").closest("div")).toHaveTextContent("Scan #9");
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });
});

describe("finding detail history after scan deletion", () => {
  it("names deleted scans without a link and explains a truncated stream", async () => {
    const history: FindingHistory = {
      fingerprint: FP,
      review: null,
      streams: [
        entry(2, "main", {
          stream: { id: 2, target: "repo", repository: null, branch: "main", scan_root: "", truncated: true },
          first_seen: { scan_id: 10, at: "2026-11-01T10:00:00Z", available: false },
          last_seen: { scan_id: 14, at: "2026-11-04T10:00:00Z", available: true },
          events: [
            { event: "detected", scan_id: 10, at: "2026-11-01T10:00:00Z", available: false },
            { event: "present", scan_id: 14, at: "2026-11-04T10:00:00Z", available: true },
          ],
        }),
      ],
    };
    renderDetail((url) => (url.pathname === `/api/v1/projects/demo/findings/${FP}` ? jsonResponse(history) : jsonResponse({}, 404)));
    const section = await screen.findByRole("region", { name: "History" });
    const stream = within(section).getByRole("region", { name: "branch main · repo" });
    expect(within(stream).getByText("First seen").closest("div")).toHaveTextContent("Scan #10 (deleted)");
    expect(within(stream).queryByRole("link", { name: "Scan #10" })).not.toBeInTheDocument();
    expect(within(stream).getAllByRole("link", { name: "Scan #14" })[0]).toHaveAttribute("href", "/scans/14");
    expect(within(stream).getByText(/^Retention deleted older scans of this stream/)).toBeInTheDocument();
  });

  it("links scans of streams from servers that do not report availability", async () => {
    const history: FindingHistory = { fingerprint: FP, review: null, streams: [entry(2, "main")] };
    renderDetail((url) => (url.pathname === `/api/v1/projects/demo/findings/${FP}` ? jsonResponse(history) : jsonResponse({}, 404)));
    const section = await screen.findByRole("region", { name: "History" });
    expect(within(section).getAllByRole("link", { name: "Scan #10" })[0]).toHaveAttribute("href", "/scans/10");
    expect(within(section).queryByText(/^Retention deleted/)).not.toBeInTheDocument();
  });
});

describe("finding detail exception eligibility", () => {
  function renderTriage(overrides: Partial<Finding>) {
    const { client } = fakeClient(() => jsonResponse({ detail: "Finding not found" }, 404));
    const props = { canTriage: true, project: "demo", onTriage: async () => undefined };
    renderRoute(<FindingDetail finding={{ ...finding, ...overrides }} {...props} />, { path: "/", url: "/", client, user: MAINTAINER });
  }

  it("replaces the triage form with a notice for a credential finding without identity", async () => {
    renderTriage({ category: "secrets", exception_eligible: false });
    const notice = screen.getByRole("region", { name: "Exceptions do not apply" });
    expect(notice).toHaveTextContent("no credential identity");
    expect(within(notice).getByRole("link", { name: "Exceptions page" })).toHaveAttribute("href", "/projects/demo/exceptions");
    expect(screen.queryByRole("heading", { name: "Triage" })).not.toBeInTheDocument();
    expect(await screen.findByText("No history yet.")).toBeInTheDocument();
  });

  it.each([true, undefined])("keeps the triage form when exception_eligible is %s", async (eligible) => {
    renderTriage({ exception_eligible: eligible });
    expect(screen.getByRole("heading", { name: "Triage" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Exceptions do not apply" })).not.toBeInTheDocument();
    expect(await screen.findByText("No history yet.")).toBeInTheDocument();
  });
});

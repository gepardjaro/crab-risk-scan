import type { ReactNode } from "react";
import { Link } from "react-router";
import { ApiError } from "../api/client";
import type { ExceptionInput, Finding, FindingHistoryEntry, FindingOwnership, HistoryPoint, HistoryStream } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { findingLocation, formatDate } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { DependencyPathsSection } from "./DependencyPaths";
import { ReachabilitySection } from "./Reachability";
import { TriageForm } from "./TriageForm";
import { Empty, ExternalLink, Loading, SeverityBadge, StatusBadge, useAction, ErrorMessage, confirmAction } from "./ui";

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

const OWNER_SOURCES: Record<NonNullable<FindingOwnership["owner_source"]>, string> = {
  codeowners: "CODEOWNERS",
  service_map: "service map",
};

function ServiceText({ ownership }: { ownership: FindingOwnership }) {
  if (ownership.service === "no_path") return <span className="muted">No file path</span>;
  if (ownership.service === "unmatched") return <span className="muted">No service matched</span>;
  return (
    <>
      {ownership.services.join(", ")}
      {ownership.service === "shared" ? <span className="muted"> (shared)</span> : null}
    </>
  );
}

function streamLabel(stream: HistoryStream): string {
  const parts = [stream.branch ? `branch ${stream.branch}` : "no branch", stream.target];
  if (stream.repository) parts.push(stream.repository);
  if (stream.scan_root === null) parts.push("legacy uploads");
  else if (stream.scan_root) parts.push(`root ${stream.scan_root}`);
  return parts.join(" · ");
}

function ScanPoint({ point }: { point: HistoryPoint }) {
  return (
    <>
      {point.available === false ? (
        <span>Scan #{point.scan_id} (deleted)</span>
      ) : (
        <Link to={`/scans/${encodeURIComponent(String(point.scan_id))}`}>Scan #{point.scan_id}</Link>
      )}{" "}
      <span className="muted">{formatDate(point.at)}</span>
    </>
  );
}

function HistoryStreamEntry({ entry, current }: { entry: FindingHistoryEntry; current: boolean }) {
  return (
    <section className="history-stream" aria-label={streamLabel(entry.stream)}>
      <h4>
        {streamLabel(entry.stream)}
        {current ? <span className="badge badge-new">this scan</span> : null}
      </h4>
      <dl className="detail-list">
        <Row label="Status">
          <StatusBadge status={entry.status} />
          {entry.identity === "tracking" ? <span className="muted"> Tracking identity: never resolved automatically.</span> : null}
        </Row>
        <Row label="First seen">
          <ScanPoint point={entry.first_seen} />
        </Row>
        <Row label="Last seen">
          <ScanPoint point={entry.last_seen} />
        </Row>
        {entry.absent_since ? (
          <Row label="Absent since">
            <ScanPoint point={entry.absent_since} />
          </Row>
        ) : null}
        {entry.resolved ? (
          <Row label="Resolved">
            <ScanPoint point={entry.resolved} />
          </Row>
        ) : null}
        <Row label="Reopened">{entry.reopened === 1 ? "1 time" : `${entry.reopened} times`}</Row>
      </dl>
      <ol className="plain history-events" aria-label="Events">
        {entry.events.map((event, index) => (
          <li key={`${event.scan_id}-${index}`}>
            <StatusBadge status={event.event} /> <ScanPoint point={event} />
          </li>
        ))}
      </ol>
      {entry.events_truncated ? <p className="muted small">Older events are not kept.</p> : null}
      {entry.stream.truncated ? (
        <p className="muted small">Retention deleted older scans of this stream: scans that ran before its newest scan no longer change this history.</p>
      ) : null}
    </section>
  );
}

/** The finding's lifecycle in every history stream of the project; the current scan's stream comes first. */
export function FindingHistorySection({ project, fingerprint, streamId }: { project: string; fingerprint: string; streamId: number | null }) {
  const { api } = useAuth();
  const history = useAsync(() => api.findingHistory(project, fingerprint), [project, fingerprint]);
  const missing = history.error instanceof ApiError && history.error.status === 404;
  const streams = [...(history.data?.streams ?? [])].sort((a, b) => Number(b.stream.id === streamId) - Number(a.stream.id === streamId));
  return (
    <section className="card inset" aria-labelledby="history-title">
      <h3 id="history-title">History</h3>
      {missing ? null : <ErrorMessage error={history.error} />}
      {history.loading && !history.data ? <Loading /> : null}
      {missing || (history.data && streams.length === 0) ? <Empty>No history yet.</Empty> : null}
      {streams.map((entry) => (
        <HistoryStreamEntry key={entry.stream.id} entry={entry} current={entry.stream.id === streamId} />
      ))}
    </section>
  );
}

export interface FindingDetailProps {
  finding: Finding;
  canTriage: boolean;
  /** Project key; when set, the detail loads the finding's history. */
  project?: string;
  /** History stream of the scan the finding was opened from. */
  streamId?: number | null;
  onTriage?: (payload: ExceptionInput) => Promise<unknown>;
  onRemoveException?: () => Promise<unknown>;
}

export function FindingDetail({ finding, canTriage, project, streamId = null, onTriage, onRemoveException }: FindingDetailProps) {
  const removal = useAction();
  const status = finding.status ?? (finding.suppressed ? "suppressed" : "open");
  return (
    <div className="finding-detail">
      <p className="finding-message">{finding.message}</p>
      <dl className="detail-list">
        <Row label="Severity">
          <SeverityBadge severity={finding.severity} />
          {finding.original_severity && finding.original_severity !== finding.severity ? (
            <span className="muted"> (producer: {finding.original_severity})</span>
          ) : null}
        </Row>
        <Row label="Status">
          <StatusBadge status={status} />
          {finding.new ? <span className="badge badge-new">new</span> : null}
        </Row>
        <Row label="Rule">
          <span className="mono">{finding.rule}</span>
        </Row>
        <Row label="Producer">
          {finding.producer}
          {finding.producer_version ? ` ${finding.producer_version}` : ""}
          {finding.rule_pack ? ` (${finding.rule_pack})` : ""}
        </Row>
        <Row label="Module and category">
          {finding.module} · {finding.category} · {finding.kind}
        </Row>
        <Row label="Location">
          <span className="mono">{findingLocation(finding)}</span>
          {finding.end_line && finding.end_line !== finding.line ? <span className="muted"> to line {finding.end_line}</span> : null}
        </Row>
        {finding.ownership ? (
          <>
            <Row label="Service">
              <ServiceText ownership={finding.ownership} />
            </Row>
            <Row label="Owners">
              {finding.ownership.owners.length ? finding.ownership.owners.join(", ") : <span className="muted">Unowned</span>}
              {finding.ownership.owner_source ? <span className="muted"> (from {OWNER_SOURCES[finding.ownership.owner_source]})</span> : null}
            </Row>
          </>
        ) : null}
        {finding.resource ? (
          <Row label="Resource">
            <span className="mono">{finding.resource}</span>
            {finding.framework ? ` (${finding.framework})` : ""}
          </Row>
        ) : null}
        {finding.package ? (
          <Row label="Package">
            <span className="mono">
              {finding.package.name}
              {finding.package.version ? `@${finding.package.version}` : ""}
            </span>
            {finding.package.ecosystem ? ` (${finding.package.ecosystem})` : ""}
            {finding.package.purl ? <div className="mono small">{finding.package.purl}</div> : null}
          </Row>
        ) : null}
        {finding.manifest ? (
          <Row label="Manifest">
            <span className="mono">{finding.manifest}</span>
          </Row>
        ) : null}
        {finding.image_digest ? (
          <Row label="Image digest">
            <span className="mono small">{finding.image_digest}</span>
          </Row>
        ) : null}
        {finding.risk_type ? <Row label="Risk type">{finding.risk_type}</Row> : null}
        {finding.fixed_version ? (
          <Row label="Fixed version">
            <span className="mono">{finding.fixed_version}</span>
          </Row>
        ) : null}
        {finding.license ? <Row label="License">{finding.license}</Row> : null}
        {finding.aliases?.length ? (
          <Row label="Aliases">
            <span className="mono">{finding.aliases.join(", ")}</span>
          </Row>
        ) : null}
        {finding.cwe?.length ? <Row label="CWE">{finding.cwe.join(", ")}</Row> : null}
        {finding.cvss ? (
          <Row label="CVSS">
            {finding.cvss.score}
            {finding.cvss.vector ? <span className="mono small"> {finding.cvss.vector}</span> : null}
            {finding.cvss.source ? ` (${finding.cvss.source})` : ""}
          </Row>
        ) : null}
        {finding.epss ? (
          <Row label="EPSS">
            {finding.epss.score}
            {finding.epss.percentile !== null ? `, percentile ${finding.epss.percentile}` : ""}
            {finding.epss.date ? ` (${finding.epss.date})` : ""}
          </Row>
        ) : null}
        {finding.kev ? <Row label="Known exploited">Listed in CISA KEV</Row> : null}
        {finding.confidence ? <Row label="Confidence">{finding.confidence}</Row> : null}
        {finding.help_uri ? (
          <Row label="Reference">
            <ExternalLink href={finding.help_uri} />
          </Row>
        ) : null}
        <Row label="Fingerprint">
          <span className="mono small">{finding.fingerprint}</span>
        </Row>
      </dl>
      {finding.dependency_paths ? <DependencyPathsSection evidence={finding.dependency_paths} /> : null}
      {finding.reachability ? <ReachabilitySection evidence={finding.reachability} dependencyPaths={finding.dependency_paths} /> : null}
      {finding.exception ? (
        <section className="card inset" aria-label="Current exception">
          <h3>Current exception</h3>
          <dl className="detail-list">
            <Row label="Status">{finding.exception.status.replace(/_/g, " ")}</Row>
            {finding.exception.justification ? <Row label="Justification">{finding.exception.justification.replace(/_/g, " ")}</Row> : null}
            <Row label="Reason">{finding.exception.reason}</Row>
            <Row label="Reviewer">{finding.exception.reviewer}</Row>
            {finding.exception.expires ? <Row label="Expires">{finding.exception.expires}</Row> : null}
            {finding.exception.ticket ? <Row label="Ticket">{finding.exception.ticket}</Row> : null}
          </dl>
          {canTriage && onRemoveException ? (
            <>
              <ErrorMessage error={removal.error} />
              <button
                type="button"
                className="btn btn-danger"
                disabled={removal.busy}
                onClick={() => {
                  if (confirmAction("Remove this exception? The finding becomes open again.")) void removal.run(onRemoveException);
                }}
              >
                Remove exception
              </button>
            </>
          ) : null}
        </section>
      ) : null}
      {project ? <FindingHistorySection project={project} fingerprint={finding.fingerprint} streamId={streamId} /> : null}
      {finding.exception_eligible === false ? (
        <section className="card inset" aria-labelledby="no-exception-title">
          <h3 id="no-exception-title">Exceptions do not apply</h3>
          <p>
            This credential finding has no credential identity: the scan had no valid CRAB_CREDENTIAL_KEY, the finding has no line range, or its source
            could not be read. Exceptions cannot suppress it and comparisons cannot match it across scans.
            {project ? (
              <>
                {" "}
                Stored exceptions are listed on the <Link to={`/projects/${encodeURIComponent(project)}/exceptions`}>Exceptions page</Link>.
              </>
            ) : null}
          </p>
        </section>
      ) : canTriage && onTriage ? (
        <section aria-labelledby="triage-title">
          <h3 id="triage-title">{finding.exception ? "Update exception" : "Triage"}</h3>
          <TriageForm key={finding.fingerprint} initial={finding.exception} onSubmit={onTriage} />
        </section>
      ) : null}
    </div>
  );
}

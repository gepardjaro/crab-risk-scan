import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { useProject } from "./Layout";
import { ErrorMessage, Loading, Notice, useAction } from "./ui";
import { useAsync } from "../lib/useAsync";
import { formatDate } from "../lib/format";

const levels = ["critical", "high", "medium", "low", "info", "unknown"];

export function RemediationSettings() {
  const { project, canMaintain } = useProject();
  const { api } = useAuth();
  const policy = useAsync(() => api.remediationPolicy(project.key), [project.key]);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const action = useAction();
  return <section className="card">
    <h3>Remediation windows (days)</h3>
    <p>Leave a severity blank to disable its deadline.</p>
    <ErrorMessage error={policy.error ?? action.error} />
    {policy.loading && !policy.data ? <Loading /> : null}
    {policy.data ? <form onSubmit={async (event) => {
      event.preventDefault();
      const windows: Record<string, number> = {};
      for (const level of levels) {
        const value = edits[level] ?? String(policy.data?.windows[level] ?? "");
        if (value !== "") windows[level] = Number(value);
      }
      const result = await action.run(() => api.setRemediationPolicy(project.key, windows));
      if (result) { setEdits({}); policy.reload(); }
    }}>
      {levels.map(level => <label className="field" key={level}>{level}
        <input type="number" min={1} max={3650} step={1} disabled={!canMaintain || action.busy}
          value={edits[level] ?? String(policy.data?.windows[level] ?? "")}
          onChange={event => setEdits(current => ({ ...current, [level]: event.target.value }))} />
      </label>)}
      {canMaintain ? <button className="btn btn-primary" disabled={action.busy}>Save remediation windows</button> : null}
    </form> : null}
  </section>;
}

export function RemediationPanel({ project }: { project: string }) {
  const { api } = useAuth();
  const [owner, setOwner] = useState("");
  const [state, setState] = useState("");
  const [page, setPage] = useState(1);
  const result = useAsync(() => api.remediation(project, owner, state, page), [project, owner, state, page]);
  return <section className="card">
    <h2>Remediation deadlines</h2>
    <label>Owner (none for unowned) <input value={owner} onChange={event => { setOwner(event.target.value); setPage(1); }} /></label>
    <label>Deadline state <select value={state} onChange={event => { setState(event.target.value); setPage(1); }}>
      <option value="">All</option>
      {["overdue", "within_window", "reviewed", "insufficient_history", "not_configured"].map(value =>
        <option key={value} value={value}>{value.replace(/_/g, " ")}</option>)}
    </select></label>
    <ErrorMessage error={result.error} />
    {result.loading ? <Loading /> : null}
    {result.data ? <>
      {result.data.pending ? <Notice>History processing is incomplete.</Notice> : null}
      <p>{result.data.total} matching · {result.data.unowned} unowned · {result.data.insufficient_history} insufficient history</p>
      <table className="table"><thead><tr><th>Rule</th><th>Owner</th><th>Age (days)</th><th>Due</th><th>State</th></tr></thead>
        <tbody>{result.data.items.map(item => <tr key={item.stream.id + ":" + item.fingerprint}>
          <td>{item.rule} · {item.severity} · {item.stream.branch ?? "no branch"}</td>
          <td>{item.owners.join(", ") || "Unowned"}</td><td>{item.remediation.age_days ?? "—"}</td>
          <td>{formatDate(item.remediation.due_at)}</td><td>{item.remediation.state.replace(/_/g, " ")}</td>
        </tr>)}</tbody></table>
      <button disabled={page === 1 || result.loading} onClick={() => setPage(p => p - 1)}>Previous</button>
      <button disabled={page * 50 >= result.data.total || result.loading} onClick={() => setPage(p => p + 1)}>Next</button>
    </> : null}
  </section>;
}

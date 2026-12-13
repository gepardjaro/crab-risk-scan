import { useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useNavigate } from "react-router";
import type { ScanSummary } from "../api/types";
import { useAuth } from "../auth/AuthContext";
import { useProject } from "../components/Layout";
import { ScanTable } from "../components/scans";
import { ErrorMessage, Loading, Pagination } from "../components/ui";
import { useAsync } from "../lib/useAsync";

const PAGE_SIZE = 50;

/** Scan history of the current project; another project's history starts on page 1 with nothing selected. */
export default function ScanHistory() {
  const { project } = useProject();
  return <History key={project.key} />;
}

function History() {
  const { project } = useProject();
  const { api } = useAuth();
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  // Picks keep their summaries: a scan ticked on another page still orders by its creation time.
  const [selected, setSelected] = useState<ScanSummary[]>([]);
  const status = useRef<HTMLSpanElement>(null);
  const { data, error, loading } = useAsync(() => api.scans(project.key, { page, page_size: PAGE_SIZE }), [project.key, page]);
  // The server's history order: newest first, the higher id first within the same second.
  const ordered = [...selected].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || Number(b.id) - Number(a.id));

  function toggle(scan: ScanSummary) {
    setSelected((current) => {
      if (current.some((item) => item.id === scan.id)) return current.filter((item) => item.id !== scan.id);
      return [...current, scan].slice(-2);
    });
  }

  function clear() {
    // The button leaves with the picks; keyboard focus moves to the selection status once it reads "0/2 selected".
    flushSync(() => setSelected([]));
    status.current?.focus();
  }

  function compare() {
    // The newer scan is the head.
    const [head, base] = ordered;
    if (!head || !base) return;
    navigate(`/scans/${encodeURIComponent(String(head.id))}/compare?base=${encodeURIComponent(String(base.id))}`);
  }

  return (
    <div>
      <div className="row">
        <h2>Scan history</h2>
        <div className="actions">
          <span ref={status} tabIndex={-1} className="muted" aria-live="polite" aria-atomic="true">
            {selected.length}/2 selected
            {ordered.length ? `: ${ordered.map((scan) => `#${scan.id}`).join(", ")}` : null}
          </span>
          {selected.length ? (
            <button type="button" className="btn" onClick={clear}>
              Clear selection
            </button>
          ) : null}
          <button type="button" className="btn btn-primary" disabled={selected.length !== 2} onClick={compare}>
            Compare selected
          </button>
        </div>
      </div>
      <ErrorMessage error={error} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        <>
          <ScanTable scans={data.items} selected={selected} onToggle={toggle} />
          <Pagination page={page} pageSize={PAGE_SIZE} total={data.total} onPage={setPage} />
        </>
      ) : null}
    </div>
  );
}

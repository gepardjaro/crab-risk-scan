import type { DependencyPaths, Reachability, ReachabilityStatus } from "../api/types";

const STATUS_TEXT: Record<ReachabilityStatus, string> = {
  observed: "Observed call",
  not_observed: "No observed direct call from application code in the analyzed scope",
  unknown: "Unknown",
};

const REASON_TEXT: Record<string, string> = {
  no_symbol_metadata: "The supplied metadata names no affected symbols for this advisory.",
  no_manifest: "The finding records no manifest, so no scope could be analyzed.",
  manifest_not_found: "The manifest's directory was not found in the analyzed tree.",
  no_source_files: "No Python files were found in the analyzed scope.",
  analysis_incomplete: "Some Python files could not be analyzed.",
  dynamic_import: "Modules are imported dynamically.",
  dynamic_code: "Code is executed dynamically (exec, eval or compile).",
  dynamic_attribute: "Attributes are looked up by name (getattr, vars, __dict__ or operator helpers).",
  star_import: "The package is star-imported.",
  indirect_reference: "An affected symbol or its module is passed or assigned instead of called.",
  member_access: "A member of an affected class or function is used, or a class is subclassed.",
  ambiguous_binding: "An imported name is also defined or assigned locally.",
  reexport: "Imported names are re-exported through local modules.",
  shadowed_module: "A local module has the same name as the affected package.",
};

function known<T extends string>(table: Record<T, string>, token: string): token is T {
  return Object.prototype.hasOwnProperty.call(table, token);
}

function statusText(status: string): string {
  return known(STATUS_TEXT, status) ? STATUS_TEXT[status] : status;
}

function reasonText(reason: string): string {
  return (known(REASON_TEXT, reason) ? REASON_TEXT[reason] : undefined) ?? reason;
}

/** Every recorded path passes through another component before reaching the package (display only). */
function transitive(paths?: DependencyPaths): boolean {
  return Boolean(paths && paths.status === "available" && paths.paths.length && paths.paths.every((path) => path.length > 2));
}

/** Static first-party call evidence for a Python advisory. Values are shown as plain text only. */
export function ReachabilityEvidence({ evidence, dependencyPaths }: { evidence: Reachability; dependencyPaths?: DependencyPaths }) {
  const extraSymbols = evidence.symbol_count - evidence.symbols.length;
  return (
    <>
      <p>
        <strong>{statusText(evidence.status)}</strong>
      </p>
      {evidence.status === "not_observed" ? <p className="muted small">Calls made by other dependencies are not analyzed.</p> : null}
      {transitive(dependencyPaths) ? <p className="muted small">This package is transitive; it is normally reached through other dependencies.</p> : null}
      <dl className="detail-list">
        <div>
          <dt>Scope</dt>
          <dd>
            {evidence.scope === null ? <span className="muted">No manifest</span> : <span className="mono">{evidence.scope}</span>}
            <span className="muted">
              {" "}
              ({evidence.files === 1 ? "1 Python file" : `${evidence.files} Python files`})
            </span>
          </dd>
        </div>
        {evidence.metadata ? (
          <div>
            <dt>Symbol metadata</dt>
            <dd>
              {evidence.metadata.source} as of {evidence.metadata.as_of}
              <div className="mono small">{evidence.metadata.advisories.join(", ")}</div>
            </dd>
          </div>
        ) : null}
        {evidence.symbols.length ? (
          <div>
            <dt>Affected symbols</dt>
            <dd>
              <span className="mono">{evidence.symbols.join(", ")}</span>
              {extraSymbols > 0 ? <span className="muted"> +{extraSymbols} more</span> : null}
            </dd>
          </div>
        ) : null}
      </dl>
      {evidence.calls.length ? (
        <>
          <ol aria-label="Observed calls">
            {evidence.calls.map((call, index) => (
              <li key={index} className="small">
                <span className="mono">
                  {call.path}:{call.line}:{call.column}
                </span>{" "}
                <span className="mono muted">{call.symbol}</span>
              </li>
            ))}
          </ol>
          {evidence.call_count > evidence.calls.length ? <p className="muted small">{evidence.call_count - evidence.calls.length} more calls not listed.</p> : null}
        </>
      ) : null}
      {evidence.reasons.length ? (
        <>
          {evidence.status === "observed" ? <p className="small">Other analysis limits in scope</p> : null}
          <ul aria-label="Reachability reasons">
            {evidence.reasons.map((reason) => (
              <li key={reason} className="small">
                {reasonText(reason)}
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </>
  );
}

/** The finding detail section; rendered only when the report recorded reachability evidence. */
export function ReachabilitySection({ evidence, dependencyPaths }: { evidence: Reachability; dependencyPaths?: DependencyPaths }) {
  return (
    <section className="card inset" aria-labelledby="reachability-title">
      <h3 id="reachability-title">Reachability</h3>
      <ReachabilityEvidence evidence={evidence} dependencyPaths={dependencyPaths} />
      <p className="muted small">Static evidence from first-party Python code; not proof that the advisory cannot be reached.</p>
    </section>
  );
}

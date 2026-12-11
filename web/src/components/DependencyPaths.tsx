import { Fragment } from "react";
import type { DependencyPathNode, DependencyPaths, DependencyPathStatus } from "../api/types";

const STATUS_TEXT: Record<DependencyPathStatus, string> = {
  available: "Paths from the manifest's root component to this package",
  truncated: "More paths may exist; limits stopped the search",
  not_supplied: "No dependency graph was supplied for this manifest",
  no_root: "The dependency graph names no root component",
  unmatched_component: "The package is not a component of the dependency graph",
  ambiguous_component: "Several components of the dependency graph match the package",
  no_path: "The dependency graph has no path from its root to the package",
  unsupported_manifest: "CRAB derives no dependency graph from this kind of manifest",
  unreadable_manifest: "The manifest's lockfile could not be read from the checkout",
};

function statusText(status: string): string {
  return Object.prototype.hasOwnProperty.call(STATUS_TEXT, status) ? STATUS_TEXT[status as DependencyPathStatus] : status;
}

function nodeLabel(node: DependencyPathNode): string {
  return node.version ? `${node.name}@${node.version}` : node.name;
}

/** Manifest-to-package paths from a caller-supplied CycloneDX graph or the manifest's lockfile. Values are shown
 * as plain text only. */
export function DependencyPathsSection({ evidence }: { evidence: DependencyPaths }) {
  return (
    <section className="card inset" aria-labelledby="dependency-paths-title">
      <h3 id="dependency-paths-title">Dependency paths</h3>
      <p>{statusText(evidence.status)}</p>
      {evidence.paths.length ? (
        <ol aria-label="Dependency paths">
          {evidence.paths.map((path, index) => (
            <li key={index} className="mono small">
              {path.map((node, position) => (
                <Fragment key={position}>
                  {position ? " → " : null}
                  <span title={node.ref}>{nodeLabel(node)}</span>
                </Fragment>
              ))}
            </li>
          ))}
        </ol>
      ) : null}
      <p className="muted small">Installed components only; not a call path or a verified parent upgrade.</p>
    </section>
  );
}

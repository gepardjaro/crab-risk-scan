import { useEffect, useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { useAsync } from "../lib/useAsync";
import { ErrorMessage } from "./ui";

/** The server returns at most this many candidates per query. */
const CANDIDATE_LIMIT = 20;
const DEBOUNCE_MS = 250;

/** Pick a user to add to a project by username prefix, from `GET /projects/{key}/candidates`.
 * For maintainers who are not administrators: `GET /users` answers them 403. The list can include
 * administrators, because the endpoint does not report global roles. */
export function MemberPicker({
  projectKey,
  value,
  onChange,
  exclude,
}: {
  projectKey: string;
  /** The selected user ID, or "" for none. */
  value: string;
  onChange: (userId: string) => void;
  /** User IDs, as strings, that are already members and are left out of the list. */
  exclude: ReadonlySet<string>;
}) {
  const { api } = useAuth();
  const [query, setQuery] = useState("");
  const [debounced, setDebounced] = useState("");

  useEffect(() => {
    const id = setTimeout(() => setDebounced(query.trim()), DEBOUNCE_MS);
    return () => clearTimeout(id);
  }, [query]);

  // useAsync drops responses to queries that have been replaced, so results never arrive out of order.
  // Each result carries the query it answers, so a list is shown only for the text in the search box.
  const result = useAsync(async () => ({ q: debounced, items: await api.memberCandidates(projectKey, debounced) }), [projectKey, debounced]);
  const error = result.loading ? null : result.error;
  const data = result.data?.q === query.trim() ? result.data.items : undefined;
  const settled = !result.loading && debounced === query.trim();
  const options = (data ?? []).filter((candidate) => !exclude.has(String(candidate.id)));
  const truncated = (data?.length ?? 0) >= CANDIDATE_LIMIT;

  let status = "";
  if (settled && data) {
    if (options.length === 0) status = truncated ? "No users to add among the first matches; type more of the name." : "No matching users.";
    else if (truncated) status = "Showing the first matches; type more of the name to narrow them.";
  }

  return (
    <>
      <label className="inline-field">
        <span>Find user</span>
        <input
          type="search"
          maxLength={64}
          placeholder="Username starts with"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            // A choice from the previous list must not be submitted once the list it came from is replaced.
            if (value) onChange("");
          }}
        />
      </label>
      <label className="inline-field">
        <span>User</span>
        <select required value={value} disabled={!settled || !data} onChange={(e) => onChange(e.target.value)}>
          <option value="">{settled ? "Select a user" : "Searching…"}</option>
          {settled && data
            ? options.map((candidate) => (
                <option key={candidate.id} value={String(candidate.id)}>
                  {candidate.username}
                </option>
              ))
            : null}
        </select>
      </label>
      <small className="muted" aria-live="polite">
        {status}
      </small>
      <ErrorMessage error={error} />
    </>
  );
}

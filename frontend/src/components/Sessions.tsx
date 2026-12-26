import { useState } from "react";

import { api } from "../lib/api";
import { browserName, fmtDateTime, fmtRelative } from "../lib/format";
import type { SignedIn } from "../lib/types";
import type { useQuery } from "../lib/useQuery";
import { ErrorLine } from "./ui";

// the sessions of an account, each with a button that ends it. path is where the api keeps them
export default function Sessions({ query, path }: { query: ReturnType<typeof useQuery<SignedIn[]>>; path: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const end = async (which: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.delete(`${path}${which}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
      query.reload();
    }
  };
  if (query.error) return <ErrorLine message={query.error} onRetry={query.reload} />;
  if (!query.data) return null;
  const others = query.data.filter((s) => !s.current);
  return (
    <>
      {query.data.length === 0 && <p className="muted">nowhere at the moment.</p>}
      <ul className="sessions">
        {query.data.map((s) => (
          <li key={s.id}>
            <div>
              <span title={s.agent ?? ""}>{browserName(s.agent)}</span>
              <span className="sub">
                <span className="mono">{s.address ?? "unknown address"}</span> / signed in {fmtDateTime(s.created_at)} utc / {s.current ? "this one" : `seen ${fmtRelative(s.last_seen)}`}
              </span>
            </div>
            {!s.current && <button className="btn" disabled={busy} onClick={() => end(`/${s.id}`)}>end</button>}
          </li>
        ))}
      </ul>
      {others.length > 1 && <button className="btn" style={{ marginTop: 14 }} disabled={busy} onClick={() => end("")}>end {others.length === query.data.length ? "all" : "all others"}</button>}
      {error && <ErrorLine message={error} />}
    </>
  );
}

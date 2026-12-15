import { Link } from "react-router-dom";

import { TACTICS } from "../components/incident";
import { Empty, ErrorLine, Loading, PageHead, Severity } from "../components/ui";
import { fmtNumber, stage } from "../lib/format";
import type { Technique } from "../lib/types";
import { useQuery } from "../lib/useQuery";

// the att&ck matrix, limited to what was actually seen on this system
export default function Attack() {
  const list = useQuery<Technique[]>("/attack");
  const rows = list.data ?? [];
  const known = TACTICS.map((tactic) => ({ tactic, techniques: rows.filter((t) => stage(t.tactic ?? "") === tactic) }));
  const stages = known.filter((s) => s.techniques.length > 0).length;

  return (
    <div className="page">
      <PageHead title="techniques"
        meta={list.data ? `${rows.length} mitre att&ck techniques seen / ${stages} of ${TACTICS.length} stages` : "loading"}
        actions={<Link className="btn" to="/cases">real attacks</Link>} />
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={6} />}
      {list.data && rows.length === 0 && (
        <Empty title="no techniques seen yet">every finding is mapped to the mitre att&ck technique it shows, and collected here.</Empty>
      )}
      {rows.length > 0 && (
        <div className="matrix">
          {known.map(({ tactic, techniques }, n) => (
            <section key={tactic} aria-label={tactic}>
              <h2><span className="faint">{String(n + 1).padStart(2, "0")}</span>{tactic}</h2>
              {techniques.map((t) => (
                <Link key={t.technique} to={`/attack/${t.technique}`} data-active={t.active > 0}>
                  <span className="label exact">{t.technique}</span>
                  <strong>{t.name}</strong>
                  <Severity level={t.severity} />
                  <span className="sub">
                    {t.incidents === 1 ? "1 incident" : `${t.incidents} incidents`}, {t.events === 1 ? "1 event" : `${fmtNumber(t.events)} events`}
                    {t.active === 0 && ", closed"}
                  </span>
                </Link>
              ))}
              {techniques.length === 0 && <p className="faint">nothing seen</p>}
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { KillChain, TACTICS } from "../components/incident";
import { AttackNotice } from "../components/attack";
import { ErrorLine, Loading, PageHead, Section, Segmented } from "../components/ui";
import { stage, years } from "../lib/format";
import type { CaseDetail as Case } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import NotFound from "./NotFound";

// one real attack, step by step, in the order of the stages an attack goes through
export default function CaseDetail() {
  const { id = "" } = useParams();
  const valid = /^C\d{4}$/.test(id);
  const query = useQuery<Case>(valid ? `/cases/${id}` : null);
  const [show, setShow] = useState<"all" | "seen">("all");
  const c = query.data;

  const steps = useMemo(() => {
    if (!c) return [];
    const first = (tactics: string[]) => Math.min(...tactics.map((t) => TACTICS.indexOf(stage(t))).filter((i) => i >= 0), 99);
    return [...c.techniques]
      .filter((t) => show === "all" || t.seen_here)
      .sort((a, b) => first(a.tactics) - first(b.tactics) || a.id.localeCompare(b.id));
  }, [c, show]);

  if (!valid || query.missing) return <NotFound what="case" back={["/cases", "all cases"]} hint="case ids look like C0024." />;
  const seen = c?.techniques.filter((t) => t.seen_here).length ?? 0;

  return (
    <div className="page">
      <PageHead title={c ? c.name : "case"}
        meta={c ? <>{c.id} / {years(c.first_seen, c.last_seen)} / <Link to="/cases">all cases</Link></> : "loading"}
        actions={c && <a className="btn" href={c.url} target="_blank" rel="noreferrer">on attack.mitre.org</a>} />
      {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
      {!c && query.loading && <Loading rows={8} />}

      {c && (
        <>
          <div className="grid">
            <div className="span-8">
              <Section title="what happened">
                <p className="prose" style={{ marginTop: 0 }}>{c.description}</p>
                <KillChain tactics={c.tactics} />
              </Section>
            </div>
            <div className="span-4 hero">
              <span className="label">steps this system recognizes</span>
              <div className="risk-number">{seen}<small>/{c.techniques.length}</small></div>
              <dl className="kv" style={{ marginTop: 20 }}>
                <dt>by</dt><dd>{c.groups.join(", ") || "unknown"}</dd>
                {c.aliases.length > 0 && <><dt>also called</dt><dd>{c.aliases.join(", ")}</dd></>}
                {c.software.length > 0 && <><dt>tools</dt><dd>{c.software.join(", ")}</dd></>}
              </dl>
            </div>
          </div>

          <Section title="step by step" className="section"
            aside={<Segmented<"all" | "seen"> label="steps" value={show} onChange={setShow}
              options={[{ value: "all", label: "all", count: c.techniques.length }, { value: "seen", label: "seen here", count: seen }]} />}>
            <div className="table-wrap" style={{ borderTop: 0 }}>
              <table>
                <thead><tr><th>technique</th><th>stage</th><th>what they did</th><th>here</th></tr></thead>
                <tbody>
                  {steps.map((t) => (
                    <tr key={t.id}>
                      <td style={{ width: 230 }}>
                        <Link to={`/attack/${t.id}`} className="mono">{t.id}</Link>
                        <div className="sub">{t.name}</div>
                      </td>
                      <td className="muted" style={{ width: 160 }}>{t.tactics.map(stage).join(", ")}</td>
                      <td className="prose">{t.how || <span className="faint">no details published</span>}</td>
                      <td style={{ width: 90 }}>
                        {t.seen_here ? <Link to={`/incidents?status=all&technique=${t.id}`} className="label" style={{ color: "var(--sev-high)" }}>seen</Link> : <span className="faint">-</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          {c.references.length > 0 && (
            <Section title="read more" className="section">
              <ul className="refs">
                {c.references.map((r) => <li key={r.url}><a href={r.url} target="_blank" rel="noreferrer">{r.name}</a></li>)}
              </ul>
            </Section>
          )}
          <AttackNotice about={c} />
        </>
      )}
    </div>
  );
}

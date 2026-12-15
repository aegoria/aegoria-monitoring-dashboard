import { Link, useParams } from "react-router-dom";

import { AttackNotice } from "../components/attack";
import { ErrorLine, Loading, PageHead, Section } from "../components/ui";
import { stage, years } from "../lib/format";
import type { TechniqueDetail } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import NotFound from "./NotFound";

export default function Technique() {
  const { id = "" } = useParams();
  const valid = /^T\d{4}(\.\d{3})?$/i.test(id);
  const query = useQuery<TechniqueDetail>(valid ? `/techniques/${id.toUpperCase()}` : null);
  const t = query.data;

  if (!valid || query.missing) return <NotFound what="technique" back={["/attack", "all techniques"]} hint="technique ids look like T1110 or T1110.003." />;

  return (
    <div className="page">
      <PageHead title={t ? t.name : "technique"}
        meta={t ? <><span className="exact">{t.id}</span> / {t.tactics.map(stage).join(", ")} / <Link to="/attack">all techniques</Link></> : "loading"}
        actions={t && <a className="btn" href={t.url} target="_blank" rel="noreferrer">on attack.mitre.org</a>} />
      {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
      {!t && query.loading && <Loading rows={6} />}

      {t && (
        <>
          {t.moved_from && <p className="label">att&ck numbered this {t.moved_from} before. incidents stored under the old number are shown here.</p>}
          <div className="grid">
            <div className="span-8">
              <Section title="what it is">
                <p className="prose" style={{ marginTop: 0 }}>{t.description}</p>
                <dl className="kv">
                  {t.parent && <><dt>part of</dt><dd><Link to={`/attack/${t.parent.id}`}>{t.parent.id} {t.parent.name}</Link></dd></>}
                  {t.subtechniques.length > 0 && (
                    <><dt>kinds</dt><dd>{t.subtechniques.map((s) => <Link key={s.id} className="list-item" to={`/attack/${s.id}`}>{s.id} {s.name}</Link>)}</dd></>
                  )}
                  <dt>affects</dt><dd>{t.platforms.join(", ") || "-"}</dd>
                </dl>
              </Section>
            </div>
            <div className="span-4 hero">
              <span className="label">incidents here</span>
              <div className="risk-number">{t.here.incidents}<small>{t.here.active > 0 ? ` / ${t.here.active} active` : ""}</small></div>
              {t.here.incidents > 0
                ? <Link to={`/incidents?status=all&technique=${t.id}`} className="label">show them</Link>
                : <p className="muted">not seen on this system.</p>}
              <div className="label" style={{ marginTop: 24 }}>in real attacks</div>
              <div className="risk-number" style={{ fontSize: 34 }}>{t.cases.length}</div>
            </div>
          </div>

          {t.mitigations.length > 0 && (
            <Section title="how to defend against it" className="section">
              <ol className="numbered">
                {t.mitigations.map((m) => (
                  <li key={m.id}><span><a href={m.url} target="_blank" rel="noreferrer">{m.name}</a> <span className="faint mono">{m.id}</span></span></li>
                ))}
              </ol>
            </Section>
          )}

          {t.cases.length > 0 && (
            <Section title="used in real attacks" aside={`${t.cases.length} cases`} className="section">
              <div className="table-wrap" style={{ borderTop: 0 }}>
                <table>
                  <tbody>
                    {t.cases.map((c) => (
                      <tr key={c.id}>
                        <td style={{ width: 260 }}>
                          <Link to={`/cases/${c.id}`}>{c.name}</Link>
                          <div className="sub">{years(c.first_seen, c.last_seen)}{c.groups.length > 0 && ` / ${c.groups.join(", ")}`}</div>
                        </td>
                        <td className="prose">{c.how}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Section>
          )}
          {t.related_cases.length > 0 && (
            <Section title="a related technique was used in" className="section">
              <div className="chips">
                {t.related_cases.map((c) => <Link key={c.id} className="chip" to={`/cases/${c.id}`}>{c.name}</Link>)}
              </div>
            </Section>
          )}
          {t.groups.length > 0 && (
            <Section title="groups known to use it" aside={`${t.groups.length} groups`} className="section">
              <div className="chips">
                {t.groups.map((g) => <Link key={g.id} className="chip" to={`/groups/${g.id}`}>{g.name}</Link>)}
              </div>
            </Section>
          )}
          <AttackNotice about={t} />
        </>
      )}
    </div>
  );
}

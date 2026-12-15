import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { AttackNotice } from "../components/attack";
import { KillChain, TACTICS } from "../components/incident";
import { NamedLinks, ReportList } from "../components/library";
import { ErrorLine, Loading, PageHead, Section, Segmented } from "../components/ui";
import { stage } from "../lib/format";
import type { GroupDetail as Group } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import NotFound from "./NotFound";

// one group: who they are, what they do step by step, their tools, and the reports about them
export default function GroupDetail() {
  const { id = "" } = useParams();
  const valid = /^G\d{4}$/.test(id);
  const query = useQuery<Group>(valid ? `/groups/${id}` : null);
  const [show, setShow] = useState<"all" | "seen">("all");
  const g = query.data;
  const steps = useMemo(() => {
    if (!g) return [];
    const first = (tactics: string[]) => Math.min(...tactics.map((t) => TACTICS.indexOf(stage(t))).filter((i) => i >= 0), 99);
    return g.techniques.filter((t) => show === "all" || t.seen_here)
      .sort((a, b) => first(a.tactics) - first(b.tactics) || a.id.localeCompare(b.id));
  }, [g, show]);
  if (!valid || query.missing) return <NotFound what="group" back={["/groups", "all groups"]} hint="group ids look like G0016." />;
  const seen = g?.techniques.filter((t) => t.seen_here).length ?? 0;
  return (
    <div className="page">
      <PageHead title={g?.name ?? "group"}
        meta={g ? <>{g.id.toLowerCase()}{g.aliases.length > 0 && ` / also called ${g.aliases.slice(0, 5).join(", ")}`} / <Link to="/groups">all groups</Link></> : "loading"}
        actions={g && <a className="btn" href={g.url} target="_blank" rel="noreferrer">on attack.mitre.org</a>} />
      {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
      {!g && query.loading && <Loading rows={8} />}
      {g && (
        <>
          <div className="grid">
            <Section title="who they are" className="span-8">
              <p className="prose">{g.description}</p>
              <KillChain tactics={g.tactics} />
            </Section>
            <div className="span-4 hero">
              <span className="label">techniques also seen here</span>
              <div className="risk-number">{seen}<small>/{g.techniques.length}</small></div>
              <dl className="kv">
                <dt>tools</dt><dd>{g.software.length}</dd>
                <dt>real attacks</dt><dd>{g.cases.length}</dd>
                <dt>reports</dt><dd>{g.references.length}</dd>
              </dl>
            </div>
          </div>

          <Section title="what they do" className="section"
            aside={<Segmented<"all" | "seen"> label="techniques" value={show} onChange={setShow}
              options={[{ value: "all", label: "all", count: g.techniques.length }, { value: "seen", label: "seen here", count: seen }]} />}>
            <div className="table-wrap">
              <table>
                <thead><tr><th>technique</th><th>stage</th><th>what they did</th><th>here</th></tr></thead>
                <tbody>
                  {steps.map((t) => (
                    <tr key={t.id}>
                      <td style={{ width: 200 }}><Link to={`/attack/${t.id}`} className="mono">{t.id}</Link><div className="sub">{t.name}</div></td>
                      <td className="muted" style={{ width: 150 }}>{t.tactics.map(stage).join(", ")}</td>
                      <td className="prose" style={{ fontSize: 13 }}>{t.how}</td>
                      <td style={{ width: 90 }}>{t.seen_here ? <span className="hot">seen</span> : t.detectable ? <span className="faint">would see</span> : <span className="faint">-</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <div className="grid section">
            <Section title="their tools" className="span-6"><NamedLinks items={g.software} /></Section>
            <Section title="real attacks by them" className="span-6"><NamedLinks items={g.cases} /></Section>
          </div>
          <Section title="reports about them" aside={<Link to={`/library?about=${g.id}`}>in the library</Link>} className="section">
            <ReportList reports={g.references} />
          </Section>
          <AttackNotice about={g} />
        </>
      )}
    </div>
  );
}

import { Link, useParams } from "react-router-dom";

import { AttackNotice } from "../components/attack";
import { KillChain } from "../components/incident";
import { NamedLinks, ReportList } from "../components/library";
import { ErrorLine, Loading, PageHead, Section } from "../components/ui";
import type { SoftwareDetail as Software } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import NotFound from "./NotFound";

// one piece of malware or one tool attackers use, what it does, and who uses it
export default function SoftwareDetail() {
  const { id = "" } = useParams();
  const valid = /^S\d{4}$/.test(id);
  const query = useQuery<Software>(valid ? `/software/${id}` : null);
  const s = query.data;
  if (!valid || query.missing) return <NotFound what="software" back={["/library", "the library"]} hint="software ids look like S0154." />;
  return (
    <div className="page">
      <PageHead title={s?.name ?? "software"}
        meta={s ? <>{s.id.toLowerCase()} / {s.type === "malware" ? "malware" : "a tool, often a legitimate one"}{s.platforms.length > 0 && ` / ${s.platforms.join(", ")}`}</> : "loading"}
        actions={s && <a className="btn" href={s.url} target="_blank" rel="noreferrer">on attack.mitre.org</a>} />
      {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
      {!s && query.loading && <Loading rows={6} />}
      {s && (
        <>
          <Section title="what it is">
            <p className="prose">{s.description}</p>
            {s.aliases.length > 0 && <p className="muted">also called {s.aliases.join(", ")}</p>}
            <KillChain tactics={[...new Set(s.techniques.flatMap((t) => t.tactics))]} />
          </Section>
          <Section title="what it can do" aside={`${s.techniques.length} techniques`} className="section">
            <div className="chips">
              {s.techniques.map((t) => (
                <Link key={t.id} to={`/attack/${t.id}`} className={t.seen_here ? "chip live" : "chip"} title={t.seen_here ? "seen here" : undefined}>
                  {t.id} {t.name}
                </Link>
              ))}
            </div>
          </Section>
          <Section title="used by" className="section"><NamedLinks items={s.groups} /></Section>
          <Section title="reports about it" className="section"><ReportList reports={s.references} /></Section>
          <AttackNotice about={s} />
        </>
      )}
    </div>
  );
}

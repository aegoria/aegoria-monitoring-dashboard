import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { ErrorLine, PageHead, Section } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtDateTime, fmtNumber, fmtScore } from "../lib/format";
import type { ImportRow, SystemState } from "../lib/types";
import { useQuery } from "../lib/useQuery";

// logs from other machines, and for admins the button that takes them out again. asks once before it does
function Imports() {
  const { can } = useAuth();
  const list = useQuery<ImportRow[]>("/imports");
  const [asking, setAsking] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const remove = async (source: string) => {
    setBusy(true);
    setError(null);
    try {
      await api.delete(`/imports/${source}`);
      setAsking(null);
      list.reload();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <p className="muted" style={{ marginTop: 0 }}>
        logs from another machine, brought in with <code>./aegoria import</code>. they are tagged, the model does not learn from
        them, and they can be taken out again without touching anything else.
      </p>
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {error && <ErrorLine message={error} />}
      {list.data && list.data.length === 0 && <p className="faint">nothing imported.</p>}
      {list.data && list.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>source</th><th className="num">incidents</th><th className="num">events</th><th>logs from</th><th>imported</th><th /></tr></thead>
            <tbody>
              {list.data.map((r) => (
                <tr key={r.source}>
                  <td className="mono"><Link to={`/incidents?status=all&kind=all&source=${r.source}`}>{r.source}</Link></td>
                  <td className="mono num">{fmtNumber(r.incidents)}</td>
                  <td className="mono num">{fmtNumber(r.events)}</td>
                  <td className="mono muted">{fmtDateTime(r.first_seen)} to {fmtDateTime(r.last_seen)}</td>
                  <td className="mono muted">{fmtDateTime(r.imported_at)}</td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    {asking === r.source ? (
                      <>
                        <span className="label" style={{ marginRight: 10 }}>remove all of it?</span>
                        <button className="btn" disabled={busy} onClick={() => setAsking(null)}>keep</button>{" "}
                        <button className="btn primary" disabled={busy} onClick={() => remove(r.source)}>remove</button>
                      </>
                    ) : can("admin") && (
                      <button className="btn" onClick={() => setAsking(r.source)}>remove</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

// where outside data comes from, and the terms it is used under
const SOURCES = [
  { name: "mitre att&ck 20.1", url: "https://attack.mitre.org", use: "techniques, defenses and the real attacks on the cases page. shipped with the dashboard",
    terms: "free to use and share with mitre's notice", termsUrl: "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/" },
  { name: "secrepo auth.log", url: "https://www.secrepo.com", use: "a real server under attack, 86,839 lines from 2014. downloaded only when you run ./aegoria import secrepo",
    terms: "cc by 4.0, mike sconzo", termsUrl: "https://creativecommons.org/licenses/by/4.0/" }
];

const HEALTH: Record<string, string> = {
  HEALTHY: "recognizes known attacks",
  WARNING: "recognizes known attacks less well than it should",
  CRITICAL: "no longer recognizes known attacks",
  LEARNING: "still learning what is normal"
};

export default function System() {
  const system = useQuery<SystemState>("/system");
  const { reload } = system;
  const s = system.data;
  const model = s?.ai.model;

  useEffect(() => {
    const id = setInterval(reload, 15_000);
    return () => clearInterval(id);
  }, [reload]);

  const services = [
    { name: "aegoria-rust", up: s?.engine.up, version: s?.engine.version, ms: s?.engine.ms,
      note: s?.engine.stream?.running ? "following the logs live" : "reads, parses and correlates system logs", refused: s?.engine.refused },
    { name: "ai-model", up: s?.ai.up, version: s?.ai.version, ms: s?.ai.ms, note: "judges how unusual each event is", refused: s?.ai.refused },
    { name: "postgres", up: s?.database.up, version: null, ms: null, note: "stores reports, incidents and events", refused: null }
  ];

  return (
    <div className="page">
      <PageHead title="system" meta="services, the model and where data comes from" actions={<button className="btn" onClick={reload}>check again</button>} />
      {system.error && <ErrorLine message={system.error} onRetry={reload} />}

      <div className="table-wrap">
        <table>
          <thead><tr><th>service</th><th>state</th><th>version</th><th className="num">answered in</th><th>job</th></tr></thead>
          <tbody>
            {services.map((v) => (
              <tr key={v.name}>
                <td className="mono" style={{ color: "var(--ink)" }}>{v.name}</td>
                <td>
                  <span className="status-line">
                    <span className={`dot ${v.up === undefined ? "" : v.up ? "up" : "down"}`} />
                    <span className="label">{v.up === undefined ? "checking" : v.up ? "up" : "not reachable"}</span>
                  </span>
                </td>
                <td className="mono">{v.version ?? "-"}</td>
                <td className="mono num">{v.ms === null || v.ms === undefined ? "-" : `${v.ms} ms`}</td>
                <td className="muted" style={{ minWidth: 220 }}>{v.refused ? <span className="hot">does not let the dashboard in: {v.refused}</span> : v.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid section">
        <Section title="the model" className="span-7">
          {!model && (
            <p className="muted">
              {!s ? "checking" : `the ai service ${s.ai.refused ? "does not let the dashboard in" : "is not reachable"}, so its model cannot be checked.`}
            </p>
          )}
          {model && (
            <>
              <dl className="kv">
                <dt>state</dt>
                <dd>{model.frozen ? "frozen: it judges events but does not learn from them" : model.ready ? "learning as events come in" : "waiting for enough events to judge anything"}</dd>
                {model.frozen && <><dt>because</dt><dd>{model.freeze_reason}</dd></>}
                <dt>self test</dt>
                <dd>{model.latest_status ? HEALTH[model.latest_status] ?? model.latest_status.toLowerCase() : "not run yet"}
                  {model.latest_canary !== null && model.ready && <span className="mono faint"> / {fmtScore(model.latest_canary)}</span>}</dd>
                <dt>learned from</dt>
                <dd className="mono">{fmtNumber(model.events_processed)} events <span className="faint">/ remembers {fmtNumber(model.buffer_size)}</span></dd>
              </dl>
              <p className="prose">
                someone who knows the model learns could try to teach it that an attack is normal. so it never learns from anything
                a rule objects to, and it is regularly tested on known attacks.
              </p>
              {model.audits.length > 0 && (
                <div className="table-wrap" style={{ borderTop: 0 }}>
                  <table>
                    <thead><tr><th>tampering check</th><th>verdict</th><th className="num">suspicion</th></tr></thead>
                    <tbody>
                      {[...model.audits].reverse().map((a, n) => (
                        <tr key={n}>
                          <td className="mono">{a.audit_date}</td><td>{a.verdict.toLowerCase()}</td>
                          <td className="mono num">{fmtScore(a.poison_score)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </Section>

        <Section title="getting data in" className="span-5">
          <p className="muted" style={{ marginTop: 0 }}>from the ai-model folder, once with sample logs or continuously with real ones:</p>
          <code className="block">{"python run_aegoria_demo.py --demo\npython run_aegoria_demo.py --watch"}</code>
          <p className="muted">from the aegoria folder, the logs of a real server under attack:</p>
          <code className="block">./aegoria import secrepo</code>
        </Section>
      </div>

      {s?.logs && s.logs.items.length > 0 && (
        <Section title="logs" className="section">
          <p className="muted" style={{ marginTop: 0 }}>
            what each log brought, as of {fmtDateTime(s.logs.at)}, the busiest first. for a log that is followed that is its last day.
          </p>
          <div className="table-wrap">
            <table>
              <thead><tr><th className="num">events a day</th><th>log</th><th className="num">events</th><th className="num">lines read</th></tr></thead>
              <tbody>
                {s.logs.items.map((log) => (
                  <tr key={log.path}>
                    <td className="mono num">{fmtNumber(log.events_per_day)}</td>
                    <td className="mono" style={{ overflowWrap: "anywhere" }}>{log.path}</td>
                    <td className="mono num">{fmtNumber(log.events)}</td>
                    <td className="mono num">{fmtNumber(log.lines)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      <Section title="imports" className="section"><Imports /></Section>

      <Section title="data from elsewhere" className="section">
        <div className="table-wrap" style={{ borderTop: 0 }}>
          <table>
            <thead><tr><th>source</th><th>used for</th><th>terms</th></tr></thead>
            <tbody>
              {SOURCES.map((s) => (
                <tr key={s.name}>
                  <td style={{ width: 200 }}><a href={s.url} target="_blank" rel="noreferrer">{s.name}</a></td>
                  <td className="muted">{s.use}</td>
                  <td style={{ width: 260 }}><a href={s.termsUrl} target="_blank" rel="noreferrer">{s.terms}</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>
    </div>
  );
}

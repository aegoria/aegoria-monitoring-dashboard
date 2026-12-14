import { useEffect } from "react";

import { ErrorLine, PageHead, Section } from "../components/ui";
import { useAuth } from "../lib/auth";
import { fmtDateTime, fmtNumber, fmtScore } from "../lib/format";
import type { SystemState } from "../lib/types";
import { useQuery } from "../lib/useQuery";

interface Me {
  user: { username: string; name: string; role: string };
  expires_at: string;
}

const HEALTH: Record<string, string> = {
  HEALTHY: "recognizes known attacks",
  WARNING: "recognizes known attacks less well than it should",
  CRITICAL: "no longer recognizes known attacks",
  LEARNING: "still learning what is normal"
};

export default function System() {
  const { signOut } = useAuth();
  const system = useQuery<SystemState>("/system");
  const me = useQuery<Me>("/auth/me");
  const { reload } = system;
  const s = system.data;
  const model = s?.ai.model;

  useEffect(() => {
    const id = setInterval(reload, 15_000);
    return () => clearInterval(id);
  }, [reload]);

  const services = [
    { name: "aegoria-rust", up: s?.engine.up, version: s?.engine.version, ms: s?.engine.ms,
      note: s?.engine.stream?.running ? "following the logs live" : "reads, parses and correlates system logs" },
    { name: "ai-model", up: s?.ai.up, version: s?.ai.version, ms: s?.ai.ms, note: "judges how unusual each event is" },
    { name: "postgres", up: s?.database.up, version: null, ms: null, note: "stores reports, incidents and events" }
  ];

  return (
    <div className="page">
      <PageHead title="system" meta="services, model and session" actions={<button className="btn" onClick={reload}>check again</button>} />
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
                <td className="muted">{v.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="grid section">
        <Section title="the model" className="span-7">
          {!model && <p className="muted">{s ? "the ai service is not reachable, so its model cannot be checked." : "checking"}</p>}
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

        <Section title="session" className="span-5">
          <dl className="kv">
            <dt>signed in as</dt>
            <dd>{me.data ? `${me.data.user.name} (${me.data.user.username})` : "-"}</dd>
            <dt>role</dt>
            <dd>{me.data?.user.role ?? "-"}</dd>
            <dt>session ends</dt>
            <dd className="mono">{me.data ? `${fmtDateTime(me.data.expires_at)} utc` : "-"}</dd>
          </dl>
          <button className="btn" style={{ marginTop: 24 }} onClick={signOut}>sign out</button>
        </Section>
      </div>

      <Section title="getting data in" className="section">
        <p className="muted" style={{ marginTop: 0 }}>from the ai-model folder, once with sample logs or continuously with real ones:</p>
        <code className="block">{"python run_aegoria_demo.py --demo\npython run_aegoria_demo.py --watch"}</code>
      </Section>
    </div>
  );
}

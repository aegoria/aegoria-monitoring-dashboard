import { PageHead, Section } from "../components/ui";
import { useAuth } from "../lib/auth";
import { fmtDateTime } from "../lib/format";
import { useQuery } from "../lib/useQuery";

interface Health {
  status: string;
  database: boolean;
}

interface Me {
  user: { username: string; name: string; role: string };
  expires_at: string;
}

const SERVICES = [
  { name: "aegoria-rust", port: 3000, role: "collects, parses and scores system logs" },
  { name: "ai-model", port: 5001, role: "ml scoring, mitre rules, model integrity" },
  { name: "dashboard api", port: 3001, role: "storage, auth and this console's data" }
];

export default function System() {
  const { signOut } = useAuth();
  const health = useQuery<Health>("/health");
  const me = useQuery<Me>("/auth/me");

  return (
    <div className="page">
      <PageHead title="system" meta="services, session and pipeline" />

      <div className="grid">
        <Section title="this console" className="span-5">
          <dl className="kv">
            <dt>api</dt>
            <dd>{health.error ? "unreachable" : health.data ? "reachable" : "checking"}</dd>
            <dt>database</dt>
            <dd>{health.data ? (health.data.database ? "connected" : "unavailable") : "-"}</dd>
            <dt>signed in as</dt>
            <dd>{me.data ? `${me.data.user.name} (${me.data.user.username})` : "-"}</dd>
            <dt>role</dt>
            <dd>{me.data?.user.role ?? "-"}</dd>
            <dt>session ends</dt>
            <dd className="mono">{me.data ? `${fmtDateTime(me.data.expires_at)} utc` : "-"}</dd>
          </dl>
          <button className="btn" style={{ marginTop: 24 }} onClick={signOut}>sign out</button>
        </Section>

        <Section title="pipeline" className="span-7">
          <div className="table-wrap" style={{ borderTop: 0 }}>
            <table>
              <thead>
                <tr><th>service</th><th className="num">port</th><th>job</th></tr>
              </thead>
              <tbody>
                {SERVICES.map((s) => (
                  <tr key={s.name}>
                    <td className="mono" style={{ color: "var(--ink)" }}>{s.name}</td>
                    <td className="mono num">{s.port}</td>
                    <td className="muted">{s.role}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted" style={{ marginTop: 24 }}>
            run a scan end to end from the ai-model folder. the orchestrator posts each report here with the shared
            ingest token, and its timeline and alerts show up across every page.
          </p>
          <code className="block">{`AEGORIA_INGEST_TOKEN=<same as backend> python run_aegoria_demo.py --demo`}</code>
        </Section>
      </div>
    </div>
  );
}

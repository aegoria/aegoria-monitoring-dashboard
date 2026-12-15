import { Link, useNavigate } from "react-router-dom";

import { ActivityChart, RiskTrend, SeverityMeter } from "../components/charts";
import { KillChain } from "../components/incident";
import { Empty, ErrorLine, Loading, PageHead, Section, Severity, Status } from "../components/ui";
import { count, fmtDateTime, fmtNumber, fmtRelative, fmtScore, humanize } from "../lib/format";
import type { ActivityDay, IncidentPage, Summary } from "../lib/types";
import { useQuery } from "../lib/useQuery";

function RiskHero({ summary }: { summary: Summary }) {
  const navigate = useNavigate();
  const report = summary.latest_report;
  if (!report) {
    return (
      <div className="hero">
        <div className="label">latest pipeline report</div>
        <Empty title="nothing analyzed yet">
          send some logs through and the risk score appears here. from the aegoria folder, the sample attack:
        </Empty>
        <code className="block">./aegoria demo</code>
        <p className="muted" style={{ marginTop: 16 }}>
          or a real server under attack: <span className="mono">./aegoria import secrepo</span>
        </p>
      </div>
    );
  }
  return (
    <div className="hero">
      <div style={{ display: "flex", justifyContent: "space-between", gap: 16 }}>
        <span className="label">risk score / {report.status === "live" ? "live" : "latest report"}</span>
        <Link to={`/reports/${report.id}`} className="label">open report #{report.id}</Link>
      </div>
      <div className="risk-number">
        {report.risk_score ?? "-"}
        <small>/100</small>
      </div>
      <div style={{ marginBottom: 24 }}>
        <Severity level={report.risk_level} />
        <span className="label" style={{ marginLeft: 14 }}>{fmtRelative(report.generated_at)}</span>
      </div>
      <dl className="kv">
        <dt>ai verdict</dt>
        <dd>{humanize(report.ai_classification)}</dd>
        <dt>ai score</dt>
        <dd className="mono">
          {fmtScore(report.ai_score)} <span className="faint">confidence {fmtScore(report.ai_confidence)}</span>
        </dd>
        <dt>mitre</dt>
        <dd className="mono">{report.mitre_technique ?? "-"}</dd>
        <dt>events</dt>
        <dd className="mono">{fmtNumber(report.events_processed)}</dd>
      </dl>
      {summary.risk_trend.length > 2 && (
        <div style={{ marginTop: 28 }}>
          <div className="label" style={{ marginBottom: 12 }}>last {summary.risk_trend.length} reports</div>
          <RiskTrend points={summary.risk_trend} onPick={(id) => navigate(`/reports/${id}`)} />
        </div>
      )}
    </div>
  );
}

export default function Overview() {
  const navigate = useNavigate();
  const summary = useQuery<Summary>("/dashboard/summary");
  const activity = useQuery<ActivityDay[]>("/dashboard/activity", { days: 14 });
  const incidents = useQuery<IncidentPage>("/incidents", { status: "active", limit: 6 });

  const s = summary.data;
  const reload = () => {
    summary.reload();
    activity.reload();
    incidents.reload();
  };

  return (
    <div className="page">
      <PageHead
        title="overview"
        meta={s ? (s.last_event_at ? `last event ${fmtDateTime(s.last_event_at)} utc` : "no events yet") : "loading"}
        actions={<button className="btn" onClick={reload}>refresh</button>}
      />

      {summary.error && <ErrorLine message={summary.error} onRetry={summary.reload} />}
      {!s && summary.loading && <Loading rows={6} />}

      {s && (
        <>
          <div className="grid">
            <div className="span-5">
              <RiskHero summary={s} />
            </div>
            <div className="span-7" style={{ display: "flex", flexDirection: "column", gap: 32 }}>
              <div className="stats">
                <div className="stat">
                  <div className="label">active incidents</div>
                  <div className="value">{fmtNumber(s.active_incidents)}</div>
                  <div className="sub">
                    of {fmtNumber(s.incidents)} found
                    {s.background_incidents > 0 && <>, <Link to="/incidents?kind=background">{fmtNumber(s.background_incidents)} background</Link></>}
                  </div>
                </div>
                <div className="stat">
                  <div className="label">events</div>
                  <div className="value">{fmtNumber(s.events)}</div>
                  <div className="sub">{fmtNumber(s.events_last_day)} in the last active day</div>
                </div>
                <div className="stat">
                  <div className="label">open alerts</div>
                  <div className="value">{fmtNumber(s.open_alerts)}</div>
                  <div className="sub">of {fmtNumber(s.alerts)} raised</div>
                </div>
                <div className="stat">
                  <div className="label">devices</div>
                  <div className="value">{fmtNumber(s.devices)}</div>
                  <div className="sub">in {count(s.reports, "report")}</div>
                </div>
              </div>

              <Section title="activity" aside="14 days to the latest event">
                {activity.error && <ErrorLine message={activity.error} onRetry={activity.reload} />}
                {activity.data ? <ActivityChart days={activity.data} /> : !activity.error && <Loading rows={3} />}
              </Section>
            </div>
          </div>

          <div className="grid section">
            <Section title="unresolved alerts" className="span-4">
              <SeverityMeter counts={s.alerts_by_severity} />
            </Section>

            <Section title="active incidents" aside={<Link to="/incidents">all incidents</Link>} className="span-8">
              {incidents.error && <ErrorLine message={incidents.error} onRetry={incidents.reload} />}
              {incidents.data && incidents.data.items.length === 0 && <p className="muted">nothing active. good.</p>}
              {incidents.data && incidents.data.items.length > 0 && (
                <div className="table-wrap" style={{ borderTop: 0 }}>
                  <table>
                    <tbody>
                      {incidents.data.items.map((i) => (
                        <tr key={i.id} className="clickable" tabIndex={0} onClick={() => navigate(`/incidents/${i.id}`)}
                          onKeyDown={(e) => e.key === "Enter" && navigate(`/incidents/${i.id}`)}>
                          <td style={{ width: 120 }}><Severity level={i.severity} /></td>
                          <td className="mono num" style={{ width: 50 }}>{i.score}</td>
                          <td className="truncate">{i.title}</td>
                          <td style={{ width: 130 }}><KillChain tactics={i.tactics} compact /></td>
                          <td style={{ width: 120 }}><Status status={i.status} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
          </div>

          {s.latest_report?.recommendations && s.latest_report.recommendations.length > 0 && (
            <div className="grid section">
              <Section title="recommended next steps" aside={`from report #${s.latest_report.id}`} className="span-8">
                <ol className="numbered">
                  {s.latest_report.recommendations.slice(0, 6).map((r) => <li key={r}>{r}</li>)}
                </ol>
              </Section>
              <Section title="ai explanation" className="span-4">
                <p className="prose" style={{ marginTop: 0 }}>{s.latest_report.explanation ?? "-"}</p>
              </Section>
            </div>
          )}
        </>
      )}
    </div>
  );
}

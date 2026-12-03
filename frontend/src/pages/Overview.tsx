import { Link, useNavigate } from "react-router-dom";

import { ActivityChart, SeverityMeter } from "../components/charts";
import { Empty, ErrorLine, Loading, PageHead, Section, Severity, Status } from "../components/ui";
import { fmtDateTime, fmtNumber, fmtRelative, fmtScore, humanize } from "../lib/format";
import type { ActivityDay, AlertPage, Summary } from "../lib/types";
import { useQuery } from "../lib/useQuery";

function RiskHero({ summary }: { summary: Summary }) {
  const report = summary.latest_report;
  if (!report) {
    return (
      <div className="hero">
        <div className="label">latest pipeline report</div>
        <Empty title="no pipeline report yet">
          run the pipeline once and the risk readout appears here. from the ai-model folder:
        </Empty>
        <code className="block">python run_aegoria_demo.py --demo</code>
      </div>
    );
  }
  return (
    <div className="hero">
      <div style={{ display: "flex", justifyContent: "space-between", gap: 16 }}>
        <span className="label">risk score / latest report</span>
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
    </div>
  );
}

export default function Overview() {
  const navigate = useNavigate();
  const summary = useQuery<Summary>("/dashboard/summary");
  const activity = useQuery<ActivityDay[]>("/dashboard/activity", { days: 14 });
  const alerts = useQuery<AlertPage>("/alerts", { status: "open", limit: 6 });

  const s = summary.data;
  const reload = () => {
    summary.reload();
    activity.reload();
    alerts.reload();
  };

  return (
    <div className="page">
      <PageHead
        title="overview"
        meta={s ? `last event ${fmtDateTime(s.last_event_at)} utc` : "loading"}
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
                  <div className="label">devices</div>
                  <div className="value">{fmtNumber(s.devices)}</div>
                  <div className="sub">seen in telemetry</div>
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
                  <div className="label">reports</div>
                  <div className="value">{fmtNumber(s.reports)}</div>
                  <div className="sub">pipeline runs stored</div>
                </div>
              </div>

              <Section title="activity" aside="14 days to the latest event">
                {activity.error && <ErrorLine message={activity.error} onRetry={activity.reload} />}
                {activity.data ? <ActivityChart days={activity.data} /> : !activity.error && <Loading rows={3} />}
              </Section>
            </div>
          </div>

          <div className="grid section">
            <Section title="unresolved by severity" className="span-4">
              <SeverityMeter counts={s.alerts_by_severity} />
            </Section>

            <Section title="open alerts" aside={<Link to="/alerts">all alerts</Link>} className="span-8">
              {alerts.error && <ErrorLine message={alerts.error} onRetry={alerts.reload} />}
              {alerts.data && alerts.data.items.length === 0 && <p className="muted">nothing open. good.</p>}
              {alerts.data && alerts.data.items.length > 0 && (
                <div className="table-wrap" style={{ borderTop: 0 }}>
                  <table>
                    <tbody>
                      {alerts.data.items.map((a) => (
                        <tr key={a.id} className="clickable" onClick={() => navigate(`/alerts?focus=${a.id}`)}>
                          <td style={{ width: 130 }}><Severity level={a.severity} /></td>
                          <td className="truncate">{a.title}</td>
                          <td className="mono">{a.device_id ?? "-"}</td>
                          <td className="mono muted" style={{ width: 170 }}>{fmtDateTime(a.created_at)}</td>
                          <td style={{ width: 90 }}><Status status={a.status} /></td>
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

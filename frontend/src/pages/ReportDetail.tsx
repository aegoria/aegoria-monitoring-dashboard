import { Link, useParams } from "react-router-dom";

import { DistributionBars } from "../components/charts";
import { ErrorLine, Loading, PageHead, Section, Severity, Status } from "../components/ui";
import { count, downloadFile, eventName, fmtDateTime, fmtNumber, fmtScore, humanize } from "../lib/format";
import type { ReportDetail as Report } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import NotFound from "./NotFound";

const TIMELINE_LIMIT = 300;

export default function ReportDetail() {
  const { id = "" } = useParams();
  const valid = /^\d+$/.test(id);
  const report = useQuery<Report>(valid ? `/reports/${id}` : null);

  if (!valid || report.missing) return <NotFound what="report" back={["/reports", "all reports"]} hint="report ids are numbers, like /reports/3." />;

  const r = report.data;
  const p = r?.payload ?? {};
  const ai = p.ai_analysis ?? {};
  const threats = p.detected_threats ?? {};
  const timeline = p.attack_timeline?.events ?? [];
  const distribution = Object.entries(p.event_distribution ?? {}).sort((a, b) => b[1] - a[1]);
  const sources = Object.entries(p.top_source_ips ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 8);

  return (
    <div className="page">
      <PageHead
        title={r ? `report #${r.id}` : "report"}
        meta={r ? `${r.report_name} / generated ${fmtDateTime(r.generated_at)} utc` : "loading"}
        actions={
          <>
            <Link className="btn" to="/reports">all reports</Link>
            {r && (
              <button className="btn"
                onClick={() => downloadFile(`${r.report_name}.json`, JSON.stringify(r.payload, null, 2), "application/json")}>
                download json
              </button>
            )}
          </>
        }
      />

      {report.error && <ErrorLine message={report.error} onRetry={report.reload} />}
      {!r && report.loading && <Loading rows={8} />}

      {r && (
        <>
          <div className="grid">
            <div className="span-5 hero">
              <span className="label">rust engine / risk score</span>
              <div className="risk-number">{r.risk_score ?? "-"}<small>/100</small></div>
              <Severity level={r.risk_level} />
              <dl className="kv" style={{ marginTop: 24 }}>
                <dt>events</dt>
                <dd className="mono">{fmtNumber(p.events_processed)}</dd>
                <dt>throughput</dt>
                <dd className="mono">{fmtNumber(Math.round(p.pipeline_metrics?.events_per_second ?? 0))} events/s</dd>
                <dt>latency</dt>
                <dd className="mono">{fmtNumber(p.pipeline_metrics?.pipeline_latency_ms)} ms</dd>
              </dl>
            </div>

            <div className="span-7">
              <Section title="ai analysis" aside={ai.model_version ? `model ${ai.model_version}` : undefined}>
                <dl className="kv">
                  <dt>verdict</dt>
                  <dd style={{ fontSize: 18 }}>{humanize(ai.ai_threat_classification)}</dd>
                  <dt>threat score</dt>
                  <dd className="mono">{fmtScore(ai.ai_threat_score)}</dd>
                  <dt>confidence</dt>
                  <dd className="mono">{fmtScore(ai.confidence_score)}</dd>
                  <dt>mitre</dt>
                  <dd className="mono">{ai.primary_mitre_technique ?? "-"}</dd>
                  <dt>alerts raised</dt>
                  <dd className="mono">
                    {Array.isArray(ai.alerts) ? <Link to={`/alerts?status=all`}>{ai.alerts.length}</Link> : "-"}
                  </dd>
                  <dt>vectors</dt>
                  <dd className="chips">
                    {(ai.top_attack_vectors ?? []).map((v) => <span key={v} className="chip">{humanize(v)}</span>)}
                  </dd>
                </dl>
                {ai.explanation && <p className="prose" style={{ marginTop: 20 }}>{ai.explanation}</p>}
              </Section>
            </div>
          </div>

          {(p.incidents ?? []).length > 0 && (
            <Section title="incidents" aside={`${p.incidents!.length} in this report`} className="section">
              <div className="table-wrap" style={{ borderTop: 0 }}>
                <table>
                  <tbody>
                    {p.incidents!.map((i) => {
                      const link = r.incident_links[i.id];
                      return (
                        <tr key={i.id}>
                          <td style={{ width: 120 }}><Severity level={i.severity} /></td>
                          <td className="mono num" style={{ width: 60 }}>{i.score}</td>
                          <td>{link ? <Link to={`/incidents/${link.id}`}>{i.title}</Link> : i.title}</td>
                          <td className="mono muted" style={{ width: 170 }}>{fmtDateTime(i.first_seen)}</td>
                          <td style={{ width: 130 }}>{link ? <Status status={link.status} /> : <span className="faint">merged</span>}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Section>
          )}

          <div className="grid section">
            <Section title="detected threats" className="span-5">
              <dl className="kv">
                <dt>login bursts</dt>
                <dd className="mono">{fmtNumber(threats.failed_login_bursts)}</dd>
                <dt>escalations</dt>
                <dd className="mono">{fmtNumber(threats.privilege_escalations)}</dd>
                <dt>offensive tools</dt>
                <dd className="chips">
                  {(threats.suspicious_processes ?? []).length
                    ? threats.suspicious_processes!.map((t) => <span key={t} className="chip">{t}</span>)
                    : <span className="faint">none</span>}
                </dd>
                <dt>network</dt>
                <dd>{(threats.network_anomalies ?? []).join(", ") || <span className="faint">none</span>}</dd>
              </dl>
              {(p.correlation_findings ?? []).length > 0 && (
                <>
                  <div className="section-head" style={{ marginTop: 28 }}><h2>correlations</h2></div>
                  <ol className="numbered">{p.correlation_findings!.map((c) => <li key={c}>{c}</li>)}</ol>
                </>
              )}
            </Section>

            <Section title="recommendations" className="span-7">
              <ol className="numbered">
                {(p.recommendations ?? []).map((rec) => <li key={rec}>{rec}</li>)}
              </ol>
            </Section>
          </div>

          <div className="grid section">
            <Section title="event mix" className="span-6">
              <DistributionBars data={distribution} label={eventName} />
            </Section>
            <Section title="top source addresses" className="span-6">
              <DistributionBars data={sources} />
            </Section>
          </div>

          <Section title="attack timeline" className="section"
            aside={timeline.length > TIMELINE_LIMIT ? `first ${TIMELINE_LIMIT} of ${timeline.length}` : count(timeline.length, "event")}>
            <ol className="timeline">
              {timeline.slice(0, TIMELINE_LIMIT).map((ev, i) => (
                <li key={`${ev.timestamp}-${i}`}>
                  <span className="mono muted">{fmtDateTime(ev.timestamp)}</span>
                  <Severity level={ev.severity} />
                  <span>
                    {ev.description}
                    {ev.hostname && <span className="faint mono"> / {ev.hostname}</span>}
                  </span>
                </li>
              ))}
            </ol>
          </Section>
        </>
      )}
    </div>
  );
}

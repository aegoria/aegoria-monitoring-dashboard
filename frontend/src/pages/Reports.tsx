import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { Empty, ErrorLine, Loading, PageHead, Pager, Severity } from "../components/ui";
import { fmtDateTime, fmtNumber, fmtScore, humanize } from "../lib/format";
import type { Page, ReportRow } from "../lib/types";
import { useQuery } from "../lib/useQuery";

const LIMIT = 25;

export default function Reports() {
  const navigate = useNavigate();
  const [offset, setOffset] = useState(0);
  const list = useQuery<Page<ReportRow>>("/reports", { limit: LIMIT, offset });

  return (
    <div className="page">
      <PageHead title="reports" meta={list.data ? `${list.data.total} pipeline runs / newest first` : "loading"} />

      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={6} />}
      {list.data && list.data.items.length === 0 && (
        <div>
          <Empty title="no pipeline runs stored yet">
            each run of the orchestrator stores one report here, with its timeline and ai alerts. from the ai-model folder:
          </Empty>
          <code className="block">python run_aegoria_demo.py --demo</code>
        </div>
      )}

      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>report</th>
                  <th>generated (utc)</th>
                  <th className="num">risk</th>
                  <th>level</th>
                  <th>ai verdict</th>
                  <th className="num">ai score</th>
                  <th className="num">incidents</th>
                  <th className="num">events</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((r) => (
                  <tr key={r.id} className="clickable" tabIndex={0}
                    onClick={() => navigate(`/reports/${r.id}`)}
                    onKeyDown={(e) => e.key === "Enter" && navigate(`/reports/${r.id}`)}>
                    <td className="mono" style={{ color: "var(--ink)" }}>#{r.id} <span className="faint">{r.report_name}</span>{r.status === "live" && <span className="chip live">live</span>}</td>
                    <td className="mono muted">{fmtDateTime(r.generated_at)}</td>
                    <td className="mono num" style={{ fontSize: 16 }}>{r.risk_score ?? "-"}</td>
                    <td><Severity level={r.risk_level} /></td>
                    <td>{humanize(r.ai_classification)}</td>
                    <td className="mono num">{fmtScore(r.ai_score)}</td>
                    <td className="mono num">{fmtNumber(r.incidents)}</td>
                    <td className="mono num">{fmtNumber(r.events_processed)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
        </>
      )}
    </div>
  );
}

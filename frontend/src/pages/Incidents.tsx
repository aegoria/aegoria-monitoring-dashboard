import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { KillChain } from "../components/incident";
import { Empty, ErrorLine, Loading, PageHead, Pager, Segmented, Severity, Status } from "../components/ui";
import { fmtDateTime, fmtNumber } from "../lib/format";
import type { IncidentPage, IncidentStatus } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const LIMIT = 25;
type Filter = IncidentStatus | "active" | "all";

export default function Incidents() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const status = (params.get("status") ?? "active") as Filter;
  const severity = params.get("severity") ?? "";
  const technique = params.get("technique") ?? "";
  const device = params.get("device") ?? "";
  const source = params.get("source") ?? "";
  // strangers who only guessed are left out unless asked for
  const kind = params.get("kind") ?? "attacks";
  const [search, setSearch] = useState(params.get("q") ?? "");
  const q = useDebounced(search);
  const [offset, setOffset] = useState(0);

  const list = useQuery<IncidentPage>("/incidents", {
    status: status === "all" ? undefined : status, severity, technique, device, source, q, limit: LIMIT, offset,
    kind: kind === "all" ? undefined : kind
  });
  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
    setOffset(0);
  };
  const counts = list.data?.by_status ?? {};
  const sum = (...names: IncidentStatus[]) => names.reduce((n, name) => n + (counts[name] ?? 0), 0);

  return (
    <div className="page">
      <PageHead title="incidents" meta={list.data ? `${list.data.total} matching / most serious first` : "loading"} />

      <div className="toolbar">
        <Segmented<Filter> label="status" value={status} onChange={(v) => update("status", v === "active" ? "" : v)}
          options={[
            { value: "active", label: "active", count: sum("open", "investigating") },
            { value: "resolved", label: "resolved", count: sum("resolved") },
            { value: "dismissed", label: "dismissed", count: sum("dismissed") },
            { value: "all", label: "all", count: sum("open", "investigating", "resolved", "dismissed") }
          ]} />
        <select className="select" value={severity} onChange={(e) => update("severity", e.target.value)} aria-label="severity">
          <option value="">any severity</option>
          {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="select" value={kind} onChange={(e) => update("kind", e.target.value === "attacks" ? "" : e.target.value)} aria-label="kind">
          <option value="attacks">attacks</option>
          <option value="background">background guessing</option>
          <option value="all">attacks and background</option>
        </select>
        <input className="input grow" placeholder="search title, address or user" value={search}
          onChange={(e) => { setSearch(e.target.value); setOffset(0); }} aria-label="search incidents" />
        {([["technique", technique], ["device", device], ["source", source]] as const).map(([key, value]) => value && (
          <button key={key} className="chip" onClick={() => update(key, "")}>{key} {value} ×</button>
        ))}
      </div>

      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && list.data.items.length === 0 && (
        sum("open", "investigating", "resolved", "dismissed") === 0
          ? <Empty title="no incidents yet">they appear as soon as the pipeline finds something. until then, all is quiet.</Empty>
          : <Empty title="no incidents match">try another status or clear the filters.</Empty>
      )}

      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>severity</th>
                  <th className="num">score</th>
                  <th>incident</th>
                  <th>stages</th>
                  <th className="num">events</th>
                  <th>last seen (utc)</th>
                  <th>status</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((i) => (
                  <tr key={i.id} className="clickable tall" tabIndex={0} onClick={() => navigate(`/incidents/${i.id}`)}
                    onKeyDown={(e) => e.key === "Enter" && navigate(`/incidents/${i.id}`)}>
                    <td style={{ width: 120 }}><Severity level={i.severity} /></td>
                    <td className="mono num" style={{ width: 60, fontSize: 18, color: "var(--ink)" }}>{i.score}</td>
                    <td className="fill">
                      {i.title}
                      {(i.background || i.source) && (
                        <span className="label" style={{ marginLeft: 10 }}>
                          {[i.background && "background", i.source && `imported: ${i.source}`].filter(Boolean).join(" / ")}
                        </span>
                      )}
                      <div className="sub truncate">{i.summary}</div>
                    </td>
                    <td style={{ width: 150 }}><KillChain tactics={i.tactics} compact /></td>
                    <td className="mono num" style={{ width: 70 }}>{fmtNumber(i.event_count)}</td>
                    <td className="mono muted" style={{ width: 170 }}>{fmtDateTime(i.last_seen)}</td>
                    <td style={{ width: 130 }}><Status status={i.status} /></td>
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

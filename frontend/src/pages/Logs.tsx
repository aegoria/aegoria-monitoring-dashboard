import { Fragment, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { DetailList, Empty, ErrorLine, Loading, PageHead, Pager, Severity } from "../components/ui";
import { count, eventName, fmtDateTime } from "../lib/format";
import type { Facets, LogEntry, Page } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const LIMIT = 50;

export default function Logs() {
  const [params, setParams] = useSearchParams();
  const device = params.get("device") ?? "";
  const eventType = params.get("event_type") ?? "";
  const severity = params.get("severity") ?? "";
  const [search, setSearch] = useState(params.get("q") ?? "");
  const q = useDebounced(search);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<number | null>(null);

  const facets = useQuery<Facets>("/logs/facets");
  const list = useQuery<Page<LogEntry>>("/logs", { device, event_type: eventType, severity, q, limit: LIMIT, offset });

  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
    setOffset(0);
  };

  const filtered = Boolean(device || eventType || severity || q);

  return (
    <div className="page">
      <PageHead
        title="logs"
        meta={list.data ? `${count(list.data.total, "event")}${filtered ? " matching" : ""} / newest first` : "loading"}
        actions={
          filtered && (
            <button className="btn" onClick={() => { setSearch(""); setParams({}, { replace: true }); }}>
              clear filters
            </button>
          )
        }
      />

      <div className="toolbar">
        <input className="input grow" placeholder="search message, device or type" value={search}
          onChange={(e) => { setSearch(e.target.value); setOffset(0); }} aria-label="search logs" />
        <select className="select" value={device} onChange={(e) => update("device", e.target.value)} aria-label="device">
          <option value="">every device</option>
          {facets.data?.devices.map((d) => <option key={d.value} value={d.value}>{d.value}</option>)}
        </select>
        <select className="select" value={eventType} onChange={(e) => update("event_type", e.target.value)} aria-label="event type">
          <option value="">every type</option>
          {facets.data?.event_types.map((t) => (
            <option key={t.value} value={t.value}>{eventName(t.value)} ({t.count})</option>
          ))}
        </select>
        <select className="select" value={severity} onChange={(e) => update("severity", e.target.value)} aria-label="severity">
          <option value="">any severity</option>
          {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={10} />}
      {list.data && list.data.items.length === 0 && (
        <Empty title={filtered ? "no events match" : "no events yet"}>
          {filtered ? "loosen the filters to see more." : "run the pipeline to ingest telemetry."}
        </Empty>
      )}

      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>time (utc)</th>
                  <th>severity</th>
                  <th>type</th>
                  <th>device</th>
                  <th>summary</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((log) => (
                  <Fragment key={log.id}>
                    <tr className={`clickable ${open === log.id ? "selected" : ""}`} tabIndex={0}
                      aria-expanded={open === log.id}
                      onClick={() => setOpen(open === log.id ? null : log.id)}
                      onKeyDown={(e) => e.key === "Enter" && setOpen(open === log.id ? null : log.id)}>
                      <td className="mono muted" style={{ width: 170 }}>{fmtDateTime(log.timestamp)}</td>
                      <td style={{ width: 130 }}><Severity level={log.severity} /></td>
                      <td style={{ width: 180 }}>{eventName(log.event_type)}</td>
                      <td className="mono" style={{ width: 140 }}>{log.device_id ?? "-"}</td>
                      <td className="truncate muted" title={log.summary ?? ""}>{log.summary}</td>
                    </tr>
                    {open === log.id && (
                      <tr className="expand">
                        <td colSpan={5}>
                          <p style={{ margin: "0 0 18px" }}>{log.summary}</p>
                          <DetailList details={log.details} />
                          <p className="label" style={{ marginTop: 18 }}>
                            log #{log.id}{log.report_id ? ` / from pipeline report #${log.report_id}` : " / seed data"}
                          </p>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={(o) => { setOffset(o); setOpen(null); }} />
        </>
      )}
    </div>
  );
}

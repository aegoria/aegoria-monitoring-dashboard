import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { DetailList, Drawer, Empty, ErrorLine, Loading, PageHead, Pager, Reasons, Segmented, Severity, Status } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { csvEscape, downloadFile, fmtDateTime, fmtScore } from "../lib/format";
import type { Alert, AlertPage, AlertStatus } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const LIMIT = 50;
const PER_REQUEST = 500;
const SOURCES = { ENGINE: "rust engine", RULE: "ai service rule", MODEL: "the model alone, no rule matched" };
type StatusFilter = AlertStatus | "all";

function AlertDrawer({ alert, onClose, onChanged }: { alert: Alert; onClose: () => void; onChanged: (a: Alert) => void }) {
  const { can } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const setStatus = async (status: AlertStatus) => {
    setBusy(true);
    setError(null);
    try {
      onChanged(await api.patch<Alert>(`/alerts/${alert.id}/status`, { status }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      onClose={onClose}
      label={<>alert #{alert.id} / <Severity level={alert.severity} /></>}
      title={alert.title ?? "alert"}
      footer={can("analyst") && (
        <>
          {alert.status !== "acknowledged" && alert.status !== "resolved" && (
            <button className="btn" disabled={busy} onClick={() => setStatus("acknowledged")}>acknowledge</button>
          )}
          {alert.status !== "resolved" ? (
            <button className="btn primary" disabled={busy} onClick={() => setStatus("resolved")}>resolve</button>
          ) : (
            <button className="btn" disabled={busy} onClick={() => setStatus("open")}>reopen</button>
          )}
        </>
      )}
    >
      <dl className="kv" style={{ marginBottom: 28 }}>
        <dt>status</dt>
        <dd><Status status={alert.status} /></dd>
        <dt>score</dt>
        <dd className="mono">{fmtScore(alert.score)}</dd>
        <dt>raised</dt>
        <dd className="mono">{fmtDateTime(alert.created_at)} utc</dd>
        {alert.updated_at && (
          <>
            <dt>updated</dt>
            <dd className="mono">{fmtDateTime(alert.updated_at)} utc</dd>
          </>
        )}
        <dt>device</dt>
        <dd className="mono">
          {alert.device_id ? <Link to={`/logs?device=${encodeURIComponent(alert.device_id)}`}>{alert.device_id}</Link> : "-"}
        </dd>
        {alert.incident_id && (
          <>
            <dt>incident</dt>
            <dd><Link to={`/incidents/${alert.incident_id}`}>{alert.incident_title}</Link></dd>
          </>
        )}
        {alert.analysis?.source && (
          <>
            <dt>raised by</dt>
            <dd>{SOURCES[alert.analysis.source]}</dd>
          </>
        )}
        {alert.report_id && (
          <>
            <dt>report</dt>
            <dd className="mono"><Link to={`/reports/${alert.report_id}`}>#{alert.report_id}</Link></dd>
          </>
        )}
      </dl>

      <div className="section-head"><h2>what happened</h2></div>
      <p className="prose">{alert.description ?? "no description."}</p>

      {(alert.analysis?.reasons?.length ?? 0) > 0 && (
        <>
          <div className="section-head" style={{ marginTop: 28 }}>
            <h2>what the model noticed</h2>
            <span className="label">{alert.analysis?.model_agrees ? "unusual" : "not unusual enough on its own"} / {fmtScore(alert.analysis?.anomaly_score)}</span>
          </div>
          <Reasons reasons={alert.analysis?.reasons} />
        </>
      )}
      {(alert.analysis?.actions?.length ?? 0) > 0 && (
        <>
          <div className="section-head" style={{ marginTop: 28 }}><h2>what to do</h2></div>
          <ol className="numbered">{alert.analysis?.actions?.map((a) => <li key={a}>{a}</li>)}</ol>
        </>
      )}

      <div className="section-head" style={{ marginTop: 28 }}>
        <h2>source event</h2>
        {(alert.analysis?.event_count ?? 0) > 1 && <span className="label">first of {alert.analysis?.event_count}</span>}
      </div>
      <DetailList details={alert.details} />

      {error && <div style={{ marginTop: 20 }}><ErrorLine message={error} /></div>}
    </Drawer>
  );
}

export default function Alerts() {
  const [params, setParams] = useSearchParams();
  const status = (params.get("status") ?? "open") as StatusFilter;
  const severity = params.get("severity") ?? "";
  const device = params.get("device") ?? "";
  const focus = params.get("focus");
  const [search, setSearch] = useState(params.get("q") ?? "");
  const q = useDebounced(search);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Alert | null>(null);
  // how many the export has so far, null when there is none
  const [exported, setExported] = useState<number | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    next.delete("focus");
    setParams(next, { replace: true });
    setOffset(0);
  };

  const filters = { status: status === "all" ? undefined : status, severity, device, q };
  const list = useQuery<AlertPage>("/alerts", { ...filters, limit: LIMIT, offset });

  // deep link from the overview: open the drawer for ?focus=id
  useEffect(() => {
    if (!focus) return;
    api.get<Alert>(`/alerts/${encodeURIComponent(focus)}`).then(setSelected).catch(() => {});
  }, [focus]);

  const onChanged = (updated: Alert) => {
    setSelected(updated);
    list.reload();
  };

  const exportCsv = async () => {
    const alerts = new Map<number, Alert>();
    setExported(0);
    setExportError(null);
    try {
      for (let at = 0, total = 1; at < total; at += PER_REQUEST) {
        const page = await api.get<AlertPage>("/alerts", { ...filters, limit: PER_REQUEST, offset: at });
        total = page.total;
        for (const a of page.items) alerts.set(a.id, a);
        setExported(alerts.size);
      }
      const head = ["id", "severity", "status", "title", "device", "score", "created_at", "description"];
      const rows = [...alerts.values()].map((a) =>
        [a.id, a.severity, a.status, a.title, a.device_id, a.score, a.created_at, a.description].map(csvEscape).join(",")
      );
      downloadFile(`aegoria-alerts-${new Date().toISOString().slice(0, 10)}.csv`, [head.join(","), ...rows].join("\n"), "text/csv");
    } catch (err) {
      setExportError((err as Error).message);
    } finally {
      setExported(null);
    }
  };

  const counts = list.data?.by_status ?? {};
  const allCount = (counts.open ?? 0) + (counts.acknowledged ?? 0) + (counts.resolved ?? 0);

  return (
    <div className="page">
      <PageHead
        title="alerts"
        meta={list.data ? `${list.data.total} matching / open first, most severe first` : "loading"}
        actions={
          <button className="btn" onClick={exportCsv} disabled={!list.data?.total || exported !== null}>
            {exported ? `${exported} so far` : "export csv"}
          </button>
        }
      />
      {exportError && <ErrorLine message={`the export stopped: ${exportError}`} onRetry={exportCsv} />}

      <div className="toolbar">
        <Segmented<StatusFilter>
          label="status"
          value={status}
          onChange={(v) => update("status", v === "open" ? "" : v)}
          options={[
            { value: "open", label: "open", count: counts.open ?? 0 },
            { value: "acknowledged", label: "acknowledged", count: counts.acknowledged ?? 0 },
            { value: "resolved", label: "resolved", count: counts.resolved ?? 0 },
            { value: "all", label: "all", count: allCount }
          ]}
        />
        <select className="select" value={severity} onChange={(e) => update("severity", e.target.value)} aria-label="severity">
          <option value="">any severity</option>
          {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <input className="input grow" placeholder="search title or description" value={search}
          onChange={(e) => { setSearch(e.target.value); setOffset(0); }} aria-label="search alerts" />
        {device && (
          <button className="chip" onClick={() => update("device", "")}>
            device {device} ×
          </button>
        )}
      </div>

      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && list.data.items.length === 0 && (
        <Empty title="no alerts match">try another status or clear the filters.</Empty>
      )}

      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>severity</th>
                  <th>alert</th>
                  <th>device</th>
                  <th className="num">score</th>
                  <th>raised (utc)</th>
                  <th>status</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((a) => (
                  <tr key={a.id} className={`clickable ${selected?.id === a.id ? "selected" : ""}`}
                    onClick={() => setSelected(a)} tabIndex={0}
                    onKeyDown={(e) => e.key === "Enter" && setSelected(a)}>
                    <td style={{ width: 130 }}><Severity level={a.severity} /></td>
                    <td className="truncate" title={a.description ?? ""}>{a.title}</td>
                    <td className="mono">{a.device_id ?? "-"}</td>
                    <td className="mono num">{fmtScore(a.score)}</td>
                    <td className="mono muted">{fmtDateTime(a.created_at)}</td>
                    <td><Status status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
        </>
      )}

      {selected && (
        <AlertDrawer
          alert={selected}
          onChanged={onChanged}
          onClose={() => {
            setSelected(null);
            if (focus) update("focus", "");
          }}
        />
      )}
    </div>
  );
}

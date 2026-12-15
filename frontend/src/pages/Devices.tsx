import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { Empty, ErrorLine, Loading, PageHead } from "../components/ui";
import { fmtDateTime, fmtNumber, fmtRelative } from "../lib/format";
import type { Device } from "../lib/types";
import { useQuery } from "../lib/useQuery";

export default function Devices() {
  const navigate = useNavigate();
  const list = useQuery<Device[]>("/devices");
  const [search, setSearch] = useState("");

  const rows = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!list.data || !term) return list.data ?? [];
    return list.data.filter((d) =>
      [d.id, d.hostname, d.os_type, d.last_ip].some((v) => v?.toLowerCase().includes(term))
    );
  }, [list.data, search]);

  const withAlerts = list.data?.filter((d) => d.open_alerts > 0).length ?? 0;

  return (
    <div className="page">
      <PageHead
        title="devices"
        meta={list.data ? `${list.data.length} seen / ${withAlerts} with open alerts` : "loading"}
      />

      <div className="toolbar">
        <input className="input grow" placeholder="filter by id, hostname, os or address" value={search}
          onChange={(e) => setSearch(e.target.value)} aria-label="filter devices" />
      </div>

      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={8} />}
      {list.data && rows.length === 0 && (
        <Empty title={search ? "no device matches" : "no devices yet"}>
          {search ? "try a shorter filter." : "devices appear once telemetry has been ingested."}
        </Empty>
      )}

      {rows.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>device</th>
                <th>hostname</th>
                <th>os</th>
                <th>last address</th>
                <th className="num">events</th>
                <th className="num">high or critical</th>
                <th className="num">incidents</th>
                <th className="num">open alerts</th>
                <th>last seen (utc)</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.id} className="clickable" tabIndex={0}
                  onClick={() => navigate(`/logs?device=${encodeURIComponent(d.id)}`)}
                  onKeyDown={(e) => e.key === "Enter" && navigate(`/logs?device=${encodeURIComponent(d.id)}`)}>
                  <td className="mono" style={{ color: "var(--ink)" }}>{d.id}</td>
                  <td className="nowrap">{d.hostname ?? "-"}</td>
                  <td className="muted">{d.os_type.toLowerCase() === "unknown" ? <span className="faint">-</span> : d.os_type.toLowerCase()}</td>
                  <td className="mono truncate" style={{ maxWidth: 220 }} title={d.last_ip ?? undefined}>{d.last_ip ?? "-"}</td>
                  <td className="mono num">{fmtNumber(d.event_count)}</td>
                  <td className="mono num">{fmtNumber(d.high_events)}</td>
                  <td className="mono num" onClick={(e) => e.stopPropagation()}>
                    {d.active_incidents > 0 ? (
                      <Link to={`/incidents?device=${encodeURIComponent(d.id)}`} style={{ color: "var(--sev-high)" }}>
                        {d.active_incidents}
                      </Link>
                    ) : (
                      <span className="faint">0</span>
                    )}
                  </td>
                  <td className="mono num" onClick={(e) => e.stopPropagation()}>
                    {d.open_alerts > 0 ? (
                      <Link to={`/alerts?device=${encodeURIComponent(d.id)}`} style={{ color: "var(--sev-high)" }}>
                        {d.open_alerts}
                      </Link>
                    ) : (
                      <span className="faint">0</span>
                    )}
                  </td>
                  <td className="mono muted" title={fmtRelative(d.last_seen)}>{fmtDateTime(d.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

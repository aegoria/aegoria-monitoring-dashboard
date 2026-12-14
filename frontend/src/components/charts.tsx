import { useState } from "react";

import { fmtDateTime, fmtDay, fmtNumber } from "../lib/format";
import type { ActivityDay, RiskPoint, Severity } from "../lib/types";

const H = 180;
const AXIS = 22;

// rounds the axis max up to a readable step
const niceMax = (value: number) => {
  if (value <= 4) return 4;
  const step = 10 ** Math.floor(Math.log10(value));
  return Math.ceil(value / step) * step;
};

// two series stacked per day: elevated (high + critical) at the base, the rest above
export function ActivityChart({ days }: { days: ActivityDay[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = niceMax(Math.max(...days.map((d) => d.total), 0));
  const n = Math.max(days.length, 1);
  const slot = 100 / n;
  const barW = slot * 0.62;
  const y = (v: number) => H - (v / max) * H;
  const ticks = [0, max / 2, max];
  const step = Math.ceil(n / 7); // at most about seven x labels, never touching the last one

  return (
    <div className="chart" style={{ marginLeft: 40 }}>
      <svg viewBox={`0 0 100 ${H + AXIS}`} preserveAspectRatio="none" style={{ height: H + AXIS }} role="img"
        aria-label={`daily events over ${days.length} days`}>
        {ticks.map((t) => (
          <line key={t} className="grid-line" x1={0} x2={100} y1={y(t)} y2={y(t)} vectorEffect="non-scaling-stroke" />
        ))}
        {days.map((d, i) => {
          const x = i * slot + (slot - barW) / 2;
          const other = d.total - d.elevated;
          const elevatedTop = y(d.elevated);
          const gap = d.elevated > 0 && other > 0 ? 2 : 0; // 2px surface gap between segments
          return (
            <g key={d.day} opacity={hover === null || hover === i ? 1 : 0.45}>
              {d.elevated > 0 && (
                <rect x={x} width={barW} y={elevatedTop} height={H - elevatedTop} fill="var(--sev-high)" />
              )}
              {other > 0 && (
                <rect x={x} width={barW} y={y(d.total)} height={Math.max(0, elevatedTop - y(d.total) - gap)}
                  fill="var(--ink-4)" />
              )}
              {/* hit target spans the whole slot, larger than the mark */}
              <rect x={i * slot} width={slot} y={0} height={H} fill="transparent"
                onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} />
            </g>
          );
        })}
      </svg>

      {/* axis labels live in html so they never stretch with the svg */}
      <div style={{ position: "absolute", inset: 0, pointerEvents: "none" }}>
        {ticks.map((t) => (
          <span key={t} className="label" style={{ position: "absolute", right: "100%", marginRight: 8, top: y(t) - 5, whiteSpace: "nowrap" }}>
            {fmtNumber(t)}
          </span>
        ))}
        {days.map((d, i) =>
          (i % step === 0 && n - 1 - i >= step) || i === n - 1 ? (
            <span key={d.day} className="label"
              style={{ position: "absolute", top: H + 8, left: `${(i + 0.5) * slot}%`, whiteSpace: "nowrap",
                transform: i === n - 1 ? "translateX(-80%)" : "translateX(-50%)" }}>
              {fmtDay(d.day)}
            </span>
          ) : null
        )}
      </div>

      {hover !== null && days[hover] && (
        <div className="tooltip" style={{ left: `${(hover + 0.5) * slot}%`, top: y(days[hover].total) }}>
          <div className="label" style={{ marginBottom: 6 }}>{fmtDay(days[hover].day)}</div>
          <div className="row"><span className="muted">events</span><span>{fmtNumber(days[hover].total)}</span></div>
          <div className="row"><span className="muted">high or critical</span><span>{fmtNumber(days[hover].elevated)}</span></div>
        </div>
      )}

      <div className="legend">
        <span><i style={{ background: "var(--sev-high)" }} />high or critical</span>
        <span><i style={{ background: "var(--ink-4)" }} />other events</span>
      </div>

      <table className="sr-only">
        <caption>daily events</caption>
        <thead><tr><th>day</th><th>events</th><th>high or critical</th></tr></thead>
        <tbody>
          {days.map((d) => (
            <tr key={d.day}><td>{fmtDay(d.day)}</td><td>{d.total}</td><td>{d.elevated}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];

// share of unresolved alerts per severity, a meter plus a labelled breakdown
export function SeverityMeter({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = LEVELS.reduce((sum, l) => sum + (counts[l] ?? 0), 0);
  if (total === 0) return <p className="muted">no unresolved alerts.</p>;
  return (
    <div>
      <div className="meter" role="img" aria-label="unresolved alerts by severity">
        {LEVELS.filter((l) => counts[l]).map((l) => (
          <div key={l} style={{ flex: counts[l], background: `var(--sev-${l})` }} title={`${l}: ${counts[l]}`} />
        ))}
      </div>
      <div className="bars">
        {LEVELS.filter((l) => counts[l]).map((l) => (
          <div key={l} className="bar-row" style={{ gridTemplateColumns: "1fr auto auto" }}>
            <span className="sev" data-level={l}>
              <span className="ticks" aria-hidden="true"><i /><i /><i /><i /></span>
              {l}
            </span>
            <span className="mono">{fmtNumber(counts[l])}</span>
            <span className="mono faint" style={{ width: 44, textAlign: "right" }}>
              {Math.round(((counts[l] ?? 0) / total) * 100)}%
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

// one series, so no legend: the section title names it
export function DistributionBars({ data, label }: { data: [string, number][]; label?: (key: string) => string }) {
  const max = Math.max(...data.map(([, v]) => v), 1);
  if (data.length === 0) return <p className="muted">no data.</p>;
  return (
    <div className="bars">
      {data.map(([key, value]) => (
        <div key={key} className="bar-row">
          <span className="truncate" title={key}>{label ? label(key) : key}</span>
          <div className="track"><div className="fill" style={{ width: `${(value / max) * 100}%` }} /></div>
          <span className="mono num" style={{ textAlign: "right" }}>{fmtNumber(value)}</span>
        </div>
      ))}
    </div>
  );
}

// risk score of the last reports, oldest first. one series, so the section title names it
export function RiskTrend({ points, onPick }: { points: RiskPoint[]; onPick: (id: number) => void }) {
  const [hover, setHover] = useState<number | null>(null);
  const height = 72;
  const x = (i: number) => (i / (points.length - 1)) * 100;
  const y = (i: number) => height - ((points[i].risk_score ?? 0) / 100) * height;
  const last = points.length - 1;
  const shown = hover ?? last;
  return (
    <div className="chart trend" onMouseLeave={() => setHover(null)}>
      <svg viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" style={{ height }} role="img"
        aria-label={`risk score of the last ${points.length} reports, now ${points[last].risk_score}`}>
        {[0, 50, 100].map((t) => (
          <line key={t} className="grid-line" x1={0} x2={100} y1={height - (t / 100) * height} y2={height - (t / 100) * height}
            vectorEffect="non-scaling-stroke" />
        ))}
        <polyline points={points.map((_, i) => `${x(i)},${y(i)}`).join(" ")} fill="none" stroke="var(--ink-2)" strokeWidth={2}
          vectorEffect="non-scaling-stroke" />
      </svg>
      {/* the marker is html, inside the stretched svg it would be an ellipse */}
      <i className="trend-dot" style={{ left: `${x(shown)}%`, top: y(shown) }} />
      <div className="trend-hits">
        {points.map((p, i) => (
          <button key={p.id} onMouseEnter={() => setHover(i)} onFocus={() => setHover(i)} onBlur={() => setHover(null)}
            onClick={() => onPick(p.id)} aria-label={`report ${p.id}, risk ${p.risk_score}, ${fmtDateTime(p.generated_at)}`} />
        ))}
      </div>
      {hover !== null && (
        <div className="tooltip" style={{ left: `${Math.min(88, Math.max(12, x(hover)))}%`, top: y(hover) }}>
          <div className="row"><span className="muted">report #{points[hover].id}</span><span>{points[hover].risk_score}</span></div>
          <div className="label" style={{ marginTop: 4 }}>{fmtDateTime(points[hover].generated_at)}</div>
        </div>
      )}
    </div>
  );
}

import { useEffect, useRef, useState, type ReactNode } from "react";

import { eventName } from "../lib/format";
import type { AlertStatus, IncidentStatus, Reason, Severity as SeverityLevel } from "../lib/types";

export function Severity({ level }: { level: SeverityLevel | string | null }) {
  const value = (level ?? "info").toLowerCase();
  return (
    <span className="sev" data-level={value}>
      <span className="ticks" aria-hidden="true">
        <i />
        <i />
        <i />
        <i />
      </span>
      {value}
    </span>
  );
}

export function Status({ status }: { status: AlertStatus | IncidentStatus }) {
  return (
    <span className="status" data-status={status}>
      {status}
    </span>
  );
}

// why the model found something unusual, in its own words
export function Reasons({ reasons }: { reasons: Reason[] | undefined }) {
  if (!reasons?.length) return null;
  return (
    <div className="chips">
      {reasons.map((r) => (
        <span key={r.feature} className="chip" title={`${r.deviation} times the usual variation, ${r.direction} than normal`}>
          {r.feature} <span className="faint">{r.deviation >= 10 ? "10+" : r.deviation.toFixed(1)}x</span>
        </span>
      ))}
    </div>
  );
}

export function PageHead({ title, meta, actions }: { title: string; meta?: ReactNode; actions?: ReactNode }) {
  // the browser tab says where you are, so several open tabs can be told apart
  useEffect(() => {
    document.title = title === "loading" ? "aegoria" : `${title} / aegoria`;
  }, [title]);
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {meta && <p className="label">{meta}</p>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </header>
  );
}

export function Section({
  title,
  aside,
  children,
  className = ""
}: {
  title: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={className}>
      <div className="section-head">
        <h2>{title}</h2>
        {aside && <span className="label">{aside}</span>}
      </div>
      {children}
    </section>
  );
}

export function Loading({ rows = 4 }: { rows?: number }) {
  return (
    <div aria-busy="true" aria-label="loading" style={{ display: "grid", gap: 14, padding: "18px 0" }}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${90 - i * 12}%` }} />
      ))}
    </div>
  );
}

export function ErrorLine({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="error-line" role="alert">
      {message}
      {onRetry && (
        <button className="btn" style={{ marginLeft: 14, height: 26 }} onClick={onRetry}>
          retry
        </button>
      )}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="state">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
    </div>
  );
}

export function Pager({
  total,
  limit,
  offset,
  onChange
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}) {
  if (total <= limit) {
    return <div className="pager label">{total} total</div>;
  }
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + limit, total);
  return (
    <div className="pager">
      <span className="label">
        {from} to {to} of {total}
      </span>
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
          previous
        </button>
        <button className="btn" disabled={to >= total} onClick={() => onChange(offset + limit)}>
          next
        </button>
      </div>
    </div>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label
}: {
  value: T;
  options: { value: T; label: string; count?: number }[];
  onChange: (value: T) => void;
  label: string;
}) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((opt) => (
        <button type="button" key={opt.value} aria-pressed={opt.value === value} onClick={() => onChange(opt.value)}>
          {opt.label}
          {opt.count !== undefined && <span className="n">{opt.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Drawer({
  onClose,
  label,
  title,
  children,
  footer
}: {
  onClose: () => void;
  label: ReactNode;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);

  // focus moves into the panel when it opens, unless a field in it has it already. escape closes
  useEffect(() => {
    if (!ref.current?.contains(document.activeElement)) ref.current?.focus();
  }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <>
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} ref={ref}>
        <header>
          <div>
            <div className="label">{label}</div>
            <h2>{title}</h2>
          </div>
          <button className="close" onClick={onClose} aria-label="close">
            ×
          </button>
        </header>
        <div className="body">{children}</div>
        {footer && <footer>{footer}</footer>}
      </aside>
    </>
  );
}

export function CopyField({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="inline-form">
      <input className="input mono" readOnly value={value} aria-label={label} onFocus={(e) => e.target.select()} />
      {/* browsers only offer this on https and on this computer */}
      {navigator.clipboard && (
        <button className="btn" type="button" onClick={() => navigator.clipboard.writeText(value).then(() => setCopied(true))}>
          {copied ? "copied" : "copy"}
        </button>
      )}
    </div>
  );
}

// renders known detail keys first, in a stable order, then anything else
const DETAIL_ORDER = [
  "hostname",
  "username",
  "source_ip",
  "destination_ip",
  "destination_port",
  "os_type",
  "os_version",
  "event_type",
  "process_name",
  "command",
  "command_line",
  "outcome",
  "file_path",
  "mitre_technique",
  "mitre_tactic",
  "detection_rule",
  "model_source",
  "anomaly_score",
  "source",
  "repeat_count",
  "raw_log"
];

export function DetailList({ details }: { details: Record<string, unknown> | null }) {
  if (!details) return <p className="muted">no structured details recorded for this event.</p>;
  const entries = Object.entries(details).filter(([, v]) => v !== null && v !== undefined && v !== "");
  entries.sort(([a], [b]) => {
    const ia = DETAIL_ORDER.indexOf(a);
    const ib = DETAIL_ORDER.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.localeCompare(b);
  });
  return (
    <dl className="kv">
      {entries.map(([key, value]) => (
        <div key={key} style={{ display: "contents" }}>
          <dt>{key.replace(/_/g, " ")}</dt>
          <dd className={typeof value === "number" || key.includes("ip") || key === "command" || key === "raw_log" ? "mono" : undefined}>{key === "event_type" ? eventName(String(value)) : String(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

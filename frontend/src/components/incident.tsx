import { count, fmtDateTime, stage } from "../lib/format";
import type { Finding } from "../lib/types";

// att&ck 20 tactics in the order an attack usually goes through them
const TACTICS = [
  "reconnaissance", "resource development", "initial access", "execution", "persistence", "privilege escalation",
  "stealth", "defense impairment", "credential access", "discovery", "lateral movement", "collection",
  "command and control", "exfiltration", "impact"
];
export { TACTICS };


// how far an attack got: one cell per stage, filled where something was found
export function KillChain({ tactics: given, compact = false }: { tactics: string[]; compact?: boolean }) {
  const tactics = given.map(stage);
  const reached = TACTICS.filter((t) => tactics.includes(t));
  return (
    <div className={compact ? "chain compact" : "chain"} role="img" aria-label={`stages: ${reached.join(", ") || "none"}`}
      title={compact ? reached.join(", ") : undefined}>
      {TACTICS.map((t) => (
        <div key={t} data-hit={tactics.includes(t)}>{!compact && <span>{t}</span>}</div>
      ))}
    </div>
  );
}

// when each finding happened, relative to the whole incident
export function Lanes({ findings, onPick }: { findings: Finding[]; onPick: (id: string) => void }) {
  const at = (value: string) => new Date(value).getTime();
  const rows = [...findings].sort((a, b) => at(a.first_seen) - at(b.first_seen));
  const start = Math.min(...rows.map((f) => at(f.first_seen)));
  const span = Math.max(Math.max(...rows.map((f) => at(f.last_seen))) - start, 1000);
  const percent = (value: string) => ((at(value) - start) / span) * 100;
  return (
    <div className="lanes">
      {rows.map((f) => {
        const left = percent(f.first_seen);
        return (
          <button key={f.id} onClick={() => onPick(f.id)}
            title={`${fmtDateTime(f.first_seen)} to ${fmtDateTime(f.last_seen)} utc, ${count(f.count, "event")}`}>
            <span className="truncate">{f.title}</span>
            <span className="lane">
              <i style={{ left: `${left}%`, width: `${percent(f.last_seen) - left}%`, background: `var(--sev-${f.severity})` }} />
            </span>
          </button>
        );
      })}
      <div className="lane-axis label">
        <span>{fmtDateTime(new Date(start).toISOString())}</span>
        <span>{fmtDateTime(new Date(start + span).toISOString())} utc</span>
      </div>
    </div>
  );
}

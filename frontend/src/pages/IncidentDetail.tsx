import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import { KillChain, Lanes } from "../components/incident";
import { Investigation } from "../components/investigation";
import { Empty, ErrorLine, Loading, PageHead, Reasons, Section, Severity, Status } from "../components/ui";
import { api, requestText } from "../lib/api";
import { useAuth } from "../lib/auth";
import { downloadFile, fmtDateTime, VERDICT_NAMES, fmtNumber, fmtRelative, fmtScore, fmtSpan } from "../lib/format";
import type { Finding, IncidentDetail as Incident, IncidentEvent, IncidentStatus } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import NotFound from "./NotFound";

const ACTIONS: Record<IncidentStatus, { to: IncidentStatus; label: string }[]> = {
  open: [{ to: "dismissed", label: "dismiss" }, { to: "resolved", label: "resolve" }],
  // an investigation is closed with a verdict, in its own panel
  investigating: [],
  resolved: [{ to: "open", label: "reopen" }],
  dismissed: [{ to: "open", label: "reopen" }]
};
const EVENTS_SHOWN = 8;

function Evidence({ finding, events, agrees, open, onToggle }: {
  finding: Finding; events: IncidentEvent[]; agrees: boolean; open: boolean; onToggle: () => void;
}) {
  const [all, setAll] = useState(false);
  const shown = all ? events : events.slice(0, EVENTS_SHOWN);
  return (
    <li id={`finding-${finding.id}`}>
      <button className="finding" aria-expanded={open} onClick={onToggle}>
        <span className="mono muted">{fmtDateTime(finding.first_seen)}</span>
        <Severity level={finding.severity} />
        <span>
          {finding.title}
          <span className="sub">{finding.description}</span>
        </span>
        <span className="label">{agrees ? "model agrees" : ""}</span>
        <span className="label exact">{finding.technique}</span>
      </button>
      {open && (
        <div className="evidence">
          <p>
            <Link to={`/attack/${finding.technique}`}>{finding.technique} {finding.technique_name}</Link>
            <span className="faint"> / {finding.tactic} / {finding.count === 1 ? "1 event" : `${fmtNumber(finding.count)} events`}</span>
          </p>
          <ol>
            {shown.map((e) => (
              <li key={e.id} title={e.summary ?? ""}>
                <span className="faint">{fmtDateTime(e.timestamp)}</span> {String(e.details?.raw_log ?? e.summary ?? "")}
              </li>
            ))}
          </ol>
          {events.length > EVENTS_SHOWN && !all && (
            <button className="btn" onClick={() => setAll(true)}>show all {events.length}</button>
          )}
        </div>
      )}
    </li>
  );
}

function Work({ incident, onChanged }: { incident: Incident; onChanged: (i: Incident) => void }) {
  const { can } = useAuth();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onChanged(await api.post<Incident>(`/incidents/${incident.id}/notes`, { body: text }));
      setText("");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      {incident.notes.length === 0 && <p className="muted">nobody has worked on this yet.</p>}
      <ol className="notes">
        {incident.notes.map((n) => (
          <li key={n.id} data-kind={n.kind}>
            <div className="label" title={`${fmtDateTime(n.created_at)} utc`}>{n.author} / {fmtRelative(n.created_at)}</div>
            <p>{n.body}</p>
          </li>
        ))}
      </ol>
      {can("analyst") && (
        <form onSubmit={submit}>
          <textarea className="input" rows={3} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)}
            placeholder="what did you find or do?" aria-label="note" />
          <button className="btn" type="submit" disabled={busy || !text.trim()}>add note</button>
        </form>
      )}
      {error && <ErrorLine message={error} />}
    </>
  );
}

export default function IncidentDetail() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const valid = /^\d+$/.test(id);
  const query = useQuery<Incident>(valid ? `/incidents/${id}` : null);
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const i = query.data;

  if (!valid || query.missing) return <NotFound what="incident" back={["/incidents", "all incidents"]} hint="incident ids are numbers, like /incidents/12." />;

  const setStatus = async (status: IncidentStatus) => {
    setBusy(true);
    setError(null);
    try {
      query.setData(await api.patch<Incident>(`/incidents/${id}/status`, { status }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  // takes the incident, runs the checks and makes the checklist
  const investigate = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.post(`/incidents/${id}/investigation`, {});
      query.reload();
      setTimeout(() => document.querySelector(".investigation")?.scrollIntoView({ behavior: "smooth" }), 300);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const report = async () => {
    try {
      downloadFile(`incident-${id}.md`, await requestText(`/incidents/${id}/report`), "text/markdown");
    } catch (err) {
      setError((err as Error).message);
    }
  };
  const pick = (finding: string) => {
    setOpen(finding);
    document.getElementById(`finding-${finding}`)?.scrollIntoView({ block: "center", behavior: "smooth" });
  };

  return (
    <div className="page">
      <PageHead
        title={i ? i.title : "incident"}
        meta={i ? <>incident #{i.id} / <Status status={i.status} /> / updated {fmtRelative(i.updated_at)}
          {i.background && " / background"}{i.source && ` / imported from ${i.source}`}
          {i.verdict && ` / ${VERDICT_NAMES[i.verdict]}`}{i.assignee && ` / ${i.assignee}`}</> : "loading"}
        actions={i && <>
          <button className="btn" onClick={report}>report</button>
          {can("analyst") && <>
            {ACTIONS[i.status].map((a) => (
              <button key={a.to} className="btn" disabled={busy} onClick={() => setStatus(a.to)}>{a.label}</button>
            ))}
            {i.status === "open" && <button className="btn primary" disabled={busy} onClick={investigate}>investigate</button>}
          </>}
        </>}
      />
      {error && <ErrorLine message={error} />}
      {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
      {!i && query.loading && <Loading rows={8} />}

      {i && (
        <>
          {i.background && (
            <p className="prose lead">
              strangers who tried to guess passwords and got nowhere. every server on the internet sees this all day, so it is
              kept apart from attacks and never scores above 30. if one of them gets in, that becomes an incident of its own.
            </p>
          )}
          <div className="grid">
            <div className="span-4 hero">
              <span className="label">incident score</span>
              <div className="risk-number">{i.score}<small>/100</small></div>
              <Severity level={i.severity} />
              <dl className="kv" style={{ marginTop: 24 }}>
                <dt>hosts</dt>
                <dd className="mono">
                  {i.hosts.map((h) => <Link key={h} to={`/logs?device=${encodeURIComponent(h)}`} className="list-item">{h}</Link>)}
                </dd>
                {i.source_ips.length > 0 && (
                  <><dt>from</dt><dd className="mono">
                    {i.source_ips.slice(0, 12).map((ip) => <Link key={ip} to={`/addresses/${ip}`} className="list-item">{ip}</Link>)}
                    {i.source_ips.length > 12 && <span className="faint">and {i.source_ips.length - 12} more</span>}
                  </dd></>
                )}
                {i.users.length > 0 && (
                  <><dt>accounts</dt><dd>{i.users.slice(0, 12).join(", ")}{i.users.length > 12 && <span className="faint"> and {i.users.length - 12} more</span>}</dd></>
                )}
                <dt>started</dt>
                <dd className="mono">{fmtDateTime(i.first_seen)} utc</dd>
                <dt>lasted</dt>
                <dd className="mono">{fmtSpan(i.first_seen, i.last_seen)} <span className="faint">/ {fmtNumber(i.event_count)} events</span></dd>
                {i.report_id && <><dt>report</dt><dd className="mono"><Link to={`/reports/${i.report_id}`}>#{i.report_id}</Link></dd></>}
              </dl>
            </div>

            <div className="span-8">
              <Section title="how far it got">
                <KillChain tactics={i.tactics} />
                <p className="prose">{i.summary}</p>
              </Section>
              <Section title="when it happened" className="section tight">
                {i.findings.length > 0 ? <Lanes findings={i.findings} onPick={pick} /> : <p className="muted">no findings stored.</p>}
              </Section>
            </div>
          </div>

          {(i.status === "investigating" || i.investigation_started) && <Investigation incident={i} onDecided={query.setData} />}

          <Section title="evidence" aside={`${i.findings.length} findings / select one for its log lines`} className="section">
            {i.findings.length === 0 && <Empty title="no evidence stored" />}
            <ol className="findings">
              {i.findings.map((f) => (
                <Evidence key={f.id} finding={f} open={open === f.id} onToggle={() => setOpen(open === f.id ? null : f.id)}
                  events={i.events.filter((e) => f.event_ids.includes(e.event_key))}
                  agrees={i.alerts.some((a) => a.payload?.model_agrees && a.title === f.title)} />
              ))}
            </ol>
          </Section>

          <div className="grid section">
            <div className="span-7">
              {/* during an investigation the advice is its checklist */}
              {!i.investigation_started && (
                <Section title="what to do">
                  <ol className="numbered">{i.recommendations.map((r) => <li key={r}>{r}</li>)}</ol>
                </Section>
              )}
              {i.ai && (
                <Section title="second opinion" aside={`ai score ${fmtScore(i.ai.ai_score)}`} className="section tight">
                  <p className="prose" style={{ marginTop: 0 }}>
                    {i.ai.model_agrees
                      ? `the model does not see which rules matched. it found ${i.ai.unusual_events} of ${i.ai.events_checked} events unusual for this system. what stood out:`
                      : "the rules matched, but to the model these events look much like normal activity here. check whether this was planned work."}
                  </p>
                  {i.ai.model_agrees && <Reasons reasons={i.ai.reasons} />}
                </Section>
              )}
            </div>
            <Section title="notes" className="span-5"><Work incident={i} onChanged={query.setData} /></Section>
          </div>

          {i.similar_cases.length > 0 && !i.background && (
            <Section title="real attacks that did the same" aside={<Link to="/cases">all cases</Link>} className="section">
              <p className="muted" style={{ marginTop: 0 }}>
                published investigations that used the techniques found here. what came next in them is worth checking for.
              </p>
              <ol className="cases">
                {i.similar_cases.map((c) => (
                  <li key={c.id}>
                    <div>
                      <Link to={`/cases/${c.id}`}>{c.name}</Link>
                      <div className="sub">{c.first_seen?.slice(0, 4) ?? ""}{c.groups.length > 0 && ` / ${c.groups.join(", ")}`}</div>
                    </div>
                    <div className="chips">
                      {c.shared.map((t) => (
                        <Link key={t.id} to={`/attack/${t.id}`} className="chip" title={t.exact ? "the same technique" : `related to ${t.ours}`}>
                          {t.id} {t.name}{!t.exact && " ~"}
                        </Link>
                      ))}
                    </div>
                    <p className="prose">{c.shared.find((t) => t.exact)?.how ?? c.shared[0].how}</p>
                  </li>
                ))}
              </ol>
            </Section>
          )}
        </>
      )}
    </div>
  );
}

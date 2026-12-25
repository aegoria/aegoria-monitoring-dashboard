// the investigation of one incident: what the logs say about it, what to look for next, the checklist,
// and the verdict. the checks run on the server every time this loads, so they include new logs
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtDateTime, fmtNumber, fmtRelative, VERDICT_NAMES } from "../lib/format";
import type { IncidentDetail, Investigation as Data, Verdict } from "../lib/types";
import { useQuery } from "../lib/useQuery";
import { ErrorLine, Loading, Section, Severity, Status } from "./ui";

const VERDICT_HELP: Record<Verdict, string> = {
  attack: "someone did this who should not have. resolves the incident",
  false_alarm: "the rules were wrong, nothing bad happened. dismisses it",
  expected: "it happened, but it is normal here, like strangers guessing. resolves it"
};

function Check({ question, answer, children }: { question: string; answer: string; children?: React.ReactNode }) {
  return (
    <li className="check">
      <div className="label">{question}</div>
      <p>{answer}</p>
      {children}
    </li>
  );
}

function Checks({ d }: { d: Data }) {
  const partly = d.checked.of_addresses > d.checked.addresses ? ` (the first ${d.checked.addresses} of ${d.checked.of_addresses} addresses)` : "";
  return (
    <ol className="checks">
      <Check
        question="did anyone get in?"
        answer={d.got_in.length === 0
          ? `no. none of the addresses logged in anywhere${partly}.`
          : `yes, ${d.got_in.length === 1 ? "one address" : `${d.got_in.length} addresses and accounts`}.`}
      >
        {d.got_in.length > 0 && (
          <ul className="facts">
            {d.got_in.map((g) => (
              <li key={`${g.ip}/${g.username}/${g.host}`}>
                <Link to={`/addresses/${g.ip}`} className="mono">{g.ip}</Link> got in as <strong>{g.username}</strong> on {g.host},{" "}
                {g.times === 1 ? "once" : `${g.times} times`}.{" "}
                <span className={g.before >= 2 ? "faint" : "hot"}>
                  {g.before === 0 ? "that account had never used this address before." : `that account had used this address ${g.before === 1 ? "once" : `${g.before} times`} before.`}
                  {g.later > 0 && ` it used it again ${g.later === 1 ? "once" : `${g.later} times`} later.`}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Check>

      {d.usual_places.length > 0 && (
        <Check question="where do these accounts usually log in from?" answer="the addresses each account used most, before this incident:">
          <ul className="facts">
            {d.usual_places.map((u) => (
              <li key={u.username}>
                <strong>{u.username}</strong>:{" "}
                {u.places.map((p, n) => (
                  <span key={p.ip}>{n > 0 && ", "}<Link to={`/addresses/${p.ip}`} className="mono">{p.ip}</Link> <span className="faint">{p.times}x</span></span>
                ))}
              </li>
            ))}
          </ul>
        </Check>
      )}

      <Check
        question={`what happened in the ${d.checked.hours_after} hours after?`}
        answer={d.afterwards.kinds.length === 0
          ? "nothing more from these accounts or addresses."
          : d.afterwards.kinds.map((k) => `${fmtNumber(k.events)} ${k.kind}`).join(", ") + "."}
      >
        {d.afterwards.hosts.length > 0 && (
          <p className="hot">
            also active on other hosts: {d.afterwards.hosts.map((h) => `${h.host} (${h.events})`).join(", ")}. that can mean it spread.
          </p>
        )}
        {d.afterwards.events.length > 0 && (
          <ol className="timeline short">
            {d.afterwards.events.map((e) => (
              <li key={e.id}>
                <span className="faint mono">{fmtDateTime(e.timestamp)}</span>
                <Severity level={e.severity} />
                <span>{e.summary ?? e.event_type} <span className="faint">/ {e.device_id}</span></span>
              </li>
            ))}
          </ol>
        )}
      </Check>

      <Check
        question="is it part of something bigger?"
        answer={d.linked.length === 0 ? "no other incident shares an address, an account, or a host around that time." : d.linked.length === 1 ? "1 other incident is connected:" : `${d.linked.length} other incidents are connected:`}
      >
        {d.linked.length > 0 && (
          <ul className="facts">
            {d.linked.map((l) => (
              <li key={l.id}>
                <Link to={`/incidents/${l.id}`}>{l.title}</Link>{" "}
                <span className="faint">
                  / {[l.same_address && "same address", l.same_account && "same account", l.same_host && "same host"].filter(Boolean).join(", ")} / </span>
                <Status status={l.status} />
              </li>
            ))}
          </ul>
        )}
      </Check>
    </ol>
  );
}

function Leads({ d }: { d: Data }) {
  if (d.leads.length === 0) return null;
  return (
    <Section title="what to look for next" aside={`from ${d.cases.length} real attacks and ${d.groups.length} groups that did the same`} className="section">
      <p className="muted" style={{ marginTop: 0 }}>
        what attackers who did the same things went on to do, in later stages than this incident reached. the ones this system can see
        would show up as new incidents. the others need a look outside these logs.
      </p>
      <div className="table-wrap">
        <table className="wide">
          <thead>
            <tr><th>technique</th><th>stage</th><th>done by</th><th>in these logs</th></tr>
          </thead>
          <tbody>
            {d.leads.map((l) => (
              <tr key={l.id}>
                <td><Link to={`/attack/${l.id}`} className="mono">{l.id}</Link> {l.name}<div className="sub">{l.how}</div></td>
                <td className="muted">{l.stage}</td>
                <td className="muted">{l.by.slice(0, 3).join(", ")}{l.by.length > 3 && ` and ${l.by.length - 3} more`}</td>
                <td>{l.seen_nearby ? <span className="hot">seen on these hosts</span> : l.detectable ? "would be found" : <span className="faint">not visible</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {d.groups.length > 0 && (
        <p className="muted">
          groups known to use the same techniques:{" "}
          {d.groups.map((g, n) => <span key={g.id}>{n > 0 && ", "}<Link to={`/groups/${g.id}`}>{g.name}</Link></span>)}.
          common techniques are used by many groups, so this is where to read more, not who did it.
        </p>
      )}
    </Section>
  );
}

function Checklist({ d, id, onChange }: { d: Data; id: number; onChange: (d: Data) => void }) {
  const { can } = useAuth();
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const run = async (work: () => Promise<Data>) => {
    setError(null);
    try {
      onChange(await work());
    } catch (err) {
      setError((err as Error).message);
    }
  };
  const add = (e: FormEvent) => {
    e.preventDefault();
    void run(() => api.post<Data>(`/incidents/${id}/steps`, { title: text })).then(() => setText(""));
  };
  const done = d.steps.filter((s) => s.done_at).length;
  return (
    <Section title="checklist" aside={`${done} of ${d.steps.length} done`}>
      <div className="progress" aria-hidden><div style={{ width: `${d.steps.length ? (done / d.steps.length) * 100 : 0}%` }} /></div>
      <ol className="steps">
        {d.steps.map((s) => (
          <li key={s.id}>
            <button className="tick" role="checkbox" aria-checked={Boolean(s.done_at)} aria-label={s.title} disabled={!can("analyst")}
              onClick={() => void run(() => api.patch<Data>(`/incidents/${id}/steps/${s.id}`, { done: !s.done_at }))}>
              {s.done_at ? "x" : ""}
            </button>
            <div>
              <span className={s.done_at ? "done" : ""}>{s.title}</span>
              <div className="sub">
                {s.done_at ? `done by ${s.done_by}, ${fmtRelative(s.done_at)}` : s.added_by ? `added by ${s.added_by}` : s.why}
              </div>
            </div>
          </li>
        ))}
      </ol>
      {can("analyst") && (
        <form onSubmit={add} className="inline-form">
          <input className="input" value={text} maxLength={300} onChange={(e) => setText(e.target.value)} placeholder="add a step" aria-label="new step" />
          <button className="btn" type="submit" disabled={!text.trim()}>add</button>
        </form>
      )}
      {error && <ErrorLine message={error} />}
    </Section>
  );
}

function Decide({ d, id, onDecided }: { d: Data; id: number; onDecided: (i: IncidentDetail) => void }) {
  const suggested = d.suggestion.verdict === "unclear" ? null : d.suggestion.verdict;
  const [verdict, setVerdict] = useState<Verdict | null>(d.verdict ?? suggested);
  const [summary, setSummary] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const close = async (e: FormEvent) => {
    e.preventDefault();
    if (!verdict) return;
    setBusy(true);
    setError(null);
    try {
      onDecided(await api.post<IncidentDetail>(`/incidents/${id}/verdict`, { verdict, summary: summary.trim() || undefined }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Section title="decide" aside={d.verdict ? `decided: ${VERDICT_NAMES[d.verdict]}` : undefined}>
      <form onSubmit={close}>
        <div className="verdicts" role="radiogroup" aria-label="verdict">
          {(Object.keys(VERDICT_HELP) as Verdict[]).map((v) => (
            <button key={v} type="button" role="radio" aria-checked={verdict === v} className={verdict === v ? "verdict on" : "verdict"}
              onClick={() => setVerdict(v)}>
              <strong>{VERDICT_NAMES[v]}</strong>{v === suggested && <span className="label"> suggested</span>}
              <span className="sub">{VERDICT_HELP[v]}</span>
            </button>
          ))}
        </div>
        <textarea className="input" rows={3} maxLength={2000} value={summary} onChange={(e) => setSummary(e.target.value)}
          placeholder="in one or two sentences: what happened, and why you decided so" aria-label="summary" />
        <button className="btn primary" type="submit" disabled={busy || !verdict}>close as {verdict ? VERDICT_NAMES[verdict] : "..."}</button>
      </form>
      {error && <ErrorLine message={error} />}
    </Section>
  );
}

export function Investigation({ incident, onDecided }: { incident: IncidentDetail; onDecided: (i: IncidentDetail) => void }) {
  const { can } = useAuth();
  const query = useQuery<Data>(`/incidents/${incident.id}/investigation`);
  const d = query.data;
  const active = incident.status === "investigating";
  return (
    <div className="investigation section">
      <Section
        title="investigation"
        aside={incident.assignee ? `${incident.assignee} / started ${fmtRelative(incident.investigation_started)}` : undefined}
      >
        {query.error && <ErrorLine message={query.error} onRetry={query.reload} />}
        {!d && query.loading && <Loading rows={6} />}
        {d && (
          <div className="grid">
            <div className="span-4 hero opinion" data-verdict={d.suggestion.verdict}>
              <span className="label">{d.verdict ? "decided" : "first opinion, from the checks"}</span>
              <div className="verdict-name">{VERDICT_NAMES[d.verdict ?? d.suggestion.verdict]}</div>
              <ul className="reasons-list">{d.suggestion.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
              <p>{d.suggestion.advice}</p>
            </div>
            <div className="span-8"><Checks d={d} /></div>
          </div>
        )}
      </Section>
      {d && <Leads d={d} />}
      {d && (
        <div className="grid section">
          <div className="span-7"><Checklist d={d} id={incident.id} onChange={query.setData} /></div>
          <div className="span-5">
            {active && can("analyst") && <Decide d={d} id={incident.id} onDecided={onDecided} />}
            {active && !can("analyst") && <Section title="not decided yet"><p className="muted">an analyst closes it with a verdict.</p></Section>}
            {!active && (
              <Section title="decided">
                <p className="prose" style={{ marginTop: 0 }}>
                  {incident.verdict ? VERDICT_NAMES[incident.verdict] : `closed without a verdict (${incident.status})`}.
                  {can("analyst") && " reopen it to change that."}
                </p>
              </Section>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

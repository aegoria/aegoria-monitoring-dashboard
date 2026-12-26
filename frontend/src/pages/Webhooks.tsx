import { useState, type FormEvent } from "react";

import { CopyField, Drawer, Empty, ErrorLine, Loading, PageHead, Section, Segmented } from "../components/ui";
import { api } from "../lib/api";
import { count, fmtDateTime, fmtRelative, isLocal } from "../lib/format";
import type { Webhook, WebhookMessage, WebhookTest } from "../lib/types";
import { useQuery } from "../lib/useQuery";

const FORMATS: { value: Webhook["format"]; label: string }[] = [
  { value: "chat", label: "a chat" },
  { value: "json", label: "a program" }
];
const FORMAT_HELP = {
  chat: "a line for each incident and a link to it. slack, mattermost and rocket.chat read this, and discord when /slack is added to the address",
  json: "everything about each incident as json, signed. the readme of the dashboard describes it"
};
const LEVELS: { value: Webhook["min_severity"]; label: string }[] = [
  { value: "critical", label: "critical" },
  { value: "high", label: "high" },
  { value: "medium", label: "medium" }
];
const LEVEL_HELP = {
  critical: "nothing but critical incidents",
  high: "high and critical incidents",
  medium: "medium, high and critical incidents"
};

const standing = (w: Webhook) => {
  if (w.paused) return "paused";
  if (w.problem) return w.next_try ? "does not arrive, it is tried again" : "did not arrive";
  if (w.next_try) return "a message is on its way";
  return w.last_sent ? "works" : "has not sent anything yet";
};

const outcome = (m: WebhookMessage) => {
  const tries = count(m.attempts, "try", "tries");
  if (m.sent_at) return m.attempts > 1 ? `arrived after ${tries}` : "arrived";
  if (m.next_try) return m.attempts ? `${tries} so far, the next at ${fmtDateTime(m.next_try)}` : "about to be sent";
  return "did not arrive";
};

function Test({ id, onDone }: { id: number; onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<WebhookTest | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setResult(null);
    setError(null);
    try {
      setResult(await api.post<WebhookTest>(`/webhooks/${id}/test`, {}));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
      onDone();
    }
  };

  return (
    <div className="stack">
      <div><button className="btn" type="button" disabled={busy} onClick={run}>{busy ? "sending" : "send a test"}</button></div>
      {error && <ErrorLine message={error} />}
      {result?.problem && <ErrorLine message={`it did not arrive: ${result.problem}`} />}
      {result?.arrived && (
        <p className="prose" role="status">
          it arrived. links in the messages lead to <span className="mono">{result.links_to}</span>.
          {isLocal(result.links_to) && " that only works on this computer, CONSOLE_URL in the settings of the server changes it."}
        </p>
      )}
    </div>
  );
}

function AddWebhook({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [format, setFormat] = useState<Webhook["format"]>("chat");
  const [level, setLevel] = useState<Webhook["min_severity"]>("high");
  const [added, setAdded] = useState<(Webhook & { signing_key: string }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setAdded(await api.post("/webhooks", { name, address: address.trim(), format, min_severity: level }));
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer onClose={onClose} label="webhooks" title={added ? added.name : "add a webhook"}
      footer={added && <button className="btn primary" onClick={onClose}>done</button>}>
      {added ? (
        <div className="stack">
          {added.format === "json" && (
            <>
              <p className="prose">
                your program checks with this key that a message really is from here. keep it there, it is not shown again.
              </p>
              <CopyField label="signing key" value={added.signing_key} />
            </>
          )}
          <p className="prose">see whether something arrives before you rely on it.</p>
          <Test id={added.id} onDone={onChanged} />
        </div>
      ) : (
        <form onSubmit={submit} className="stack">
          <label className="field">
            <span className="label">name</span>
            <input className="input" value={name} maxLength={60} autoComplete="off" onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">address</span>
            <input className="input mono" value={address} maxLength={2000} autoComplete="off" autoCapitalize="off" spellCheck={false}
              placeholder="https://" onChange={(e) => setAddress(e.target.value)} />
            <span className="muted">whoever knows it can write there. so after this only its first part is shown, also to other admins</span>
          </label>
          <div className="field">
            <span className="label">who reads it</span>
            <Segmented label="who reads it" value={format} options={FORMATS} onChange={setFormat} />
            <span className="muted">{FORMAT_HELP[format]}</span>
          </div>
          <div className="field">
            <span className="label">tells about</span>
            <Segmented label="tells about" value={level} options={LEVELS} onChange={setLevel} />
            <span className="muted">{LEVEL_HELP[level]}</span>
          </div>
          {error && <ErrorLine message={error} />}
          <div><button className="btn primary" type="submit" disabled={busy || !name.trim() || !address.trim()}>add</button></div>
        </form>
      )}
    </Drawer>
  );
}

function OneWebhook({ webhook: w, onClose, onChanged }: { webhook: Webhook; onClose: () => void; onChanged: () => void }) {
  const messages = useQuery<WebhookMessage[]>(`/webhooks/${w.id}/messages`);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (work: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
      setAsking(false);
      messages.reload();
      onChanged();
    }
  };
  const change = (changes: Partial<Pick<Webhook, "paused" | "min_severity">>) => run(() => api.patch(`/webhooks/${w.id}`, changes));

  return (
    <Drawer onClose={onClose} label={w.host} title={w.name}
      footer={asking ? (
        <>
          <span className="label">remove it for good?</span>
          <button className="btn" disabled={busy} onClick={() => setAsking(false)}>keep</button>
          <button className="btn primary" disabled={busy} onClick={() => run(() => api.delete(`/webhooks/${w.id}`))}>remove</button>
        </>
      ) : (
        <>
          <button className="btn" disabled={busy} onClick={() => change({ paused: !w.paused })}>{w.paused ? "start again" : "pause"}</button>
          <button className="btn" disabled={busy} onClick={() => setAsking(true)}>remove</button>
        </>
      )}>
      <div className="stack">
        {error && <ErrorLine message={error} />}
        <dl className="kv">
          <dt>state</dt>
          <dd>{standing(w)}{w.problem && !w.paused && <span className="sub hot">{w.problem}</span>}</dd>
          <dt>read by</dt>
          <dd>{w.format === "chat" ? "a chat" : "a program"}</dd>
          <dt>added</dt>
          <dd className="mono">{fmtDateTime(w.created_at)} utc</dd>
        </dl>
        {w.paused && <p className="muted">what happens while it is paused is not told afterwards either.</p>}
        <div className="field">
          <span className="label">tells about</span>
          <Segmented label="tells about" value={w.min_severity} options={LEVELS} onChange={(level) => void change({ min_severity: level })} />
          <span className="muted">{LEVEL_HELP[w.min_severity]}</span>
        </div>
        <Test id={w.id} onDone={() => { messages.reload(); onChanged(); }} />
        <Section title="messages" aside="the newest twenty">
          {messages.error && <ErrorLine message={messages.error} onRetry={messages.reload} />}
          {messages.data?.length === 0 && <p className="muted">none yet.</p>}
          {messages.data && messages.data.length > 0 && (
            <ul className="sessions">
              {messages.data.map((m) => (
                <li key={m.id}>
                  <div>
                    {m.incidents ? count(m.incidents, "incident") : "a test"}, {outcome(m)}
                    <span className="sub">{fmtDateTime(m.created_at)} utc{m.problem && ` / ${m.problem}`}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
    </Drawer>
  );
}

export default function Webhooks() {
  const list = useQuery<Webhook[]>("/webhooks");
  const [open, setOpen] = useState<number | "new" | null>(null);
  const shown = list.data?.find((w) => w.id === open);

  return (
    <div className="page">
      <PageHead title="webhooks" meta={list.data ? count(list.data.length, "webhook") : "loading"}
        actions={<button className="btn primary" onClick={() => setOpen("new")}>add a webhook</button>} />
      <p className="prose">
        they tell a chat or another program about incidents, so nobody has to keep this page open. an incident is told when it is
        new, when it gets worse, and when it goes on after it was resolved or quiet for a week. guessing that led nowhere and
        imported logs are left out.
      </p>
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={3} />}
      {list.data?.length === 0 && <Empty title="nobody is told yet">add the address that your chat gives you for incoming webhooks.</Empty>}
      {list.data && list.data.length > 0 && (
        <div className="table-wrap">
          <table className="wide">
            <thead><tr><th>name</th><th>state</th><th>tells about</th><th>last message</th></tr></thead>
            <tbody>
              {list.data.map((w) => (
                <tr key={w.id} className={`clickable ${open === w.id ? "selected" : ""}`} tabIndex={0}
                  onClick={() => setOpen(w.id)} onKeyDown={(e) => e.key === "Enter" && setOpen(w.id)}>
                  <td>{w.name}<span className="sub mono">{w.host}</span></td>
                  <td className={w.paused ? "faint" : undefined}>
                    {standing(w)}{w.problem && !w.paused && <span className="sub hot">{w.problem}</span>}
                  </td>
                  <td className="muted">{LEVEL_HELP[w.min_severity]}</td>
                  <td className="muted">{fmtRelative(w.last_sent)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {open === "new" && <AddWebhook onClose={() => setOpen(null)} onChanged={list.reload} />}
      {shown && <OneWebhook key={shown.id} webhook={shown} onClose={() => setOpen(null)} onChanged={list.reload} />}
    </div>
  );
}

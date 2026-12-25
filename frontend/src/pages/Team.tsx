import { useState, type FormEvent } from "react";

import Sessions from "../components/Sessions";
import { StoppedList } from "../components/Stopped";
import { Drawer, Empty, ErrorLine, Loading, PageHead, Pager, Section, Segmented } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { count, fmtDateTime, fmtNumber, fmtRelative, ROLE_HELP } from "../lib/format";
import type { Account, AccountLink, Page, RecordCheck, RecordEntry, Role, SignedIn, StoppedSignIn } from "../lib/types";
import { useDebounced, useQuery } from "../lib/useQuery";

const ROLES: { value: Role; label: string }[] = [
  { value: "reader", label: "reader" },
  { value: "analyst", label: "analyst" },
  { value: "admin", label: "admin" }
];
const AREAS = ["sign in", "accounts", "incidents", "alerts", "imports"];
const LIMIT = 50;
const HERE_ONLY = ["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname);

const standing = (a: Account) => {
  if (a.disabled) return "disabled";
  if (a.link_expires) return a.has_password ? "may choose a new password" : "has not chosen a password yet";
  if (!a.has_password) return a.from_environment ? "no password in the server's settings" : "the link ran out";
  return a.second_factor ? "active, with a second factor" : "active";
};

function CopyField({ value, label }: { value: string; label: string }) {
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

function OneTimeLink({ link, name }: { link: AccountLink; name: string }) {
  return (
    <div className="stack" role="status">
      <p className="prose">
        give this link to {name}. it opens the page to choose a password, works once until {fmtDateTime(link.expires_at)} utc, and is
        not shown again. whoever has it can take over the account, so send it where only {name} reads it.
      </p>
      <CopyField label="link" value={`${window.location.origin}/welcome#${link.token}`} />
      {HERE_ONLY && (
        <p className="muted">
          this address only works on this computer. open the console under the address the others use before you make a link, or
          put that in front of <code>/welcome</code>.
        </p>
      )}
    </div>
  );
}

function AddSomeone({ onClose, onAdded }: { onClose: () => void; onAdded: () => void }) {
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [link, setLink] = useState<AccountLink | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ link: AccountLink }>("/accounts", { name, username, role });
      setLink(res.link);
      onAdded();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer onClose={onClose} label="team" title={link ? name : "add someone"} footer={link && <button className="btn primary" onClick={onClose}>done</button>}>
      {link ? <OneTimeLink link={link} name={name} /> : (
        <form onSubmit={submit} className="stack">
          <label className="field">
            <span className="label">name</span>
            <input className="input" value={name} maxLength={80} autoComplete="off" onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">username, for signing in</span>
            <input className="input" value={username} maxLength={40} autoComplete="off" autoCapitalize="off" spellCheck={false}
              onChange={(e) => setUsername(e.target.value)} />
          </label>
          <div className="field">
            <span className="label">role</span>
            <Segmented label="role" value={role} options={ROLES} onChange={setRole} />
            <span className="muted">{ROLE_HELP[role]}</span>
          </div>
          {error && <ErrorLine message={error} />}
          <div><button className="btn primary" type="submit" disabled={busy || !name.trim() || !username.trim()}>add</button></div>
        </form>
      )}
    </Drawer>
  );
}

function Person({ account: a, stopped, self, onClose, onChanged }: {
  account: Account; stopped: StoppedSignIn[]; self: boolean; onClose: () => void; onChanged: () => void;
}) {
  const sessions = useQuery<SignedIn[]>(`/accounts/${a.id}/sessions`);
  const [name, setName] = useState(a.name);
  const [link, setLink] = useState<AccountLink | null>(null);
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
      onChanged();
    }
  };
  const change = (changes: Partial<Pick<Account, "name" | "role" | "disabled">>) => run(() => api.patch(`/accounts/${a.id}`, changes));
  const makeLink = () => run(async () => setLink((await api.post<{ link: AccountLink }>(`/accounts/${a.id}/link`, {})).link));

  const fixed = self ? "this is you. your password and your second factor are on your account page, the rest another admin can change."
    : a.from_environment ? "this account comes from the settings of the server and is changed there, with ADMIN_USERNAME, ADMIN_PASSWORD and ADMIN_DISPLAY_NAME. so there is always a way in."
      : null;

  return (
    <Drawer onClose={onClose} label={a.username} title={a.name}
      footer={!fixed && (
        <>
          <button className="btn" disabled={busy} onClick={() => change({ disabled: !a.disabled })}>{a.disabled ? "enable" : "disable"}</button>
          {!a.disabled && <button className="btn" disabled={busy} onClick={makeLink}>{a.has_password ? "link for a new password" : "new link"}</button>}
        </>
      )}>
      <div className="stack">
        {link && <OneTimeLink link={link} name={a.name} />}
        {error && <ErrorLine message={error} />}
        <dl className="kv">
          <dt>state</dt>
          <dd>{standing(a)}</dd>
          <dt>last signed in</dt>
          <dd className="mono">{a.last_login ? `${fmtDateTime(a.last_login)} utc` : "never"}</dd>
        </dl>
        {stopped.length > 0 && (
          <div className="field">
            <span className="label hot">somebody had the password</span>
            <p className="muted" style={{ margin: 0 }}>
              it was right, but no right code followed. {self ? "your account page asks whether that was you."
                : `ask ${a.name} whether that was them. if not, ${a.from_environment ? "ADMIN_PASSWORD has to be changed on the server." : "make a link for a new password."}`}
            </p>
            <StoppedList items={stopped} />
          </div>
        )}
        {fixed ? <p className="muted">{fixed}</p> : (
          <>
            <form className="field" onSubmit={(e) => { e.preventDefault(); void change({ name }); }}>
              <span className="label">name</span>
              <div className="inline-form">
                <input className="input" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} aria-label="name" />
                <button className="btn" type="submit" disabled={busy || !name.trim() || name.trim() === a.name}>rename</button>
              </div>
            </form>
            <div className="field">
              <span className="label">role</span>
              <Segmented label="role" value={a.role} options={ROLES} onChange={(role) => void change({ role })} />
              <span className="muted">{ROLE_HELP[a.role]}</span>
            </div>
          </>
        )}
        {a.second_factor && !self && (
          <div className="field">
            <span className="label">second factor</span>
            <p className="muted" style={{ margin: 0 }}>
              take it off only when {a.name} lost the phone and the recovery codes, and asked you in person. their password alone opens the
              account after that.
            </p>
            <div><button className="btn" disabled={busy} onClick={() => run(() => api.delete(`/accounts/${a.id}/second-factor`))}>remove second factor</button></div>
          </div>
        )}
        <Section title="signed in"><Sessions query={sessions} path={`/accounts/${a.id}/sessions`} /></Section>
      </div>
    </Drawer>
  );
}

// the record can be read here and nothing else. the database refuses to change it
function Record() {
  const [area, setArea] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [noted, setNoted] = useState("");
  const q = useDebounced(search.trim());
  const list = useQuery<Page<RecordEntry>>("/record", { area, q, limit: LIMIT, offset });
  const seal = noted.trim().toLowerCase();
  const complete = /^[0-9a-f]{64}$/.test(seal);
  const check = useQuery<RecordCheck>("/record/check", { seal: complete ? seal : undefined });

  return (
    <>
      <p className="muted" style={{ marginTop: 0 }}>
        everything people did here that changes something, and who tried to sign in. entries can be added but not changed or taken
        out, not even by an admin.
      </p>
      <div className="toolbar">
        <select className="select" value={area} onChange={(e) => { setArea(e.target.value); setOffset(0); }} aria-label="area">
          <option value="">everything</option>
          {AREAS.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <input className="input grow" placeholder="search for a person, an address or a word" value={search} maxLength={120}
          onChange={(e) => { setSearch(e.target.value); setOffset(0); }} aria-label="search the record" />
      </div>
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={6} />}
      {list.data?.items.length === 0 && <Empty title="nothing found">try another word or area.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead><tr><th className="num">no.</th><th>when (utc)</th><th>who</th><th>from</th><th>what</th></tr></thead>
              <tbody>
                {list.data.items.map((e) => (
                  <tr key={e.id}>
                    <td className="mono num faint">{e.id}</td>
                    <td className="mono">{fmtDateTime(e.at)}</td>
                    <td>{e.who ?? <span className="faint">nobody</span>}</td>
                    <td className="mono muted">{e.address ?? "-"}</td>
                    <td className="wrap">{e.what}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
        </>
      )}

      <Section title="is it complete?" className="section tight">
        {check.error && <ErrorLine message={check.error} onRetry={check.reload} />}
        {check.data && (
          <div className="stack">
            {check.data.broken_at !== null
              ? <ErrorLine message={`entry ${check.data.broken_at} does not follow from the one before it. somebody changed the record in the database.`} />
              : <p className="prose">all {fmtNumber(check.data.entries)} entries follow from each other, none was changed.</p>}
            <p className="muted">
              somebody with the password of the database could still cut off the end. so keep the newest seal somewhere else now and
              then, and look for it here later.
            </p>
            {check.data.seal && <CopyField label="newest seal" value={check.data.seal} />}
            <label className="field">
              <span className="label">a seal you kept</span>
              <input className="input mono" value={noted} maxLength={80} spellCheck={false} autoComplete="off" onChange={(e) => setNoted(e.target.value)} />
            </label>
            {seal && !complete && <p className="muted">a seal has 64 characters, 0 to 9 and a to f.</p>}
            {complete && !check.loading && (check.data.noted_at === null
              ? <ErrorLine message="not found. if this seal is from here, entries were removed after you kept it." />
              : <p className="prose" role="status">found, it belongs to entry {check.data.noted_at}. everything up to there is as it was.</p>)}
          </div>
        )}
      </Section>
    </>
  );
}

export default function Team() {
  const { user } = useAuth();
  const list = useQuery<Account[]>("/accounts");
  const stopped = useQuery<StoppedSignIn[]>("/auth/stopped");
  const stoppedAt = (id: number) => stopped.data?.filter((s) => s.account_id === id) ?? [];
  const [open, setOpen] = useState<number | "new" | null>(null);
  const person = list.data?.find((a) => a.id === open);

  return (
    <div className="page">
      <PageHead title="team" meta={list.data ? count(list.data.length, "account") : "loading"}
        actions={<button className="btn primary" onClick={() => setOpen("new")}>add someone</button>} />
      {list.error && <ErrorLine message={list.error} onRetry={list.reload} />}
      {!list.data && list.loading && <Loading rows={4} />}
      {list.data && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>name</th><th>role</th><th>state</th><th>last signed in</th><th className="num">sessions</th></tr></thead>
            <tbody>
              {list.data.map((a) => (
                <tr key={a.id} className={`clickable ${open === a.id ? "selected" : ""}`} tabIndex={0}
                  onClick={() => setOpen(a.id)} onKeyDown={(e) => e.key === "Enter" && setOpen(a.id)}>
                  <td>{a.name}{a.id === user?.id && <span className="faint"> / you</span>}<span className="sub mono">{a.username}</span></td>
                  <td>{a.role}</td>
                  <td className={a.disabled ? "faint" : "muted"}>
                    {standing(a)}{stoppedAt(a.id).length > 0 && <span className="sub hot">somebody had the password</span>}
                  </td>
                  <td className="muted">{a.last_login ? fmtRelative(a.last_login) : "never"}</td>
                  <td className="mono num">{a.sessions}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Section title="record" className="section"><Record /></Section>

      {open === "new" && <AddSomeone onClose={() => setOpen(null)} onAdded={list.reload} />}
      {person && (
        <Person key={person.id} account={person} stopped={stoppedAt(person.id)} self={person.id === user?.id}
          onClose={() => setOpen(null)} onChanged={list.reload} />
      )}
    </div>
  );
}

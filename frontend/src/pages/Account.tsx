import { useState, type FormEvent } from "react";
import { encode } from "uqr";

import Sessions from "../components/Sessions";
import { StoppedList } from "../components/Stopped";
import { ErrorLine, PageHead, Section } from "../components/ui";
import { api, devices } from "../lib/api";
import { useAuth } from "../lib/auth";
import { downloadFile, fmtDateTime, ROLE_HELP } from "../lib/format";
import type { SignedIn, StoppedSignIn, User } from "../lib/types";
import { useQuery } from "../lib/useQuery";

// runs something that can fail, and keeps what went wrong for the form it belongs to
function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run };
}

// with a new password or second factor the api forgets the browsers it knew, all but the one this is done in
async function changeLogin<T extends { device: string }>(user: User, path: string, body: unknown) {
  const res = await api.post<T>(path, body);
  devices.set(user.username, res.device);
  return res;
}

function PasswordField({ label, value, onChange, fresh = false }: { label: string; value: string; onChange: (v: string) => void; fresh?: boolean }) {
  return (
    <label className="field">
      <span className="label">{label}</span>
      <input className="input" type="password" autoComplete={fresh ? "new-password" : "current-password"} value={value}
        onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

function Password({ user }: { user: User }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [done, setDone] = useState(false);
  const { busy, error, run } = useAction();

  if (user.from_environment) {
    return (
      <p className="muted">
        this account belongs to the server. its password is <code>ADMIN_PASSWORD</code> in the settings of the dashboard, and
        changing it there ends all its sessions.
      </p>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setDone(false);
    void run(async () => {
      if (next !== again) throw new Error("the new password and its repetition do not match");
      await changeLogin(user, "/auth/password", { current, password: next });
      setCurrent("");
      setNext("");
      setAgain("");
      setDone(true);
    });
  };
  return (
    <form onSubmit={submit} className="stack">
      <input type="text" autoComplete="username" value={user.username} readOnly hidden />
      <PasswordField label="current password" value={current} onChange={setCurrent} />
      <PasswordField label="new password, at least 12 characters" value={next} onChange={setNext} fresh />
      <PasswordField label="new password once more" value={again} onChange={setAgain} fresh />
      {error && <ErrorLine message={error} />}
      {done && <p className="muted" role="status">changed. your other sessions have ended.</p>}
      <div><button className="btn" type="submit" disabled={busy || !current || !next || !again}>change password</button></div>
    </form>
  );
}

function Qr({ text }: { text: string }) {
  const rows = encode(text, { border: 2 }).data;
  const path = rows.flatMap((row, y) => row.map((dark, x) => (dark ? `M${x} ${y}h1v1h-1z` : ""))).join("");
  return (
    <svg className="qr" viewBox={`0 0 ${rows.length} ${rows.length}`} shapeRendering="crispEdges" role="img" aria-label="qr code for an authenticator app">
      <path d={path} />
    </svg>
  );
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <div className="stack">
      <p className="prose">
        it is on. these eight codes are for the day your phone is gone. each works once instead of a code from the app. they are
        not shown again, so keep them somewhere other than this computer.
      </p>
      <ul className="codes">{codes.map((c) => <li key={c}>{c}</li>)}</ul>
      <div className="row">
        <button className="btn" onClick={() => downloadFile("aegoria-recovery-codes.txt", `${codes.join("\n")}\n`, "text/plain")}>save as a file</button>
        <button className="btn primary" onClick={onDone}>i have them</button>
      </div>
    </div>
  );
}

function SecondFactor({ user, onChanged }: { user: User; onChanged: () => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const { busy, error, run } = useAction();

  const askPassword = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      if (user.second_factor) {
        await changeLogin(user, "/auth/second-factor/remove", { password });
        await onChanged();
      } else {
        setSetup(await api.post("/auth/second-factor", { password }));
      }
      setPassword("");
    });
  };
  const confirm = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const res = await changeLogin<{ recovery_codes: string[]; device: string }>(user, "/auth/second-factor/confirm", { code });
      setRecovery(res.recovery_codes);
      setSetup(null);
      setCode("");
      await onChanged();
    });
  };

  if (recovery) return <RecoveryCodes codes={recovery} onDone={() => setRecovery(null)} />;
  if (setup) {
    return (
      <form onSubmit={confirm} className="setup">
        <Qr text={setup.uri} />
        <div className="stack">
          <p className="prose">
            scan this with an authenticator app, then enter the code it shows. if you cannot scan it, type this key into the app:
          </p>
          <code className="block">{setup.secret.match(/.{4}/g)?.join(" ")}</code>
          <label className="field">
            <span className="label">code from the app</span>
            <input className="input mono" autoComplete="one-time-code" inputMode="numeric" maxLength={7} value={code} autoFocus
              onChange={(e) => setCode(e.target.value)} />
          </label>
          {error && <ErrorLine message={error} />}
          <div className="row">
            <button className="btn primary" type="submit" disabled={busy || !/^\d{3}\s?\d{3}$/.test(code.trim())}>turn on</button>
            <button className="btn" type="button" onClick={() => setSetup(null)}>cancel</button>
          </div>
        </div>
      </form>
    );
  }
  return (
    <form onSubmit={askPassword} className="stack">
      <p className="prose">
        {user.second_factor
          ? "on. signing in takes your password and a code from your app."
          : "off. with it, a stolen password alone does not open your account: signing in also takes a code from an app on your phone."}
      </p>
      <PasswordField label={`your password, to turn it ${user.second_factor ? "off" : "on"}`} value={password} onChange={setPassword} />
      {error && <ErrorLine message={error} />}
      <div><button className="btn" type="submit" disabled={busy || !password}>{user.second_factor ? "turn off" : "set up"}</button></div>
    </form>
  );
}

function WasItYou({ user }: { user: User }) {
  const { data, reload } = useQuery<StoppedSignIn[]>("/auth/stopped");
  const { busy, error, run } = useAction();
  const own = data?.filter((s) => s.account_id === user.id) ?? [];
  if (own.length === 0) return null;
  const claim = (address: string) => run(async () => {
    await api.delete(`/auth/stopped/${encodeURIComponent(address)}`);
    reload();
  });
  return (
    <Section title="was this you?" className="warned">
      <p className="prose">
        somebody had the right password for your account, but no right code to go with it. if that was not you, your password is
        out: {user.from_environment ? <>change <code>ADMIN_PASSWORD</code> in the settings of the dashboard</> : "change it below"},
        and everywhere else you use it.
      </p>
      <StoppedList items={own} busy={busy} onClaim={claim} />
      {error && <ErrorLine message={error} />}
    </Section>
  );
}

export default function Account() {
  const { user, signOut, refresh } = useAuth();
  const sessions = useQuery<SignedIn[]>("/auth/sessions");
  if (!user) return null;
  const here = sessions.data?.find((s) => s.current);

  return (
    <div className="page">
      <PageHead title="your account" meta={`${user.name} / ${user.username}`} actions={<button className="btn" onClick={signOut}>sign out</button>} />
      <WasItYou user={user} />
      <div className="grid">
        <Section title="you" className="span-5">
          <dl className="kv">
            <dt>role</dt>
            <dd>{user.role} <span className="sub">{ROLE_HELP[user.role]}</span></dd>
            <dt>this session ends</dt>
            <dd className="mono">{here ? `${fmtDateTime(here.expires_at)} utc` : "-"}</dd>
          </dl>
        </Section>
        <Section title="second factor" className="span-7"><SecondFactor user={user} onChanged={refresh} /></Section>
      </div>
      <div className="grid section">
        <Section title="password" className="span-5"><Password user={user} /></Section>
        <Section title="where you are signed in" className="span-7"><Sessions query={sessions} path="/auth/sessions" /></Section>
      </div>
    </div>
  );
}

import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import Entrance from "../components/Entrance";
import { ErrorLine } from "../components/ui";
import type { ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";

export default function Login() {
  const { user, signIn } = useAuth();
  const navigate = useNavigate();
  const state = useLocation().state as { from?: string; username?: string; note?: string } | null;
  const [username, setUsername] = useState(state?.username ?? "");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState<string | null>(null); // null until the account turns out to need one
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // only same-app paths are honoured as a return target
  const from = state?.from;
  const target = from && from.startsWith("/") && !from.startsWith("//") ? from : "/";

  if (user) return <Navigate to={target} replace />;

  const startAgain = () => {
    setCode(null);
    setPassword("");
    setError(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(username.trim(), password, code ?? undefined);
      navigate(target, { replace: true });
    } catch (err) {
      const { message, needs } = err as ApiError;
      if (needs !== "code") startAgain();
      // being asked for the code the first time is no mistake
      if (needs !== "code" || code !== null) setError(message);
      if (needs === "code") setCode("");
    } finally {
      setBusy(false);
    }
  };

  if (code !== null) {
    return (
      <Entrance title="one more step" note="enter the code from your authenticator app, or one of your recovery codes.">
        <form onSubmit={submit} noValidate key="code">
          <label className="field">
            <span className="label">code</span>
            <input className="input mono" autoComplete="one-time-code" autoCapitalize="off" spellCheck={false} maxLength={40}
              value={code} autoFocus onChange={(e) => setCode(e.target.value)} />
          </label>
          {error && <ErrorLine message={error} />}
          <button className="btn primary wide" type="submit" disabled={busy || !code.trim()}>{busy ? "checking" : "sign in"}</button>
          <button className="btn wide" type="button" onClick={startAgain}>back</button>
        </form>
      </Entrance>
    );
  }

  return (
    <Entrance title="sign in" note={state?.note ?? "sessions end when the tab closes. if you have no account yet, an admin can make you one."}>
      <form onSubmit={submit} noValidate key="password">
        <label className="field">
          <span className="label">username</span>
          <input className="input" autoComplete="username" autoCapitalize="off" spellCheck={false} value={username} autoFocus={!username}
            onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="field">
          <span className="label">password</span>
          <input className="input" type="password" autoComplete="current-password" value={password} autoFocus={Boolean(username)}
            onChange={(e) => setPassword(e.target.value)} />
        </label>
        {error && <ErrorLine message={error} />}
        <button className="btn primary wide" type="submit" disabled={busy || !username.trim() || !password}>{busy ? "checking" : "sign in"}</button>
      </form>
    </Entrance>
  );
}

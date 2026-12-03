import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { useAuth } from "../lib/auth";

export default function Login() {
  const { user, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // only same-app paths are honoured as a return target
  const from = (location.state as { from?: string } | null)?.from;
  const target = from && from.startsWith("/") && !from.startsWith("//") ? from : "/";

  if (user) return <Navigate to={target} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(username.trim(), password);
      navigate(target, { replace: true });
    } catch (err) {
      setError((err as Error).message);
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <section className="login-art">
        <img src="/mark.png" alt="aegoria" />
        <div>
          <h1>
            observe.
            <br />
            detect.
            <br />
            protect.
          </h1>
          <p className="label" style={{ marginTop: 24 }}>
            rust telemetry engine / ai analysis / one console
          </p>
        </div>
      </section>

      <section className="login-form">
        <form onSubmit={submit} noValidate>
          <div>
            <div className="label">aegoria console</div>
            <h2 style={{ font: "300 30px/1.1 var(--sans)", margin: "10px 0 6px" }}>sign in</h2>
            <p className="muted" style={{ margin: 0 }}>operator access only. sessions end when the tab closes.</p>
          </div>

          <label className="field">
            <span className="label">username</span>
            <input className="input" autoComplete="username" value={username} autoFocus
              onChange={(e) => setUsername(e.target.value)} required />
          </label>

          <label className="field">
            <span className="label">password</span>
            <input className="input" type="password" autoComplete="current-password" value={password}
              onChange={(e) => setPassword(e.target.value)} required />
          </label>

          {error && <div className="error-line" role="alert">{error}</div>}

          <button className="btn primary" type="submit" disabled={busy || !username || !password}
            style={{ height: 42, justifyContent: "center" }}>
            {busy ? "checking" : "sign in"}
          </button>
        </form>
      </section>
    </div>
  );
}

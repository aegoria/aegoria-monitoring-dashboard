import { useEffect, useState, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";

import Entrance from "../components/Entrance";
import { ErrorLine } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";

interface Owner {
  username: string;
  name: string;
}

// where the link of an admin leads: its owner chooses a password. the token is behind the # of the address, which
// browsers keep to themselves, so it is in no log of a server on the way
export default function Welcome() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  const { hash } = useLocation();
  const [token] = useState(hash.slice(1));
  const [owner, setOwner] = useState<Owner | null>(null);
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(token ? null : "this page only opens with the link an admin gave you");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return;
    navigate("/welcome", { replace: true }); // it does not stay in the address or the history
    api.post<Owner>("/auth/link", { token }).then(setOwner).catch((err: Error) => setError(err.message));
  }, [token, navigate]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (password !== again) return setError("the two do not match");
    setBusy(true);
    setError(null);
    try {
      const { username } = await api.post<Owner>("/auth/link", { token, password });
      if (user) signOut();
      navigate("/login", { replace: true, state: { username, note: "your password is saved. sign in with it now." } });
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };

  return (
    <Entrance title={owner ? `hello, ${owner.name}` : "choose a password"}
      note={owner ? <>choose a password for your account <strong>{owner.username}</strong>. at least 12 characters, a few words are better than symbols.</> : ""}>
      {owner && (
        <form onSubmit={submit} noValidate>
          {/* for password managers, or they would save the password without a name */}
          <input type="text" autoComplete="username" value={owner.username} readOnly hidden />
          <label className="field">
            <span className="label">password</span>
            <input className="input" type="password" autoComplete="new-password" value={password} autoFocus onChange={(e) => setPassword(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">once more</span>
            <input className="input" type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} />
          </label>
          {error && <ErrorLine message={error} />}
          <button className="btn primary wide" type="submit" disabled={busy || !password || !again}>{busy ? "saving" : "save"}</button>
        </form>
      )}
      {!owner && error && <ErrorLine message={error} />}
    </Entrance>
  );
}

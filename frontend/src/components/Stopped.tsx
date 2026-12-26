import { Link, useLocation } from "react-router-dom";

import { useAuth } from "../lib/auth";
import { count, fmtDateTime } from "../lib/format";
import type { StoppedSignIn } from "../lib/types";

// sign ins that had the right password, and then a wrong code or none. the owner of the account is asked about them on
// every page, admins see them where they come in
export function StoppedNotice({ items }: { items: StoppedSignIn[] }) {
  const { user } = useAuth();
  const { pathname } = useLocation();
  const own = items.some((s) => s.account_id === user?.id);
  const others = [...new Set(items.filter((s) => s.account_id !== user?.id).map((s) => s.name))];
  return (
    <>
      {own && pathname !== "/account" && (
        <p className="error-line notice-line" role="alert">
          somebody had your password, but no right code to go with it. <Link to="/account">was that you?</Link>
        </p>
      )}
      {others.length > 0 && pathname === "/" && (
        <p className="error-line notice-line" role="alert">
          somebody had the password of {new Intl.ListFormat("en-GB").format(others)}, but no right code to go with it.{" "}
          <Link to="/team">see the team page</Link>
        </p>
      )}
    </>
  );
}

export function StoppedList({ items, onClaim, busy }: { items: StoppedSignIn[]; onClaim?: (address: string) => void; busy?: boolean }) {
  return (
    <ul className="sessions">
      {items.map((s) => (
        <li key={s.address}>
          <div>
            <span className="mono">{s.address}</span>
            <span className="sub">{s.wrong_codes ? count(s.wrong_codes, "wrong code") : "gave no code"} / last {fmtDateTime(s.last_at)} utc</span>
          </div>
          {onClaim && <button className="btn" disabled={busy} onClick={() => onClaim(s.address)}>that was me</button>}
        </li>
      ))}
    </ul>
  );
}

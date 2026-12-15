import { Link, useLocation } from "react-router-dom";

import { PageHead } from "../components/ui";

// an address with no page, or a page whose record does not exist (or a malformed id)
export default function NotFound({ what, back, hint }: { what?: string; back?: [path: string, label: string]; hint?: string }) {
  const { pathname } = useLocation();
  const [path, label] = back ?? ["/", "the overview"];
  return (
    <div className="page">
      <PageHead title={what ? `${what} not found` : "not found"} meta={<span className="exact">{pathname}</span>} />
      <p className="prose lead">
        {what ? `there is no ${what} at this address.` : "there is no page at this address."}{" "}
        {hint ?? "it may have been an old link, or a typo."}
      </p>
      <p><Link to={path} className="btn">go to {label}</Link></p>
    </div>
  );
}

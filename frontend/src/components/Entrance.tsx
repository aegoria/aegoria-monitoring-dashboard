import type { ReactNode } from "react";

// the two pages outside the console: signing in, and choosing a password
export default function Entrance({ title, note, children }: { title: string; note: ReactNode; children: ReactNode }) {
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
        <div>
          <div className="label">aegoria console</div>
          <h2>{title}</h2>
          <p className="muted">{note}</p>
          {children}
        </div>
      </section>
    </div>
  );
}

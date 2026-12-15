// a page that crashes shows what happened and a way out, instead of an empty screen
import { Component, type ReactNode } from "react";

export default class Boundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="page">
        <header className="page-head"><div><h1>something went wrong</h1><p className="label">this page could not be shown</p></div></header>
        <p className="prose lead">
          the rest of the console still works. reload to try again. if it keeps happening, the browser console has the details.
        </p>
        <p className="mono faint">{this.state.error.message}</p>
        <button className="btn primary" onClick={() => location.reload()}>reload</button>
      </div>
    );
  }
}

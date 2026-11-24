import { useCallback, useRef, useState } from "react";
import { clock, fmt } from "../api.js";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";
import { ACTIONS, REASONS } from "../labels.js";

function describe(e) {
  if (e.type === "security") return `${REASONS[e.reason] || e.reason}${e.detail ? `: ${e.detail}` : ""}`;
  if (e.type === "transaction") {
    const who = e.merchant_name || e.merchant || "unknown merchant";
    return `${fmt(e.amount)} MAD at ${who} · code ${e.response_code}${e.decision ? ` · AI ${e.decision}` : ""}`;
  }
  if (e.type === "response") return `${ACTIONS[e.action] || e.action}: ${e.target} (${e.automatic ? "agent" : e.by})`;
  return e.detail || e.action || e.type;
}

function tone(e) {
  if (e.type === "security") return "danger";
  if (e.type === "response") return "info";
  if (e.type === "transaction") return e.decision === "DECLINE" ? "danger" : e.decision === "REVIEW" ? "warn" : e.response_code === "00" ? "ok" : "";
  return "";
}

export default function Soc({ api, overview, refresh, notify }) {
  const [events, setEvents] = useState([]);
  const last = useRef(0);
  const load = useCallback(async () => {
    try {
      const fresh = await api(`/soc/events?since=${last.current}`);
      if (fresh.length) {
        const newest = fresh[fresh.length - 1].seq;
        // Apres un reset, la numerotation repart de zero : on repart d'un fil vide.
        setEvents((old) => (newest < last.current ? fresh : [...old, ...fresh]).slice(-250));
        last.current = newest;
      } else if (overview && overview.last_seq < last.current) {
        last.current = 0;
        setEvents([]);
      }
    } catch { /* la page affiche les donnees deja chargees */ }
  }, [api, overview]);
  usePoll(load, 2000, [load]);

  if (!overview) return <div className="row muted"><span className="spinner" />Loading the security console</div>;
  const c = overview.counters;
  const blocked = Object.entries(overview.blocked_attacks).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...blocked.map(([, n]) => n));

  async function toggleAgent() {
    try {
      await api("/soc/agent", { method: "POST", body: { enabled: !overview.agent.enabled } });
      refresh();
      notify(overview.agent.enabled ? "Response agent off: alerts wait for you" : "Response agent on");
    } catch (e) { notify(e.message); }
  }

  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Live monitor</h1><p>Everything the gateway accepts or refuses, as it happens. No card number ever appears here: only tokens.</p></div>
      </div>

      <div className="kpis">
        <div className="kpi"><b>{c.transactions || 0}</b><span>Payments seen</span></div>
        <div className="kpi"><b>{c.approved || 0}</b><span>Approved</span></div>
        <div className="kpi"><b>{c.fraud_declined || 0}</b><span>Refused by the fraud AI</span></div>
        <div className="kpi"><b>{c.fraud_review || 0}</b><span>Sent to review</span></div>
        <div className="kpi"><b>{c.security_events || 0}</b><span>Attacks refused</span></div>
        <div className={`kpi ${overview.open_alerts ? "alert" : ""}`}><b>{overview.open_alerts}</b><span>Open alerts</span></div>
      </div>

      <div className="cols">
        <section className="card">
          <div className="row between"><h2>Event feed</h2><span className="chip ok"><span className="spinner" style={{ width: 10, height: 10 }} />live</span></div>
          {events.length === 0 ? <div className="empty" style={{ marginTop: 12 }}>No event yet. Launch an attack from the lab, or sign in as a customer and pay.</div> : (
            <div className="feed">
              {[...events].reverse().map((e) => (
                <div className="feed-line" key={e.seq}>
                  <time>{clock(e.ts)}</time>
                  <span className="kind"><span className={`chip ${tone(e)}`}>{e.type}</span></span>
                  <span><b>{e.terminal || e.user || "system"}</b> <span className="muted">{describe(e)}</span></span>
                </div>
              ))}
            </div>
          )}
        </section>

        <div className="stack lg">
          <section className="card stack">
            <div className="row between"><h2>Response agent</h2>
              <button className="switch" role="switch" aria-checked={overview.agent.enabled} aria-label="Automatic response" onClick={toggleAgent} /></div>
            <p className="small muted">{overview.agent.enabled
              ? "On: the agent applies the playbooks below as soon as a serious alert arrives."
              : "Off: nothing is done automatically. Alerts wait for an analyst."}</p>
            {overview.agent.playbooks.map((p) => (
              <div key={p.when} className="small"><b>When:</b> {p.when}.<br /><b>Then:</b> {p.then}.</div>
            ))}
            {overview.quarantined.length > 0 && (
              <div className="banner warn"><Icon name="lock" /><div><strong>In quarantine</strong><p>{overview.quarantined.join(", ")}. Release them from the System page.</p></div></div>
            )}
          </section>

          <section className="card">
            <h2>Attacks refused, by protection</h2>
            {blocked.length === 0 ? <p className="small muted" style={{ marginTop: 8 }}>None so far.</p> : blocked.map(([reason, n]) => (
              <div className="bar-row" key={reason}>
                <span>{REASONS[reason] || reason}</span>
                <span className="bar"><i style={{ width: `${(n / max) * 100}%` }} /></span>
                <b className="num" style={{ textAlign: "right" }}>{n}</b>
              </div>
            ))}
          </section>

          <section className="card">
            <h2>Latest actions</h2>
            {overview.actions.length === 0 ? <p className="small muted" style={{ marginTop: 8 }}>No action taken yet.</p> : overview.actions.slice(0, 8).map((a, i) => (
              <div className="feed-line" key={i} style={{ gridTemplateColumns: "62px minmax(0,1fr)" }}>
                <time>{clock(a.ts)}</time>
                <span><b>{ACTIONS[a.action] || a.action}</b> {a.target} <span className="muted">· {a.automatic ? "response agent" : a.by}</span></span>
              </div>
            ))}
          </section>
        </div>
      </div>
    </div>
  );
}

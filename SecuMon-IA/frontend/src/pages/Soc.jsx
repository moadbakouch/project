import { useCallback, useRef, useState } from "react";
import { clock, fmt } from "../api.js";
import { usePoll } from "../App.jsx";
import { ACTIONS, DECISIONS, EVENT_TYPES, REASONS } from "../labels.js";

function describe(e) {
  if (e.type === "security") return `${REASONS[e.reason] || e.reason}${e.detail ? `: ${e.detail}` : ""}`;
  if (e.type === "transaction") {
    return `${fmt(e.amount)} MAD, ${e.merchant_name || e.merchant || "commerçant inconnu"}, code ${e.response_code}${e.decision ? `, ${DECISIONS[e.decision] || e.decision}` : ""}`;
  }
  if (e.type === "response") return `${ACTIONS[e.action] || e.action}: ${e.target} (${e.automatic ? "agent" : e.by})`;
  return e.detail || e.action || e.type;
}

function tone(e) {
  if (e.type === "security") return "red";
  if (e.type === "response") return "blue";
  if (e.type === "transaction") return e.decision === "DECLINE" ? "red" : e.decision === "REVIEW" ? "amber" : e.response_code === "00" ? "green" : "";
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
        // Apres un reset la numerotation repart de zero : on repart d'un fil vide.
        setEvents((old) => (newest < last.current ? fresh : [...old, ...fresh]).slice(-250));
        last.current = newest;
      } else if (overview && overview.last_seq < last.current) {
        last.current = 0;
        setEvents([]);
      }
    } catch { /* garde les donnees deja chargees */ }
  }, [api, overview]);
  usePoll(load, 2000, [load]);

  if (!overview) return <div className="row muted"><span className="spinner" />Chargement</div>;
  const c = overview.counters;
  const blocked = Object.entries(overview.blocked_attacks).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...blocked.map(([, n]) => n));

  async function toggleAgent() {
    try {
      await api("/soc/agent", { method: "POST", body: { enabled: !overview.agent.enabled } });
      refresh();
    } catch (e) { notify(e.message); }
  }

  return (
    <div className="stack lg">
      <div className="page-head"><h1>Événements</h1><span className="small muted">Actualisation automatique, 2 s</span></div>

      <div className="stats">
        <div className="stat"><span>Paiements</span><b>{c.transactions || 0}</b></div>
        <div className="stat"><span>Acceptés</span><b>{c.approved || 0}</b></div>
        <div className="stat"><span>Refusés par le moteur de fraude</span><b>{c.fraud_declined || 0}</b></div>
        <div className="stat"><span>Envoyés en revue</span><b>{c.fraud_review || 0}</b></div>
        <div className="stat"><span>Événements de sécurité</span><b>{c.security_events || 0}</b></div>
        <div className={`stat ${overview.open_alerts ? "alert" : ""}`}><span>Alertes ouvertes</span><b>{overview.open_alerts}</b></div>
      </div>

      <div className="cols">
        <section className="panel">
          <div className="panel-head"><h2>Journal d'événements</h2><span className="small muted">{events.length} affichés, jetons uniquement</span></div>
          {events.length === 0 ? <div className="empty">Aucun événement</div> : (
            <div className="feed table-wrap">
              <table className="table">
                <thead><tr><th>Heure</th><th className="hide-sm">Type</th><th className="hide-sm">Source</th><th>Détail</th></tr></thead>
                <tbody>
                  {[...events].reverse().map((e) => (
                    <tr key={e.seq}>
                      <td className="mono small">{clock(e.ts)}</td>
                      <td className="hide-sm" style={{ whiteSpace: "nowrap" }}><span className={`dot ${tone(e)}`} />{EVENT_TYPES[e.type] || e.type}</td>
                      <td className="mono small hide-sm">{e.terminal || e.user || "système"}</td>
                      <td><span className="show-sm"><span className={`dot ${tone(e)}`} /><span className="mono small">{e.terminal || e.user || "système"}</span> </span>{describe(e)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="stack">
          <section className="panel">
            <div className="panel-head"><h2>Réponse automatique</h2>
              <button className="switch" role="switch" aria-checked={overview.agent.enabled} aria-label="Réponse automatique" onClick={toggleAgent} /></div>
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Déclencheur</th><th>Action</th></tr></thead>
              <tbody>{overview.agent.playbooks.map((p) => (<tr key={p.when}><td>{p.when}</td><td>{p.then}</td></tr>))}</tbody>
            </table></div>
          </section>

          <section className="panel">
            <div className="panel-head"><h2>Refus par contrôle</h2></div>
            <div className="panel-body">
              {blocked.length === 0 ? <span className="muted">Aucun</span> : blocked.map(([reason, n]) => (
                <div className="bar-row" key={reason}>
                  <span>{REASONS[reason] || reason}</span>
                  <span className="bar"><i style={{ width: `${(n / max) * 100}%` }} /></span>
                  <span className="num right">{n}</span>
                </div>
              ))}
            </div>
          </section>

          <section className="panel">
            <div className="panel-head"><h2>Actions</h2>
              {overview.quarantined.length > 0 && <span className="tag amber">{overview.quarantined.length} en quarantaine</span>}</div>
            {overview.actions.length === 0 ? <div className="empty">Aucune</div> : (
              <div className="table-wrap"><table className="table"><tbody>
                {overview.actions.slice(0, 8).map((a, i) => (
                  <tr key={i}><td className="mono small">{clock(a.ts)}</td><td>{ACTIONS[a.action] || a.action}</td>
                    <td className="mono small">{a.target}</td><td className="small muted">{a.automatic ? "agent" : a.by}</td></tr>
                ))}
              </tbody></table></div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}

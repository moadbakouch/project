import { useCallback, useState } from "react";
import { when } from "../api.js";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";

export default function SocAlerts({ api, refresh, notify }) {
  const [alerts, setAlerts] = useState(null);
  const [onlyOpen, setOnlyOpen] = useState(true);
  const load = useCallback(async () => {
    try { setAlerts(await api("/soc/alerts")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 2500, [load]);

  async function act(path, message) {
    try {
      await api(path, { method: "POST" });
      await load();
      refresh();
      if (message) notify(message);
    } catch (e) { notify(e.message); }
  }

  const list = (alerts || []).filter((a) => !onlyOpen || a.status === "open");
  const open = (alerts || []).filter((a) => a.status === "open").length;
  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Alerts</h1><p>Raised by the intrusion detection rules, the terminal behaviour model and the fraud engines.
          Repeats of the same alert are grouped with a counter.</p></div>
        <div className="row wrap">
          <div className="segmented" role="group">
            <button aria-pressed={onlyOpen} onClick={() => setOnlyOpen(true)}>Open ({open})</button>
            <button aria-pressed={!onlyOpen} onClick={() => setOnlyOpen(false)}>All</button>
          </div>
          <button className="btn" disabled={!open} onClick={() => act("/soc/alerts/ack-all", "All alerts acknowledged")}>Acknowledge all</button>
        </div>
      </div>

      {!alerts ? <div className="row muted"><span className="spinner" />Loading</div>
        : list.length === 0 ? <div className="empty">No {onlyOpen ? "open " : ""}alert. Launch an attack from the lab to see one appear.</div> : (
          <section className="card">
            {list.map((a) => (
              <article key={a.id} className={`alert-item ${a.status === "open" ? "" : "done"}`}>
                <span className={`sev ${a.severity}`} title={a.severity} />
                <div className="stack" style={{ gap: 6 }}>
                  <div className="row between wrap">
                    <div className="row wrap" style={{ gap: 8 }}>
                      <b>{a.title}</b>
                      <span className={`chip ${a.severity === "critical" ? "danger" : a.severity === "high" ? "warn" : ""}`}>{a.severity}</span>
                      {a.count > 1 && <span className="chip">seen {a.count} times</span>}
                    </div>
                    <span className="small muted">{when(a.last_ts)}</span>
                  </div>
                  <p className="small">{a.description}</p>
                  <div className="small muted">
                    <span className="mono">{a.id}</span> · {a.source_kind} <b>{a.source}</b> · {a.category}
                    {a.details?.score != null && <> · behaviour score {a.details.score} (alert above {a.details.threshold})</>}
                    {a.details?.window && <> · {a.details.window.messages} messages, {a.details.window.declined} refused, {a.details.window.distinct_cards} cards in 30 s</>}
                  </div>
                  <div className="row between wrap">
                    <span className="small"><Icon name="info" size={14} style={{ verticalAlign: "-2px" }} /> {a.recommendation}</span>
                    {a.status === "open" && <button className="btn sm" onClick={() => act(`/soc/alerts/${a.id}/ack`)}>Acknowledge</button>}
                  </div>
                </div>
              </article>
            ))}
          </section>
        )}
    </div>
  );
}

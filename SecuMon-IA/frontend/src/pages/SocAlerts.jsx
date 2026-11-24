import { useCallback, useState } from "react";
import { when } from "../api.js";
import { usePoll } from "../App.jsx";

export default function SocAlerts({ api, refresh, notify }) {
  const [alerts, setAlerts] = useState(null);
  const [onlyOpen, setOnlyOpen] = useState(true);
  const [open, setOpen] = useState(null);
  const load = useCallback(async () => {
    try { setAlerts(await api("/soc/alerts")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 2500, [load]);

  async function act(path) {
    try {
      await api(path, { method: "POST" });
      await load();
      refresh();
    } catch (e) { notify(e.message); }
  }

  const list = (alerts || []).filter((a) => !onlyOpen || a.status === "open");
  const count = (alerts || []).filter((a) => a.status === "open").length;
  return (
    <>
      <div className="page-head">
        <h1>Alerts</h1>
        <button className="btn" disabled={!count} onClick={() => act("/soc/alerts/ack-all")}>Acknowledge all</button>
      </div>
      <div className="panel">
        <div className="tabs" style={{ padding: "0 16px" }} role="group">
          <button aria-pressed={onlyOpen} onClick={() => setOnlyOpen(true)}>Open ({count})</button>
          <button aria-pressed={!onlyOpen} onClick={() => setOnlyOpen(false)}>All ({(alerts || []).length})</button>
        </div>
        {!alerts ? <div className="empty"><span className="spinner" /></div>
          : list.length === 0 ? <div className="empty">No alerts</div> : (
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Severity</th><th>Alert</th><th className="hide-sm">Source</th><th className="right hide-sm">Count</th><th className="hide-sm">Last seen</th><th /></tr></thead>
                <tbody>
                  {list.map((a) => (
                    <tr key={a.id} style={a.status === "open" ? undefined : { color: "var(--text-3)" }}>
                      <td><span className={`sev ${a.severity}`}>{a.severity}</span></td>
                      <td>
                        <button className="btn ghost sm" style={{ padding: 0, height: "auto", fontWeight: 600, fontSize: 14, whiteSpace: "normal", textAlign: "left" }}
                                aria-expanded={open === a.id} onClick={() => setOpen(open === a.id ? null : a.id)}>{a.title}</button>
                        {open === a.id && (
                          <div className="small" style={{ marginTop: 6 }}>
                            <p>{a.description}</p>
                            <p className="muted" style={{ marginTop: 4 }}>Recommended: {a.recommendation}</p>
                            <p className="muted mono" style={{ marginTop: 4 }}>{a.id} · {a.source_kind} {a.source} · seen {a.count}x</p>
                            {a.details?.score != null && <p className="muted mono" style={{ marginTop: 4 }}>score {a.details.score}, threshold {a.details.threshold}</p>}
                            {a.details?.window && <p className="muted mono">{a.details.window.messages} messages, {a.details.window.declined} refused, {a.details.window.distinct_cards} cards / 30 s</p>}
                          </div>
                        )}
                      </td>
                      <td className="mono small hide-sm">{a.source}</td>
                      <td className="num right hide-sm">{a.count}</td>
                      <td className="small hide-sm" style={{ whiteSpace: "nowrap" }}>{when(a.last_ts)}</td>
                      <td className="right">{a.status === "open" && <button className="btn sm" onClick={() => act(`/soc/alerts/${a.id}/ack`)}>Ack</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </div>
    </>
  );
}

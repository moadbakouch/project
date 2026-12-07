import { useCallback, useState } from "react";
import { clock, fmt, when } from "../api.js";
import { usePoll } from "../App.jsx";
import { SEVERITY } from "../labels.js";
import { INCIDENT_STATUS, RESOLUTIONS, TIMELINE_KINDS, duration } from "../socLabels.js";

export default function Incidents({ api, me, notify, refresh }) {
  const [data, setData] = useState(null);
  const [team, setTeam] = useState([]);
  const [selected, setSelected] = useState(null);
  const [onlyOpen, setOnlyOpen] = useState(true);
  const [comment, setComment] = useState("");
  const [reason, setReason] = useState("");
  const [resolution, setResolution] = useState("true_positive");
  const [note, setNote] = useState("");
  const [draft, setDraft] = useState(null);       // { title, severity, alerts: [] }
  const load = useCallback(async () => {
    try {
      const [incidents, people] = await Promise.all([api("/soc/incidents"), api("/soc/team")]);
      setData(incidents);
      setTeam(people.filter((p) => p.soc_role !== "auditor"));
    } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);

  async function act(path, body, done) {
    try {
      const result = await api(path, { method: "POST", body });
      await load();
      refresh();
      if (done) done(result);
      return result;
    } catch (e) {
      notify(e.message);
      return null;
    }
  }

  if (!data) return <div className="row muted"><span className="spinner" />Chargement</div>;
  const canWrite = me?.can_write;
  const list = data.incidents.filter((i) => !onlyOpen || i.status !== "resolved");
  const current = list.find((i) => i.id === selected) || list[0];
  const base = current ? `/soc/incidents/${current.id}` : "";
  const resolved = current?.status === "resolved";
  const leadOnly = current?.status === "escalated" && !me?.is_lead;

  return (
    <div className="stack">
      <div className="row between wrap">
        <div className="tabs" role="group" style={{ borderBottom: 0 }}>
          <button aria-pressed={onlyOpen} onClick={() => setOnlyOpen(true)}>Ouverts ({data.open})</button>
          <button aria-pressed={!onlyOpen} onClick={() => setOnlyOpen(false)}>Tous ({data.incidents.length})</button>
        </div>
        {canWrite && !draft && (
          <button className="btn" onClick={() => setDraft({ title: "", severity: "medium", alerts: [] })}>Ouvrir un incident</button>
        )}
      </div>

      {draft && (
        <form className="panel pad stack" onSubmit={async (e) => {
          e.preventDefault();
          const made = await act("/soc/incidents", { title: draft.title, severity: draft.severity, alert_ids: draft.alerts });
          if (made) { setDraft(null); setSelected(made.id); setOnlyOpen(true); }
        }}>
          <h2>Nouvel incident</h2>
          <div className="row wrap">
            <label className="field grow"><span>Titre</span>
              <input className="input" maxLength={140} value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} /></label>
            <label className="field"><span>Gravité</span>
              <select className="input" value={draft.severity} onChange={(e) => setDraft({ ...draft, severity: e.target.value })}>
                {Object.entries(SEVERITY).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              </select></label>
          </div>
          {data.unlinked_alerts.length > 0 && (
            <div className="field"><span>Alertes ouvertes à rattacher</span>
              <div className="list">
                {data.unlinked_alerts.map((a) => (
                  <label key={a.id} className="list-row" style={{ cursor: "pointer" }}>
                    <input type="checkbox" checked={draft.alerts.includes(a.id)} onChange={(e) => setDraft({
                      ...draft, alerts: e.target.checked ? [...draft.alerts, a.id] : draft.alerts.filter((x) => x !== a.id) })} />
                    <span className="grow">{a.title}<span className="sub" style={{ display: "block" }}><span className="mono">{a.id}</span>, {a.source}</span></span>
                    <span className={`sev ${a.severity}`}>{SEVERITY[a.severity]}</span>
                  </label>
                ))}
              </div>
            </div>
          )}
          <div className="row">
            <button type="button" className="btn" onClick={() => setDraft(null)}>Annuler</button>
            <button className="btn primary" disabled={!draft.title.trim()}>Ouvrir l'incident</button>
          </div>
        </form>
      )}

      {list.length === 0 ? (
        <div className="panel"><div className="empty">
          {onlyOpen ? "Aucun incident ouvert. Une alerte élevée ou critique, ou un paiement envoyé en revue, en ouvre un automatiquement." : "Aucun incident"}
        </div></div>
      ) : (
        <div className="split">
          <div className="panel">
            {list.map((i) => (
              <button key={i.id} className="list-row" aria-pressed={current?.id === i.id} onClick={() => setSelected(i.id)}>
                <span className="grow">
                  <span className="title" style={{ display: "block", fontSize: 14 }}>{i.title}</span>
                  <span className="sub"><span className="mono">{i.id}</span>, {i.source || "sans source"}, {i.assignee || "non assigné"}</span>
                </span>
                <span className="right"><span className={`sev ${i.severity}`} style={{ display: "inline-block", marginBottom: 4 }}>{SEVERITY[i.severity]}</span><br />
                  <span className={`tag ${INCIDENT_STATUS[i.status][0]}`}>{INCIDENT_STATUS[i.status][1]}</span></span>
              </button>
            ))}
          </div>

          {current && (
            <div className="detail">
              <section className="panel">
                <div className="panel-head">
                  <h2><span className="mono">{current.id}</span>, {current.title}</h2>
                  <span className={`tag ${INCIDENT_STATUS[current.status][0]}`}>{INCIDENT_STATUS[current.status][1]}</span>
                </div>
                <div className="panel-body stack">
                  <dl className="kv">
                    <dt>Gravité</dt><dd><span className={`sev ${current.severity}`}>{SEVERITY[current.severity]}</span></dd>
                    <dt>Source</dt><dd className="mono">{current.source || "aucune"}</dd>
                    <dt>Responsable</dt><dd>{current.assignee || "non assigné"}</dd>
                    <dt>Ouvert</dt><dd>{when(current.created_at)} par {current.created_by}</dd>
                    <dt>{resolved ? "Durée de traitement" : "Ouvert depuis"}</dt><dd>{duration(current.age_seconds)}</dd>
                    {current.escalation_reason && <><dt>Escalade</dt><dd>{current.escalation_reason} ({current.escalated_by})</dd></>}
                    {resolved && <><dt>Conclusion</dt><dd>{RESOLUTIONS[current.resolution]} ({current.resolved_by})</dd></>}
                  </dl>

                  {canWrite && !resolved && (
                    <div className="row wrap">
                      {current.assignee !== me.username && (
                        <button className="btn sm" onClick={() => act(`${base}/assign`, { assignee: me.username })}>Prendre en charge</button>
                      )}
                      {me.is_lead && (
                        <select className="input" style={{ height: 32, width: "auto" }} value="" aria-label="Assigner à"
                                onChange={(e) => e.target.value && act(`${base}/assign`, { assignee: e.target.value })}>
                          <option value="">Assigner à…</option>
                          {team.map((p) => <option key={p.username} value={p.username}>{p.name}</option>)}
                        </select>
                      )}
                    </div>
                  )}
                  {canWrite && resolved && (
                    <div><button className="btn sm" onClick={() => act(`${base}/reopen`)}>Rouvrir</button></div>
                  )}
                </div>
              </section>

              {canWrite && !resolved && (
                <section className="panel">
                  <div className="panel-head"><h2>Décision</h2></div>
                  <div className="panel-body stack">
                    {current.status !== "escalated" && (
                      <form className="row wrap" onSubmit={(e) => { e.preventDefault(); act(`${base}/escalate`, { reason }, () => setReason("")); }}>
                        <label className="field grow"><span>Escalader au responsable SOC</span>
                          <input className="input" maxLength={300} placeholder="Motif" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
                        <button className="btn" style={{ alignSelf: "flex-end" }} disabled={!reason.trim()}>Escalader</button>
                      </form>
                    )}
                    {leadOnly ? <span className="hint">Incident escaladé : seul le responsable SOC peut le clore.</span> : (
                      <form className="row wrap" onSubmit={(e) => { e.preventDefault(); act(`${base}/resolve`, { resolution, note }, () => setNote("")); }}>
                        <label className="field"><span>Conclusion</span>
                          <select className="input" value={resolution} onChange={(e) => setResolution(e.target.value)}>
                            {Object.entries(RESOLUTIONS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                          </select></label>
                        <label className="field grow"><span>Note (facultative)</span>
                          <input className="input" maxLength={300} value={note} onChange={(e) => setNote(e.target.value)} /></label>
                        <button className="btn primary" style={{ alignSelf: "flex-end" }}>Résoudre</button>
                        <span className="hint" style={{ flexBasis: "100%" }}>Résoudre acquitte aussi les alertes rattachées.</span>
                      </form>
                    )}
                  </div>
                </section>
              )}

              {(current.alert_items.length > 0 || current.review_items.length > 0) && (
                <section className="panel">
                  <div className="panel-head"><h2>Éléments rattachés</h2></div>
                  <div className="table-wrap"><table className="table"><tbody>
                    {current.alert_items.map((a) => (
                      <tr key={a.id}>
                        <td style={{ width: 90 }}><span className={`sev ${a.severity}`}>{SEVERITY[a.severity]}</span></td>
                        <td>{a.title}{a.count > 1 ? ` (${a.count})` : ""}<div className="small muted mono">{a.id}, {a.source}</div></td>
                        <td className="small right">{a.status === "open" ? <span className="warn-text">Ouverte</span> : "Acquittée"}</td>
                      </tr>
                    ))}
                    {current.review_items.map((c) => (
                      <tr key={c.id}>
                        <td><span className="tag blue">Revue</span></td>
                        <td>{c.merchant || "Commerçant inconnu"}, {fmt(c.amount)} MAD<div className="small muted mono">{c.id}, {c.user}</div></td>
                        <td className="small right">{c.status === "pending" ? <span className="warn-text">Ouvert</span> : c.status === "cleared" ? "Légitime" : "Fraude"}</td>
                      </tr>
                    ))}
                  </tbody></table></div>
                </section>
              )}

              <section className="panel">
                <div className="panel-head"><h2>Chronologie</h2><span className="small muted">{current.timeline.length}</span></div>
                <ol className="timeline">
                  {current.timeline.map((t, i) => (
                    <li key={i} className={t.kind}>
                      <div className="small muted"><span className="mono">{clock(t.ts)}</span>, {TIMELINE_KINDS[t.kind] || t.kind}, {t.by}</div>
                      <div>{t.text}</div>
                    </li>
                  ))}
                </ol>
                {canWrite && (
                  <form className="row" style={{ padding: 12, borderTop: "1px solid var(--border)" }}
                        onSubmit={(e) => { e.preventDefault(); act(`${base}/comment`, { text: comment }, () => setComment("")); }}>
                    <input className="input grow" maxLength={1000} placeholder="Ajouter un commentaire" aria-label="Commentaire"
                           value={comment} onChange={(e) => setComment(e.target.value)} />
                    <button className="btn" disabled={!comment.trim()}>Commenter</button>
                  </form>
                )}
              </section>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

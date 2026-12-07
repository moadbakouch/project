import { useCallback, useState } from "react";
import { clock } from "../api.js";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";
import { AUDIT_ACTIONS, OUTCOMES, SOC_ROLES } from "../socLabels.js";

const BROKEN = {
  content: "contenu d'une ligne modifié", sequence: "ligne supprimée, ajoutée ou déplacée",
  previous: "ligne précédente modifiée", unchained: "empreinte manquante", unreadable: "ligne illisible",
};

export default function Audit({ api, session, notify }) {
  const [data, setData] = useState(null);
  const [team, setTeam] = useState([]);
  const [user, setUser] = useState("");
  const [outcome, setOutcome] = useState("");
  const [check, setCheck] = useState(null);
  const [open, setOpen] = useState(null);
  const load = useCallback(async () => {
    try {
      const query = new URLSearchParams({ limit: "200", ...(user && { user }), ...(outcome && { outcome }) });
      const [trail, people] = await Promise.all([api(`/soc/trail?${query}`), api("/soc/team")]);
      setData(trail);
      setTeam(people);
    } catch { /* garde l'affichage courant */ }
  }, [api, user, outcome]);
  usePoll(load, 4000, [load]);

  async function verify() {
    try { setCheck(await api("/soc/trail/verify")); } catch (e) { notify(e.message); }
  }
  // Telechargement avec le jeton de session (un lien simple ne l'enverrait pas).
  async function download() {
    try {
      const response = await fetch("/api/soc/trail/export", { headers: { Authorization: `Bearer ${session.token}` } });
      if (!response.ok) throw new Error(`Le téléchargement a échoué (${response.status})`);
      const url = URL.createObjectURL(await response.blob());
      const link = Object.assign(document.createElement("a"), { href: url, download: "piste-audit-secubank.jsonl" });
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (e) { notify(e.message); }
  }

  return (
    <div className="stack">
      <section className="panel">
        <div className="panel-head"><h2>Intégrité de la piste</h2>
          <div className="row"><button className="btn sm" onClick={download}>Exporter</button>
            <button className="btn sm" onClick={verify}>Vérifier la chaîne d'empreintes</button></div></div>
        <div className="panel-body">
          {!check ? <span className="muted">Chaque modification faite dans la console, et chaque connexion à la console, laisse une ligne chaînée à la précédente par une empreinte à clé. {data ? `${data.count} lignes.` : ""}</span>
            : check.ok ? <div className="row"><Icon name="check" style={{ color: "var(--green)" }} /><span>Intacte. {check.count} lignes vérifiées.</span></div>
            : <div className="row top"><Icon name="alert" style={{ color: "var(--red)" }} /><span><b>Altérée à la ligne {check.broken_at}</b> : {BROKEN[check.code] || "empreinte incorrecte"}.</span></div>}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head"><h2>Qui a fait quoi</h2>
          <div className="row">
            <select className="input" style={{ height: 32, width: "auto" }} value={user} aria-label="Utilisateur" onChange={(e) => setUser(e.target.value)}>
              <option value="">Tous les comptes</option>
              {team.map((p) => <option key={p.username} value={p.username}>{p.name}</option>)}
            </select>
            <select className="input" style={{ height: 32, width: "auto" }} value={outcome} aria-label="Résultat" onChange={(e) => setOutcome(e.target.value)}>
              <option value="">Tous les résultats</option>
              {Object.entries(OUTCOMES).map(([id, [, label]]) => <option key={id} value={id}>{label}</option>)}
            </select>
          </div></div>
        {!data ? <div className="empty"><span className="spinner" /></div>
          : data.entries.length === 0 ? <div className="empty">Aucune action</div> : (
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Heure</th><th>Compte</th><th>Action</th><th className="hide-sm">Cible</th><th>Résultat</th></tr></thead>
              <tbody>
                {data.entries.map((e) => (
                  <tr key={e.seq}>
                    <td className="mono small">{clock(e.ts)}</td>
                    <td>{e.user}<div className="small muted">{SOC_ROLES[e.role] || (e.role === "customer" ? "Client" : "Non connecté")}</div></td>
                    <td>
                      <button className="btn ghost sm" style={{ padding: 0, height: "auto", fontWeight: 600, fontSize: 14, whiteSpace: "normal", textAlign: "left" }}
                              aria-expanded={open === e.seq} onClick={() => setOpen(open === e.seq ? null : e.seq)}>{AUDIT_ACTIONS[e.action] || e.action}</button>
                      {open === e.seq && (
                        <div className="small muted mono" style={{ marginTop: 4, overflowWrap: "anywhere" }}>
                          n° {e.seq}, {e.method} {e.path}, HTTP {e.status}{e.detail ? `, ${JSON.stringify(e.detail)}` : ""}
                        </div>
                      )}
                    </td>
                    <td className="mono small hide-sm">{e.target || ""}</td>
                    <td><span className={`tag ${OUTCOMES[e.outcome][0]}`}>{OUTCOMES[e.outcome][1]}</span></td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
      </section>
    </div>
  );
}

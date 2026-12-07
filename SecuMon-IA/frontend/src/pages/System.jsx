import { useCallback, useEffect, useState } from "react";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";

const pct = (v) => `${(v * 100).toFixed(1).replace(".", ",")} %`;
const BROKEN = {
  content: "contenu de la ligne modifié", sequence: "ligne supprimée, ajoutée ou déplacée",
  previous: "ligne précédente modifiée", unchained: "empreinte manquante", unreadable: "ligne illisible",
};
const SCENARIO_NAMES = {
  big_online: "Gros achat en ligne isolé", card_testing: "Test de carte", cloned_abroad: "Carte clonée à l'étranger",
  cnp_burst: "Rafale d'achats en ligne", stolen_local: "Carte volée, sans contact",
};
const KIND = { atm: "GAB", ecom: "E-commerce", pos: "TPE" };

export default function System({ api, overview, refresh, notify }) {
  const [terminals, setTerminals] = useState(null);
  const [model, setModel] = useState(null);
  const [audit, setAudit] = useState(null);
  const load = useCallback(async () => {
    try { setTerminals(await api("/soc/terminals")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);
  useEffect(() => { api("/soc/model").then(setModel).catch(() => {}); }, [api]);

  async function post(path, body) {
    try {
      await api(path, { method: "POST", body });
      await load();
      refresh();
    } catch (e) { notify(e.message); }
  }
  async function verify() {
    try { setAudit(await api("/soc/audit")); refresh(); } catch (e) { notify(e.message); }
  }

  const t = model?.meta?.test;
  return (
    <div className="stack lg">
      <div className="page-head"><h1>Infrastructure</h1></div>

      <section className="panel">
        <div className="panel-head"><h2>Terminaux</h2><span className="small muted">{(terminals || []).length} enregistrés</span></div>
        <div className="table-wrap"><table className="table">
          <thead><tr><th>ID</th><th>Type</th><th>Emplacement</th><th>KCV TAK</th><th>KCV TPK</th><th>État</th><th /></tr></thead>
          <tbody>{(terminals || []).map((x) => (
            <tr key={x.id}>
              <td className="mono">{x.id}</td>
              <td>{KIND[x.kind]}</td>
              <td>{x.label}</td>
              <td className="mono">{x.tak_kcv || ""}</td>
              <td className="mono">{x.tpk_kcv || ""}</td>
              <td>{x.quarantined ? <span className="tag red">En quarantaine</span>
                : !x.provisioned ? <span className="tag amber">Sans clés</span> : <span className="tag green">Actif</span>}
                {x.quarantine && <div className="small muted">{x.quarantine.reason} ({x.quarantine.by})</div>}</td>
              <td className="right">{x.quarantined
                ? <button className="btn sm" onClick={() => post(`/soc/terminals/${x.id}/release`)}>Libérer</button>
                : <button className="btn sm" onClick={() => post(`/soc/terminals/${x.id}/quarantine`, { reason: "Quarantaine manuelle" })}>Quarantaine</button>}</td>
            </tr>
          ))}</tbody></table></div>
      </section>

      <div className="cols even">
        <section className="panel">
          <div className="panel-head"><h2>Modèles de fraude</h2>
            {model && <span className="tag">{model.meta.source === "demo" ? "Données d'entraînement synthétiques" : "Jeu de données IBM"}</span>}</div>
          {!model ? <div className="empty"><span className="spinner" /></div> : (
            <>
              <div className="panel-body"><dl className="kv">
                <dt>Moteur B</dt><dd>{model.meta.engine_b}</dd>
                <dt>Moteur A</dt><dd>{model.meta.engine_a}</dd>
                {model.meta.rows && <><dt>Lignes d'entraînement</dt><dd className="num">{model.meta.rows.train.toLocaleString("fr-FR")} ({pct(model.meta.rows.fraud_rate)} de fraude)</dd></>}
                <dt>Seuil de refus (B)</dt><dd className="mono">{model.policy.decline_b.toFixed(4)}</dd>
                <dt>Seuil de revue (B)</dt><dd className="mono">{model.policy.review_b.toFixed(4)}</dd>
                <dt>Seuil de revue (A)</dt><dd className="mono">{model.policy.review_a.toFixed(4)}</dd>
                {t && <><dt>PR-AUC, jeu de test</dt><dd className="mono">B {t.pr_auc_b.toFixed(3)} / A {t.pr_auc_a.toFixed(3)}</dd></>}
                {t && <><dt>Refus à tort</dt><dd className="num">{t.legit_declined} sur {t.legit.toLocaleString("fr-FR")} paiements légitimes ({pct(t.legit_declined / t.legit)})</dd></>}
              </dl></div>
              {t && (
                <div className="table-wrap"><table className="table">
                  <thead><tr><th>Fraudes du jeu de test</th><th className="right">Total</th><th className="right">Refusées</th><th className="right">Revue</th><th className="right">Manquées</th></tr></thead>
                  <tbody>
                    {Object.entries(t.by_scenario).map(([name, s]) => (
                      <tr key={name}><td>{SCENARIO_NAMES[name] || name}</td><td className="num right">{s.frauds}</td>
                        <td className="num right">{s.declined}</td><td className="num right">{s.reviewed}</td><td className="num right">{s.missed}</td></tr>
                    ))}
                    <tr style={{ fontWeight: 600 }}><td>Toutes</td><td className="num right">{t.frauds}</td>
                      <td className="num right">{pct(t.fraud_declined / t.frauds)}</td><td className="num right">{pct(t.fraud_reviewed / t.frauds)}</td>
                      <td className="num right">{pct(t.fraud_missed / t.frauds)}</td></tr>
                  </tbody></table></div>
              )}
            </>
          )}
        </section>

        <div className="stack">
          <section className="panel">
            <div className="panel-head"><h2>Journal d'audit</h2><button className="btn sm" onClick={verify}>Vérifier la chaîne d'empreintes</button></div>
            <div className="panel-body">
              {!audit ? <span className="muted">Chaque ligne du journal porte une empreinte à clé de la précédente. Pas encore vérifié.</span>
                : audit.ok ? <div className="row"><Icon name="check" style={{ color: "var(--green)" }} /><span>Intact. {audit.count} lignes vérifiées.</span></div>
                : <div className="row top"><Icon name="alert" style={{ color: "var(--red)" }} /><span><b>Altéré à la ligne {audit.broken_at}</b> : {BROKEN[audit.code] || "empreinte incorrecte"}.</span></div>}
            </div>
          </section>

          {overview && (
            <section className="panel">
              <div className="panel-head"><h2>Passerelle et HSM</h2></div>
              <div className="panel-body stack">
                <dl className="kv">
                  <dt>Écoute</dt><dd className="mono">127.0.0.1:{overview.gateway.port}</dd>
                  <dt>Transport</dt><dd>{overview.gateway.tls}</dd>
                  <dt>Limitation de débit</dt><dd>{overview.gateway.rate_limit} msg/s par terminal</dd>
                  <dt>Fenêtre anti-rejeu</dt><dd>{overview.gateway.replay_window} s, écart d'horloge {overview.gateway.max_skew} s</dd>
                  <dt>HSM</dt><dd>{overview.hsm.kind}, {overview.hsm.keys.length} clés</dd>
                </dl>
                <details className="fold"><summary><span>Libellés des clés</span><span className="caret">{overview.hsm.keys.length}</span></summary>
                  <div className="mono small" style={{ padding: 12, columns: "2 160px" }}>{overview.hsm.keys.map((k) => <div key={k}>{k}</div>)}</div>
                </details>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}

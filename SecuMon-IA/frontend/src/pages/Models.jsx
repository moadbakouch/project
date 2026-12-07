import { useCallback, useEffect, useState } from "react";
import { fmt, when } from "../api.js";
import { usePoll } from "../App.jsx";
import Icon from "../components/Icon.jsx";
import { DECISIONS } from "../labels.js";

// Lot C (PLAN.md 16 a 20) : seuils, derive, boucle de retour, mode ombre, risque.
const TABS = [["thresholds", "Seuils"], ["drift", "Dérive"], ["feedback", "Boucle de retour"],
  ["shadow", "Mode ombre"], ["risk", "Risque"]];
const THRESHOLDS = [
  ["decline_b", "Refus : score B à partir de", 1],
  ["review_b", "Revue : score B à partir de", 1],
  ["review_a", "Revue : score A à partir de", 5],
];
const DRIFT_STATUS = { stable: ["green", "Stable"], watch: ["amber", "À surveiller"], drift: ["red", "Dérive"] };
const RISK_LEVEL = { low: ["green", "Faible"], medium: ["amber", "Moyen"], high: ["red", "Élevé"] };
const SOURCES = { analyst: "analyste", customer: "client", manual: "manuelle" };
const DECISION_TONE = { APPROVE: "green", REVIEW: "amber", DECLINE: "red" };

const dec = (v, digits = 4) => (v == null ? "n/d" : Number(v).toFixed(digits).replace(".", ","));
const pct = (v) => (v == null ? "n/d" : `${(v * 100).toFixed(1).replace(".", ",")} %`);
const count = (n) => Number(n || 0).toLocaleString("fr-FR");
const parse = (text) => Number(String(text).replace(",", "."));

function Decision({ value }) {
  return <span className={`tag ${DECISION_TONE[value] || ""}`}>{DECISIONS[value] || value}</span>;
}

function Delta({ before, after, goodWhenLower }) {
  const diff = after - before;
  if (!diff) return <span className="muted">=</span>;
  const good = goodWhenLower ? diff < 0 : diff > 0;
  return <span className={good ? "ok-text" : "bad-text"}>{diff > 0 ? "+" : "−"}{count(Math.abs(diff))}</span>;
}

// Bilan d'une politique sur un jeu etiquete, avant / apres.
function OutcomeTable({ before, after, labels }) {
  const rows = [
    ["Fraudes refusées", "fraud_declined", false],
    ["Fraudes envoyées en revue", "fraud_reviewed", false],
    ["Fraudes manquées", "fraud_missed", true],
    ["Clients honnêtes refusés", "legit_declined", true],
    ["Paiements honnêtes en revue", "legit_reviewed", true],
  ];
  return (
    <div className="table-wrap"><table className="table">
      <thead><tr><th /><th className="right">{labels[0]}</th><th className="right">{labels[1]}</th><th className="right">Écart</th></tr></thead>
      <tbody>{rows.map(([label, key, lower]) => (
        <tr key={key}><td>{label}</td><td className="num right">{count(before[key])}</td>
          <td className="num right">{count(after[key])}</td>
          <td className="num right"><Delta before={before[key]} after={after[key]} goodWhenLower={lower} /></td></tr>
      ))}</tbody>
    </table></div>
  );
}

export default function Models({ api, notify, refresh }) {
  const [tab, setTab] = useState("thresholds");
  const [overview, setOverview] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(async () => {
    try { setOverview(await api("/soc/fraud/overview")); setError(null); } catch (e) { setError(e.message); }
  }, [api]);
  usePoll(load, 4000, [load]);
  const done = useCallback(() => { load(); refresh?.(); }, [load, refresh]);

  if (!overview) {
    return error ? <div className="notice red"><Icon name="alert" /><div><strong>Chargement impossible</strong><p>{error}</p></div></div>
      : <div className="row muted"><span className="spinner" />Chargement</div>;
  }
  const shared = { api, notify, overview, done };
  return (
    <div className="stack lg">
      <div className="page-head">
        <div><h1>Modèles</h1>
          <p>Régler, surveiller et améliorer l'IA antifraude. Rien ici ne change la décision d'un paiement sans une action explicite.</p></div>
        <div className="row wrap">
          {overview.promoted && <span className="tag blue">Modèle candidat en service</span>}
          {overview.policy_changed && <span className="tag amber">Seuils modifiés</span>}
          {overview.drift?.alerted && <span className="tag red">Dérive</span>}
        </div>
      </div>
      <div className="stats models-stats">
        <div className="stat"><span>Paiements notés</span><b>{count(overview.observed)}</b></div>
        <div className="stat"><span>Paiements étiquetés</span><b>{count(overview.labels.count)}</b></div>
        <div className="stat"><span>Fraudes confirmées</span><b>{count(overview.labels.frauds)}</b></div>
        <div className="stat"><span>Modèle candidat</span><b>{overview.candidate ? "Prêt" : "Aucun"}</b></div>
        <div className="stat"><span>Mode ombre</span><b>{overview.shadow.active ? "Actif" : "Arrêté"}</b></div>
      </div>
      <div className="tabs" role="group" aria-label="Section">
        {TABS.map(([id, label]) => <button key={id} aria-pressed={tab === id} onClick={() => setTab(id)}>{label}</button>)}
      </div>
      {tab === "thresholds" ? <Thresholds {...shared} />
        : tab === "drift" ? <Drift {...shared} />
        : tab === "feedback" ? <Feedback {...shared} />
        : tab === "shadow" ? <Shadow {...shared} />
        : <Risk {...shared} />}
    </div>
  );
}

// --- 18. seuils reglables -------------------------------------------------------------------
function Thresholds({ api, notify, overview, done }) {
  const text = (p) => Object.fromEntries(THRESHOLDS.map(([k]) => [k, dec(p[k])]));
  const [form, setForm] = useState(() => text(overview.policy));
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const body = Object.fromEntries(THRESHOLDS.map(([k]) => [k, parse(form[k])]));
  const valid = THRESHOLDS.every(([k, , max]) => Number.isFinite(body[k]) && body[k] >= 0 && body[k] <= max)
    && body.review_b <= body.decline_b;
  const same = THRESHOLDS.every(([k]) => Math.abs(body[k] - overview.policy[k]) < 5e-5);

  async function run(path, payload, message) {
    setBusy(true);
    setError(null);
    try {
      const result = await api(path, { method: "POST", body: payload });
      if (message) {
        setPreview(null);
        setForm(text(result.policy));
        notify(message);
        done();
      } else setPreview(result);
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  }

  const obs = preview?.observed;
  return (
    <div className="cols even">
      <section className="panel">
        <div className="panel-head"><h2>Seuils de décision</h2>
          {overview.policy_changed && <button className="btn sm" disabled={busy} onClick={() => run("/soc/fraud/thresholds/reset", undefined, "Seuils calibrés rétablis")}>Rétablir les seuils calibrés</button>}</div>
        <form className="panel-body stack" onSubmit={(e) => { e.preventDefault(); run("/soc/fraud/thresholds/preview", body); }}>
          {THRESHOLDS.map(([key, label]) => (
            <label className="field" key={key}><span>{label}</span>
              <input className="input mono" inputMode="decimal" value={form[key]}
                     onChange={(e) => { setPreview(null); setForm({ ...form, [key]: e.target.value.replace(/[^0-9.,]/g, "") }); }} />
              <span className="hint">En service : {dec(overview.policy[key])}, calibré à l'entraînement : {dec(overview.calibrated[key])}</span>
            </label>
          ))}
          {!valid && <p className="error-text" role="alert">Valeurs entre 0 et 1 pour le moteur B, et seuil de revue B inférieur ou égal au seuil de refus B.</p>}
          {error && <p className="error-text" role="alert">{error}</p>}
          <div className="row">
            <button className="btn grow" disabled={!valid || busy}>{busy && !preview ? <span className="spinner" /> : "Aperçu"}</button>
            <button type="button" className="btn primary grow" disabled={!valid || busy || !preview || same}
                    onClick={() => run("/soc/fraud/thresholds", body, "Seuils appliqués")}>Appliquer</button>
          </div>
          <span className="hint">L'aperçu est obligatoire avant d'appliquer. Chaque changement est tracé dans les actions du SOC et annulé par « Réinitialiser ».</span>
        </form>
        {overview.threshold_log.length > 0 && (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Quand</th><th>Par</th><th className="right">Refus B</th><th className="right">Revue B</th><th className="right">Revue A</th></tr></thead>
            <tbody>{overview.threshold_log.map((l, i) => (
              <tr key={i}><td className="small">{when(l.ts)}</td><td className="mono small">{l.by}</td>
                {THRESHOLDS.map(([k]) => <td key={k} className="mono right">{dec(l.after[k])}</td>)}</tr>
            ))}</tbody>
          </table></div>
        )}
      </section>

      <div className="stack">
        {!preview ? (
          <div className="panel"><div className="empty">Demandez un aperçu pour voir l'effet des nouveaux seuils avant de les appliquer</div></div>
        ) : (
          <>
            <section className="panel">
              <div className="panel-head"><h2>Paiements déjà observés</h2><span className="small muted">{count(obs.payments)} notés</span></div>
              <div className="panel-body stack">
                <p><b>{count(obs.changed)}</b> {obs.changed > 1 ? "paiements changeraient" : "paiement changerait"} de décision.</p>
                {obs.transitions.map((t) => (
                  <div className="row" key={t.from + t.to}><Decision value={t.from} /><Icon name="arrowDown" size={14} style={{ transform: "rotate(-90deg)" }} /><Decision value={t.to} /><span className="num">{count(t.count)}</span></div>
                ))}
                {(obs.labelled.frauds_caught[0] + obs.labelled.frauds_caught[1] + obs.labelled.legit_declined[1] + obs.labelled.legit_declined[0]) > 0 && (
                  <span className="hint">Sur les paiements étiquetés : fraudes arrêtées {obs.labelled.frauds_caught[0]} → {obs.labelled.frauds_caught[1]}, clients honnêtes refusés {obs.labelled.legit_declined[0]} → {obs.labelled.legit_declined[1]}.</span>
                )}
              </div>
              {obs.sample.length > 0 && (
                <div className="table-wrap"><table className="table">
                  <thead><tr><th>Commerçant</th><th className="right">Montant</th><th>Avant</th><th>Après</th></tr></thead>
                  <tbody>{obs.sample.map((p) => (
                    <tr key={p.n}><td>{p.merchant || "Inconnu"}<div className="small muted mono">B {dec(p.score_b)}, A {dec(p.score_a)}</div></td>
                      <td className="num right">{p.amount == null ? "" : fmt(p.amount)}</td>
                      <td><Decision value={p.before} /></td><td><Decision value={p.after} /></td></tr>
                  ))}</tbody>
                </table></div>
              )}
            </section>
            {preview.synthetic && (
              <section className="panel">
                <div className="panel-head"><h2>Jeu de test étiqueté</h2>
                  <span className="small muted">{count(preview.synthetic.before.frauds)} fraudes, {count(preview.synthetic.before.legit)} paiements honnêtes</span></div>
                <OutcomeTable before={preview.synthetic.before} after={preview.synthetic.after} labels={["Actuel", "Proposé"]} />
              </section>
            )}
          </>
        )}
      </div>
    </div>
  );
}

// --- 17. suivi de derive --------------------------------------------------------------------
function Drift({ api, overview }) {
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(async () => {
    try { setReport(await api("/soc/fraud/drift")); setError(null); } catch (e) { setError(e.message); }
  }, [api]);
  usePoll(load, 5000, [load, overview.promoted]);

  if (error) return <div className="notice amber"><Icon name="info" /><div><strong>Suivi de dérive indisponible</strong><p>{error}</p></div></div>;
  if (!report) return <div className="row muted"><span className="spinner" />Calcul de la référence (quelques secondes la première fois)</div>;
  const [tone, label] = DRIFT_STATUS[report.status];
  const max = Math.max(0.5, ...report.rows.map((r) => r.psi));
  return (
    <div className="stack">
      {!report.ready ? (
        <div className="notice blue"><Icon name="info" /><div><strong>Pas encore assez de trafic</strong>
          <p>{count(report.recent)} paiement{report.recent > 1 ? "s" : ""} noté{report.recent > 1 ? "s" : ""} sur les {report.needed} nécessaires pour comparer au jeu de référence ({count(report.reference)} paiements).</p></div></div>
      ) : (
        <div className={`notice ${tone}`}><Icon name={report.status === "stable" ? "check" : "alert"} />
          <div><strong>{label}</strong>
            <p>{report.status === "drift"
              ? "Le trafic récent ne ressemble plus aux données d'entraînement. Une alerte a été levée. Étiquetez des paiements récents et réentraînez un candidat."
              : report.status === "watch" ? "Quelques variables s'écartent de la référence, sans atteindre le seuil d'alerte."
              : "Le trafic récent ressemble aux données d'entraînement."}</p></div></div>
      )}
      <section className="panel">
        <div className="panel-head"><h2>Indice de stabilité (PSI) par variable</h2>
          <span className="small muted">{count(report.recent)} récents contre {count(report.reference)} de référence</span></div>
        {report.rows.length === 0 ? <div className="empty">Aucune mesure pour le moment</div> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Variable</th><th style={{ width: "30%" }}>PSI</th><th className="right" /><th>État</th><th className="right hide-sm">Moyenne de référence</th><th className="right hide-sm">Moyenne récente</th></tr></thead>
            <tbody>{report.rows.map((r) => (
              <tr key={r.name}><td>{r.label}</td>
                <td><span className={`bar psi ${r.status}`}><i style={{ width: `${Math.min(100, (r.psi / max) * 100)}%` }} /></span></td>
                <td className="mono right">{dec(r.psi, 3)}</td>
                <td><span className={`tag ${DRIFT_STATUS[r.status][0]}`}>{DRIFT_STATUS[r.status][1]}</span></td>
                <td className="mono right hide-sm">{dec(r.reference_mean, 3)}</td><td className="mono right hide-sm">{dec(r.recent_mean, 3)}</td></tr>
            ))}</tbody>
          </table></div>
        )}
        <div className="panel-body"><span className="hint">
          PSI inférieur à {dec(report.thresholds.watch, 2)} : stable. Jusqu'à {dec(report.thresholds.drift, 2)} : à surveiller. Au-delà : dérive.
          L'alerte part si un score dérive ou si trois variables dérivent ensemble. Les attaques lancées depuis le laboratoire déplacent ces distributions : c'est attendu.
        </span></div>
      </section>
    </div>
  );
}

// --- 16. boucle de retour -------------------------------------------------------------------
function Feedback({ api, notify, overview, done }) {
  const [payments, setPayments] = useState(null);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(async () => {
    try { setPayments(await api("/soc/fraud/payments?limit=80")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 4000, [load]);

  async function act(name, path, options, message) {
    setBusy(name);
    setError(null);
    try {
      await api(path, options);
      if (message) notify(message);
      await load();
      done();
    } catch (e) { setError(e.message); } finally { setBusy(null); }
  }
  const label = (p, fraud) => act(`l${p.seq}`, "/soc/fraud/labels", { method: "POST", body: { seq: p.seq, fraud } });
  const candidate = overview.candidate;
  const cmp = candidate?.comparison;
  const training = busy === "train" || overview.training;

  return (
    <div className="stack">
      {error && <div className="notice red"><Icon name="alert" /><div><strong>Action impossible</strong><p>{error}</p></div></div>}
      <div className="cols even">
        <section className="panel">
          <div className="panel-head"><h2>Modèle en service</h2>
            {overview.can_rollback && <button className="btn sm" disabled={busy !== null} onClick={() => act("rollback", "/soc/fraud/model/rollback", { method: "POST" }, "Modèle d'origine remis en service")}>Revenir au modèle d'origine</button>}</div>
          <div className="panel-body"><ModelFacts model={overview.live} /></div>
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Modèle candidat</h2>
            <button className="btn primary sm" disabled={busy !== null || overview.training || !overview.synthetic}
                    onClick={() => act("train", "/soc/fraud/retrain", { method: "POST", body: {} }, "Modèle candidat entraîné")}>
              {training ? <><span className="spinner" />Entraînement</> : candidate ? "Réentraîner" : "Entraîner un candidat"}</button></div>
          {!candidate ? (
            <div className="panel-body"><p className="muted">
              {overview.synthetic
                ? `Le candidat apprend sur le monde synthétique et sur les ${count(overview.labels.count)} paiement${overview.labels.count > 1 ? "s" : ""} étiqueté${overview.labels.count > 1 ? "s" : ""} ci-dessous. Il ne décide de rien tant que vous ne le mettez pas en service.`
                : "Réentraînement disponible seulement avec les modèles de démonstration."}</p></div>
          ) : (
            <>
              <div className="panel-body stack">
                <ModelFacts model={candidate.summary} />
                <div className="row wrap">
                  <button className="btn sm" disabled={busy !== null} onClick={() => act("shadow", "/soc/fraud/candidate/shadow", { method: "POST", body: { enabled: !candidate.shadow } }, candidate.shadow ? "Mode ombre arrêté" : "Candidat en mode ombre")}>
                    {candidate.shadow ? "Arrêter le mode ombre" : "Tester en mode ombre"}</button>
                  <button className="btn sm primary" disabled={busy !== null} onClick={() => act("promote", "/soc/fraud/candidate/promote", { method: "POST" }, "Candidat mis en service")}>Mettre en service</button>
                  <button className="btn sm danger" disabled={busy !== null} onClick={() => act("discard", "/soc/fraud/candidate", { method: "DELETE" }, "Candidat abandonné")}>Abandonner</button>
                </div>
              </div>
            </>
          )}
        </section>
      </div>

      {cmp && (
        <div className="cols even">
          {cmp.test.live && cmp.test.candidate && (
            <section className="panel">
              <div className="panel-head"><h2>Comparaison sur le jeu de test</h2>
                <span className="small muted">PR-AUC B {dec(cmp.pr_auc_b.live, 3)} → {dec(cmp.pr_auc_b.candidate, 3)}</span></div>
              <OutcomeTable before={cmp.test.live} after={cmp.test.candidate} labels={["En service", "Candidat"]} />
            </section>
          )}
          <section className="panel">
            <div className="panel-head"><h2>Comparaison sur les paiements étiquetés</h2>
              <span className="small muted">{count(cmp.labels.live.frauds)} fraudes, {count(cmp.labels.live.legit)} légitimes</span></div>
            <OutcomeTable before={cmp.labels.live} after={cmp.labels.candidate} labels={["En service", "Candidat"]} />
            <div className="panel-body"><span className="hint">Le candidat a vu ces paiements à l'entraînement : ce résultat est optimiste. Le jeu de test et le mode ombre sont les mesures honnêtes.</span></div>
          </section>
        </div>
      )}

      <section className="panel">
        <div className="panel-head"><h2>Paiements à étiqueter</h2>
          <span className="small muted">{count(overview.labels.frauds)} fraudes, {count(overview.labels.legit)} légitimes, dossiers {overview.labels.by_source.analyst}, clients {overview.labels.by_source.customer}, à la main {overview.labels.by_source.manual}</span></div>
        {!payments ? <div className="empty"><span className="spinner" /></div>
          : payments.length === 0 ? <div className="empty">Aucun paiement noté pour le moment</div> : (
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Quand</th><th>Commerçant</th><th className="right">Montant</th><th>Décision</th><th className="hide-sm">Scores</th><th>Étiquette</th><th /></tr></thead>
              <tbody>{payments.map((p) => (
                <tr key={p.seq}>
                  <td className="small" style={{ whiteSpace: "nowrap" }}>{when(p.ts)}</td>
                  <td>{p.merchant || "Inconnu"}<div className="small muted mono">{p.card}, {p.terminal}</div></td>
                  <td className="num right">{fmt(p.amount)}</td>
                  <td><Decision value={p.decision} />{p.response_code !== "00" && p.decision !== "DECLINE" && <div className="small muted">refusé par la banque ({p.response_code})</div>}</td>
                  <td className="mono small hide-sm">B {dec(p.score_b)}<br />A {dec(p.score_a)}</td>
                  <td>{p.label == null ? <span className="muted">Aucune</span>
                    : <><span className={`tag ${p.label ? "red" : "green"}`}>{p.label ? "Fraude" : "Légitime"}</span><div className="small muted">{SOURCES[p.label_source]}</div></>}</td>
                  <td className="right" style={{ whiteSpace: "nowrap" }}>
                    {p.label_source === "manual"
                      ? <button className="btn sm ghost" disabled={busy !== null} onClick={() => label(p, null)}>Retirer</button>
                      : <>
                        <button className="btn sm" disabled={busy !== null} onClick={() => label(p, false)}>Légitime</button>{" "}
                        <button className="btn sm danger" disabled={busy !== null} onClick={() => label(p, true)}>Fraude</button>
                      </>}
                  </td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        <div className="panel-body"><span className="hint">Les verdicts de la revue des dossiers et les réponses des clients (« Avez-vous fait ce paiement ? ») deviennent des étiquettes automatiquement. Une étiquette posée à la main prime.</span></div>
      </section>
    </div>
  );
}

function ModelFacts({ model }) {
  const t = model.test;
  return (
    <dl className="kv">
      <dt>Moteur B</dt><dd>{model.engine_b}</dd>
      <dt>Moteur A</dt><dd>{model.engine_a}</dd>
      {model.best_iteration != null && <><dt>Arbres</dt><dd className="num">{count(model.best_iteration)}</dd></>}
      <dt>Retours utilisés</dt><dd>{model.feedback ? `${count(model.feedback.labels)} paiements étiquetés, dont ${count(model.feedback.frauds)} fraudes (poids ${count(model.feedback.weight)})` : "Aucun"}</dd>
      <dt>Seuils calibrés</dt><dd className="mono">{THRESHOLDS.map(([k]) => dec(model.policy[k])).join(" / ")}</dd>
      {t && <><dt>Jeu de test</dt><dd>{pct(t.fraud_declined / t.frauds)} des fraudes refusées, {count(t.legit_declined)} clients honnêtes refusés</dd></>}
    </dl>
  );
}

// --- 20. mode ombre -------------------------------------------------------------------------
function Shadow({ api, overview }) {
  const [report, setReport] = useState(null);
  const load = useCallback(async () => {
    try { setReport(await api("/soc/fraud/shadow")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 3000, [load]);
  useEffect(() => { load(); }, [load, overview.shadow.active]);

  if (!report) return <div className="row muted"><span className="spinner" />Chargement</div>;
  const lab = report.labelled;
  return (
    <div className="stack">
      {!report.active && report.seen === 0 ? (
        <div className="notice blue"><Icon name="info" /><div><strong>Mode ombre arrêté</strong>
          <p>{overview.candidate ? "Lancez-le depuis Boucle de retour : le candidat notera chaque paiement en parallèle, sans jamais décider."
            : "Entraînez d'abord un modèle candidat dans Boucle de retour."}</p></div></div>
      ) : (
        <div className={`notice ${report.active ? "green" : ""}`}><Icon name="eye" /><div><strong>{report.active ? "Le candidat observe" : "Mode ombre arrêté, résultats conservés"}</strong>
          <p>La décision appliquée reste celle du modèle en service. Celle du candidat est seulement enregistrée.</p></div></div>
      )}
      <div className="stats models-stats">
        <div className="stat"><span>Paiements comparés</span><b>{count(report.seen)}</b></div>
        <div className="stat"><span>Même décision</span><b>{pct(report.agreement)}</b></div>
        <div className="stat"><span>Candidat plus sévère</span><b>{count(report.stricter)}</b></div>
        <div className="stat"><span>Candidat plus souple</span><b>{count(report.looser)}</b></div>
        <div className={`stat ${report.errors ? "alert" : ""}`}><span>Erreurs du candidat</span><b>{count(report.errors)}</b></div>
      </div>
      {lab.count > 0 && (
        <section className="panel">
          <div className="panel-head"><h2>Sur les paiements étiquetés</h2><span className="small muted">{count(lab.count)} dont {count(lab.frauds)} fraudes</span></div>
          <div className="table-wrap"><table className="table">
            <thead><tr><th /><th className="right">En service</th><th className="right">Candidat</th></tr></thead>
            <tbody>
              <tr><td>Fraudes refusées ou envoyées en revue</td><td className="num right">{lab.live_caught}</td><td className="num right">{lab.shadow_caught}</td></tr>
              <tr><td>Clients honnêtes refusés</td><td className="num right">{lab.live_false_declines}</td><td className="num right">{lab.shadow_false_declines}</td></tr>
            </tbody>
          </table></div>
        </section>
      )}
      <section className="panel">
        <div className="panel-head"><h2>Désaccords</h2><span className="small muted">{report.disagreements.length} affichés</span></div>
        {report.disagreements.length === 0 ? <div className="empty">Aucun désaccord</div> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Quand</th><th>Commerçant</th><th className="right">Montant</th><th>En service</th><th>Candidat</th><th className="hide-sm">Score B</th></tr></thead>
            <tbody>{report.disagreements.map((p) => (
              <tr key={p.n}><td className="small" style={{ whiteSpace: "nowrap" }}>{p.ts ? when(p.ts) : ""}</td>
                <td>{p.merchant || "Inconnu"}</td><td className="num right">{p.amount == null ? "" : fmt(p.amount)}</td>
                <td><Decision value={p.decision} /></td><td><Decision value={p.shadow.action} /></td>
                <td className="mono small hide-sm">{dec(p.score_b)} → {dec(p.shadow.score_b)}</td></tr>
            ))}</tbody>
          </table></div>
        )}
      </section>
    </div>
  );
}

// --- 19. scores de risque -------------------------------------------------------------------
function Risk({ api }) {
  const [tables, setTables] = useState(null);
  const load = useCallback(async () => {
    try { setTables(await api("/soc/fraud/risk")); } catch { /* garde l'affichage courant */ }
  }, [api]);
  usePoll(load, 4000, [load]);
  if (!tables) return <div className="row muted"><span className="spinner" />Chargement</div>;
  const w = tables.weights;
  return (
    <div className="stack">
      <RiskTable title="Commerçants" rows={tables.merchants} />
      <RiskTable title="Terminaux" rows={tables.terminals} terminal />
      <span className="hint">
        Score de 0 à 100 = 100 × ({dec(w.fraud, 1)} × fraudes confirmées + {dec(w.ai_declined, 1)} × refus de l'IA + {dec(w.reviewed, 2)} × revues + {dec(w.security, 1)} × événements de sécurité) ÷ (paiements + {w.smoothing}).
        Le « + {w.smoothing} » évite qu'un commerçant vu une seule fois soit classé au plus haut. Niveau élevé à partir de {tables.levels.high}, moyen à partir de {tables.levels.medium}.
      </span>
    </div>
  );
}

function RiskTable({ title, rows, terminal }) {
  return (
    <section className="panel">
      <div className="panel-head"><h2>{title}</h2><span className="small muted">{rows.length} vus par l'IA</span></div>
      {rows.length === 0 ? <div className="empty">Aucun paiement noté pour le moment</div> : (
        <div className="table-wrap"><table className="table">
          <thead><tr><th>{terminal ? "Terminal" : "Commerçant"}</th><th style={{ width: "18%" }}>Score</th><th className="right" /><th>Niveau</th>
            <th className="right">Paiements</th><th className="right hide-sm">Refus IA</th><th className="right hide-sm">Revues</th>
            <th className="right">Fraudes confirmées</th>{terminal && <th className="right hide-sm">Événements de sécurité</th>}
            <th className="right hide-sm">Montant</th></tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.id}><td>{r.label}<div className="small muted mono">{r.id}</div></td>
              <td><span className={`bar risk ${r.level}`}><i style={{ width: `${r.score}%` }} /></span></td>
              <td className="mono right">{dec(r.score, 1)}</td>
              <td><span className={`tag ${RISK_LEVEL[r.level][0]}`}>{RISK_LEVEL[r.level][1]}</span></td>
              <td className="num right">{count(r.payments)}</td><td className="num right hide-sm">{count(r.ai_declined)}</td>
              <td className="num right hide-sm">{count(r.reviewed)}</td><td className="num right">{count(r.confirmed_fraud)}</td>
              {terminal && <td className="num right hide-sm">{count(r.security_events)}</td>}
              <td className="num right hide-sm">{fmt(r.amount)}</td></tr>
          ))}</tbody>
        </table></div>
      )}
    </section>
  );
}

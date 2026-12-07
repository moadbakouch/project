import { useCallback, useState } from "react";
import { fmt } from "../api.js";
import { usePoll } from "../App.jsx";
import { REASONS, SEVERITY } from "../labels.js";
import { duration } from "../socLabels.js";

const hhmm = (iso) => new Date(iso).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });

// Histogramme en barres empilees (CSS, sans bibliotheque). series = [{label, title, parts: [[valeur, classe]]}].
function Bars({ series, legend, unit }) {
  const max = Math.max(1, ...series.map((b) => b.parts.reduce((sum, [v]) => sum + v, 0)));
  const step = Math.ceil(series.length / 6);
  return (
    <div className="chart">
      <div className="chart-bars" role="img" aria-label={legend.map(([, label]) => label).join(", ")}>
        {series.map((b, i) => (
          <div key={i} className="chart-col" title={b.title}>
            {b.parts.map(([value, tone]) => value > 0 && (
              <i key={tone} className={tone} style={{ height: `${(value / max) * 100}%` }} />
            ))}
          </div>
        ))}
      </div>
      <div className="chart-axis">
        {series.map((b, i) => <span key={i}>{i % step === 0 ? b.label : ""}</span>)}
      </div>
      <div className="chart-legend">
        {legend.map(([tone, label]) => <span key={tone}><i className={tone} />{label}</span>)}
        <span className="muted">max. {unit === "MAD" ? `${fmt(max)} MAD` : max}</span>
      </div>
    </div>
  );
}

export default function Dashboard({ api }) {
  const [granularity, setGranularity] = useState("minute");
  const [data, setData] = useState(null);
  const load = useCallback(async () => {
    try { setData(await api(`/soc/dashboard?granularity=${granularity}`)); } catch { /* garde l'affichage courant */ }
  }, [api, granularity]);
  usePoll(load, 3000, [load]);

  if (!data) return <div className="row muted"><span className="spinner" />Chargement</div>;
  const ack = data.acknowledgement;
  const reasons = {};
  for (const b of data.series) for (const [k, v] of Object.entries(b.reasons)) reasons[k] = (reasons[k] || 0) + v;
  const top = Object.entries(reasons).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const maxReason = Math.max(1, ...top.map(([, n]) => n));
  const attacks = data.series.map((b) => ({
    label: hhmm(b.start), title: `${hhmm(b.start)} : ${b.security} événements de sécurité, ${b.fraud_declined} paiements refusés par l'IA`,
    parts: [[b.security, "red"], [b.fraud_declined, "amber"]],
  }));
  const money = data.series.map((b) => ({
    label: hhmm(b.start), title: `${hhmm(b.start)} : ${fmt(b.protected)} MAD protégés, ${fmt(b.lost)} MAD perdus`,
    parts: [[b.protected, "green"], [b.lost, "red"]],
  }));
  const share = data.protected_share === null ? "n/d" : `${(data.protected_share * 100).toFixed(1).replace(".", ",")} %`;

  return (
    <div className="stack lg">
      <div className="row between wrap">
        <div className="choice" role="group" aria-label="Période" style={{ minWidth: 260 }}>
          <button aria-pressed={granularity === "minute"} onClick={() => { setData(null); setGranularity("minute"); }}>Dernière heure</button>
          <button aria-pressed={granularity === "hour"} onClick={() => { setData(null); setGranularity("hour"); }}>24 dernières heures</button>
        </div>
        <span className="small muted">Actualisation automatique, 3 s</span>
      </div>

      <div className="stats">
        <div className="stat"><span>Attaques arrêtées</span><b>{(data.totals.security || 0) + (data.totals.fraud_declined || 0)}</b></div>
        <div className="stat"><span>Argent protégé (MAD)</span><b>{fmt(data.protected)}</b></div>
        <div className={`stat ${data.lost > 0 ? "alert" : ""}`}><span>Argent perdu (MAD)</span><b>{fmt(data.lost)}</b></div>
        <div className="stat"><span>Part protégée</span><b>{share}</b></div>
        <div className="stat"><span>Délai médian d'acquittement</span><b>{duration(ack.acknowledged.median)}</b></div>
        <div className={`stat ${data.incidents.open ? "alert" : ""}`}><span>Incidents ouverts</span><b>{data.incidents.open}</b></div>
      </div>

      <div className="cols even">
        <section className="panel">
          <div className="panel-head"><h2>Attaques par {granularity === "minute" ? "minute" : "heure"}</h2></div>
          <div className="panel-body">
            <Bars series={attacks} legend={[["red", "Événements de sécurité"], ["amber", "Paiements refusés par l'IA"]]} />
          </div>
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Argent protégé et perdu</h2></div>
          <div className="panel-body">
            <Bars series={money} unit="MAD" legend={[["green", "Protégé"], ["red", "Perdu"]]} />
            <p className="hint" style={{ marginTop: 8 }}>
              Protégé : paiements refusés par l'IA antifraude. Perdu : paiements acceptés puis confirmés comme fraude
              (le client est remboursé). Une fraude que personne n'a signalée n'apparaît pas ici.
            </p>
          </div>
        </section>
      </div>

      <div className="cols even">
        <section className="panel">
          <div className="panel-head"><h2>Délai d'acquittement des alertes</h2>
            <span className="small muted">{ack.open} en attente{ack.oldest_open !== null ? `, la plus ancienne depuis ${duration(ack.oldest_open)}` : ""}</span></div>
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Gravité</th><th className="right">Acquittées</th><th className="right">Moyenne</th><th className="right">Médiane</th><th className="right">Maximum</th><th className="right">En attente</th></tr></thead>
            <tbody>
              {Object.entries(ack.by_severity).map(([severity, s]) => (
                <tr key={severity}>
                  <td><span className={`sev ${severity}`}>{SEVERITY[severity]}</span></td>
                  <td className="num right">{s.count}</td>
                  <td className="num right">{duration(s.mean)}</td>
                  <td className="num right">{duration(s.median)}</td>
                  <td className="num right">{duration(s.max)}</td>
                  <td className="num right">{s.open}</td>
                </tr>
              ))}
              <tr style={{ fontWeight: 600 }}><td>Toutes</td><td className="num right">{ack.acknowledged.count}</td>
                <td className="num right">{duration(ack.acknowledged.mean)}</td><td className="num right">{duration(ack.acknowledged.median)}</td>
                <td className="num right">{duration(ack.acknowledged.max)}</td><td className="num right">{ack.open}</td></tr>
            </tbody>
          </table></div>
        </section>
        <section className="panel">
          <div className="panel-head"><h2>Types d'attaque sur la période</h2></div>
          <div className="panel-body">
            {top.length === 0 ? <span className="muted">Aucune</span> : top.map(([reason, n]) => (
              <div className="bar-row" key={reason}>
                <span>{REASONS[reason] || reason}</span>
                <span className="bar"><i style={{ width: `${(n / maxReason) * 100}%` }} /></span>
                <span className="num right">{n}</span>
              </div>
            ))}
            <dl className="kv" style={{ marginTop: 16 }}>
              <dt>Paiements acceptés</dt><dd className="num">{data.totals.approved || 0}</dd>
              <dt>Paiements refusés</dt><dd className="num">{data.totals.declined || 0}</dd>
              <dt>Fraudes confirmées après coup</dt><dd className="num">{data.totals.fraud_confirmed || 0}</dd>
              <dt>Incidents résolus</dt><dd className="num">{data.incidents.resolved}{data.incidents.mean_resolution !== null ? `, en ${duration(data.incidents.mean_resolution)} en moyenne` : ""}</dd>
            </dl>
          </div>
        </section>
      </div>
    </div>
  );
}

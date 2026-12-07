import { useEffect, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { Beneficiaries, Scheduled } from "../components/TransferExtras.jsx";

export default function Transfer({ api, overview, setOverview, refresh, notify }) {
  const [targets, setTargets] = useState([]);
  const [source, setSource] = useState(overview.accounts[0].id);
  const [target, setTarget] = useState("");
  const [amount, setAmount] = useState("");
  const [label, setLabel] = useState("");
  const [challenge, setChallenge] = useState(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(null);

  const loadTargets = () => api("/beneficiaries").then(setTargets).catch((e) => setError(e.message));
  useEffect(() => { loadTargets(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [api]);
  const options = targets.filter((t) => t.id !== source);
  const chosen = options.find((t) => t.id === target);
  const value = Number(amount);

  async function run(path, body) {
    setBusy(true);
    setError(null);
    try {
      const result = await api(path, { method: "POST", body });
      setOverview(result.overview);
      if (result.status === "otp_required") {
        setChallenge(result.challenge);
        refresh();
      } else {
        setDone({ amount: value, to: chosen.own ? chosen.label : chosen.name });
        setChallenge(null);
        setCode("");
        setAmount("");
        setLabel("");
        notify("Virement envoyé");
      }
    } catch (e) {
      setError(e.message);
      if (["cancelled", "expired"].includes(e.data?.code)) { setChallenge(null); setCode(""); }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="narrow">
      <div className="page-head"><h1>Virement</h1></div>
      {done && <div className="notice green" style={{ marginBottom: 16 }}><Icon name="check" /><div><strong>Virement envoyé</strong><p>{fmt(done.amount)} MAD vers {done.to}</p></div></div>}
      {!challenge ? (
        <form className="panel pad stack" onSubmit={(e) => { e.preventDefault(); setDone(null); run("/transfers", { source, target, amount: Math.round(value * 100) / 100, label }); }}>
          <label className="field"><span>Depuis</span>
            <select className="input" value={source} onChange={(e) => { setSource(e.target.value); setTarget(""); }}>
              {overview.accounts.map((a) => <option key={a.id} value={a.id}>{a.label} ({fmt(a.balance)} MAD)</option>)}
            </select></label>
          <label className="field"><span>Vers</span>
            <select className="input" value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="">Choisissez le bénéficiaire</option>
              {options.map((t) => <option key={t.id} value={t.id}>{t.own ? t.label : `${t.name}, ${t.iban}`}</option>)}
            </select></label>
          <label className="field"><span>Montant</span>
            <div className="row">
              <input className="input amount num grow" inputMode="decimal" placeholder="0,00" value={amount}
                     onChange={(e) => setAmount(e.target.value.replace(",", ".").replace(/[^0-9.]/g, ""))} />
              <span className="muted" style={{ fontWeight: 600 }}>MAD</span>
            </div></label>
          <label className="field"><span>Motif (facultatif)</span>
            <input className="input" maxLength={60} value={label} onChange={(e) => setLabel(e.target.value)} /></label>
          <span className="hint">Les virements de {fmt(overview.otp_threshold)} MAD ou plus vers une autre personne demandent un code envoyé par SMS.</span>
          {error && <p className="error-text" role="alert">{error}</p>}
          <button className="btn primary block" disabled={busy || !target || !(value > 0)}>
            {busy ? <span className="spinner" /> : "Continuer"}
          </button>
        </form>
      ) : (
        <form className="panel pad stack" onSubmit={(e) => { e.preventDefault(); run("/transfers/confirm", { challenge, code }); }}>
          <h2>Saisissez le code à 6 chiffres</h2>
          <p className="muted">{fmt(value)} MAD vers {chosen?.name}. Nous avons envoyé un code sur votre téléphone.</p>
          <label className="field"><span>Code</span>
            <input className="input amount mono" inputMode="numeric" maxLength={6} value={code} autoFocus autoComplete="one-time-code"
                   onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} /></label>
          <span className="hint">Valable 2 minutes et pour ce virement uniquement. Trois codes erronés l'annulent.</span>
          {error && <p className="error-text" role="alert">{error}</p>}
          <div className="row">
            <button type="button" className="btn grow" onClick={() => { setChallenge(null); setCode(""); setError(null); }}>Annuler</button>
            <button className="btn primary grow" disabled={busy || code.length !== 6}>{busy ? <span className="spinner" /> : "Confirmer"}</button>
          </div>
        </form>
      )}
      <div className="stack lg" style={{ marginTop: 28 }}>
        <Beneficiaries api={api} targets={targets} reload={loadTargets} notify={notify} />
        <Scheduled api={api} overview={overview} targets={targets} notify={notify} refresh={refresh} />
      </div>
    </div>
  );
}

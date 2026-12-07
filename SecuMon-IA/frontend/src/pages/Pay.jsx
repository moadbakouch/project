import { useEffect, useMemo, useState } from "react";
import { fmt } from "../api.js";
import Icon from "../components/Icon.jsx";
import { Message, Pipeline } from "../components/Trace.jsx";

const GROUPS = [
  ["En magasin, Maroc", (m) => !m.online && m.country === "Maroc"],
  ["En magasin, à l'étranger", (m) => !m.online && m.country !== "Maroc"],
  ["En ligne", (m) => m.online],
];

export function Receipt({ trace, merchant }) {
  const r = trace.result;
  const review = r.approved && r.decision === "REVIEW";
  const tone = !r.approved ? "red" : review ? "amber" : "green";
  return (
    <div className="panel receipt">
      <span className={`status-icon ${tone}`}><Icon name={r.approved ? "check" : "x"} /></span>
      <div className="grow">
        <div className="row between">
          <strong>{!r.approved ? "Refusé" : review ? "Accepté, confirmation demandée" : "Accepté"}</strong>
          <span className="amount">{fmt(r.amount)} MAD</span>
        </div>
        <div className="small muted">
          {merchant ? `${merchant}, ` : ""}{r.approved ? "code réponse 00" : `${r.text}, code réponse ${r.code || "aucun"}`}
        </div>
        {r.reasons.length > 0 && <ul>{r.reasons.map((x) => <li key={x}>{x}</li>)}</ul>}
      </div>
    </div>
  );
}

export default function Pay({ api, overview, setOverview, refresh }) {
  const card = overview.cards[0];
  const [merchants, setMerchants] = useState([]);
  const [merchant, setMerchant] = useState(null);
  const [amount, setAmount] = useState("");
  const [method, setMethod] = useState("chip");
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [trace, setTrace] = useState(null);
  const [virtuals, setVirtuals] = useState([]);   // cartes virtuelles actives (paiements en ligne)
  const [virtualId, setVirtualId] = useState("");
  const [threeds, setThreeds] = useState(null);   // defi 3-D Secure en attente de confirmation

  useEffect(() => {
    api(`/cards/${card.id}/virtual`).then((list) => setVirtuals(list.filter((v) => v.status === "active"))).catch(() => {});
  }, [api, card.id, trace]);
  useEffect(() => { api("/merchants").then(setMerchants).catch((e) => setError(e.message)); }, [api]);
  const grouped = useMemo(() => GROUPS.map(([label, test]) => [label, merchants.filter(test)]), [merchants]);
  const value = Number(amount);
  const needsPin = merchant && !merchant.online && method === "chip";
  const ready = merchant && value > 0 && (!needsPin || pin.length >= 4);

  function choose(m) {
    setMerchant(m);
    setMethod(m.online ? "online" : "chip");
    setPin("");
    setTrace(null);
    setError(null);
    setThreeds(null);
  }

  async function answer3ds(approve) {
    setError(null);
    try {
      await api(`/3ds/${threeds.id}`, { method: "POST", body: { approve } });
      if (approve) return submit(threeds.id);
      setThreeds(null);
      setError("Vous avez refusé ce paiement. Rien n'a été débité.");
    } catch (e) {
      setThreeds(null);
      setError(e.message);
    }
    return null;
  }

  async function submit(threedsId) {
    setBusy(true);
    setError(null);
    try {
      const result = await api("/pay", { method: "POST", body: {
        card_id: card.id, merchant_id: merchant.id, amount: Math.round(value * 100) / 100,
        method: merchant.online ? "online" : method, pin: needsPin ? pin : null,
        virtual_id: merchant.online && virtualId ? virtualId : null, threeds: threedsId || null,
      } });
      if (result.status === "3ds_required") {   // la banque demande une confirmation dans l'application
        setThreeds(result.challenge);
        refresh();
        return;
      }
      setThreeds(null);
      setVirtualId("");
      setTrace(result.trace);
      setOverview(result.overview);
      setPin("");
      refresh();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  const press = (key) => setPin((p) => (key === "del" ? p.slice(0, -1) : p.length < 6 ? p + key : p));

  return (
    <>
      <div className={`pay ${merchant ? "chosen" : ""}`}>
      <div className="page-head pay-pick"><h1>Payer</h1><span className="small muted num">Carte •••• {card.last4}</span></div>
      <div className="cols even">
        <div className="stack lg pay-pick">
          {grouped.map(([label, list]) => list.length > 0 && (
            <section key={label}>
              <div className="section-title">{label}</div>
              <div className="list">
                {list.map((m) => (
                  <button key={m.id} className="list-row" aria-pressed={merchant?.id === m.id} onClick={() => choose(m)}>
                    <span className="avatar">{m.name[0]}</span>
                    <span className="grow">
                      <span className="title" style={{ display: "block" }}>{m.name}</span>
                      <span className="sub">{m.category}{m.city ? `, ${m.city}` : ""}</span>
                    </span>
                    <Icon name="chevron" size={18} style={{ color: "var(--text-3)" }} />
                  </button>
                ))}
              </div>
            </section>
          ))}
        </div>

        <div className="stack pay-form">
          <button className="back" onClick={() => { setMerchant(null); setTrace(null); setError(null); setThreeds(null); }}><Icon name="back" />Commerçants</button>
          {!merchant ? (
            <div className="panel"><div className="empty">Choisissez un commerçant pour saisir le montant.</div></div>
          ) : (
            <section className="panel pad stack">
              <div>
                <h2>{merchant.name}</h2>
                <div className="small muted">{merchant.online ? "En ligne" : `${merchant.city}, ${merchant.country}`}, terminal <span className="mono">{merchant.terminal}</span></div>
              </div>
              <label className="field"><span>Montant</span>
                <div className="row">
                  <input className="input amount num grow" inputMode="decimal" placeholder="0,00" value={amount}
                         onChange={(e) => setAmount(e.target.value.replace(",", ".").replace(/[^0-9.]/g, ""))} />
                  <span className="muted" style={{ fontWeight: 600 }}>MAD</span>
                </div>
              </label>

              {!merchant.online && (
                <div className="field"><span>Mode de paiement</span>
                  <div className="choice" role="group">
                    <button aria-pressed={method === "chip"} onClick={() => setMethod("chip")}>Puce et code PIN</button>
                    <button aria-pressed={method === "contactless"} onClick={() => { setMethod("contactless"); setPin(""); }}>Sans contact</button>
                  </div>
                  {method === "contactless" && <span className="hint">Sans code PIN jusqu'à {fmt(card.contactless_limit)} MAD.</span>}
                </div>
              )}

              {needsPin && (
                <div className="field"><span>Code PIN</span>
                  <div className="pin-dots" aria-label={`${pin.length} chiffres saisis`}>
                    {[0, 1, 2, 3].map((i) => <i key={i} className={pin.length > i ? "on" : ""} />)}
                  </div>
                  <div className="pinpad">
                    {["1", "2", "3", "4", "5", "6", "7", "8", "9"].map((k) => <button key={k} onClick={() => press(k)}>{k}</button>)}
                    <span />
                    <button onClick={() => press("0")}>0</button>
                    <button onClick={() => press("del")} aria-label="Effacer"><Icon name="del" size={24} /></button>
                  </div>
                </div>
              )}

              {merchant.online && virtuals.length > 0 && (
                <label className="field"><span>Carte utilisée</span>
                  <select className="input" value={virtualId} onChange={(e) => setVirtualId(e.target.value)}>
                    <option value="">Carte •••• {card.last4}</option>
                    {virtuals.map((v) => <option key={v.id} value={v.id}>Carte virtuelle •••• {v.last4} (plafond {fmt(v.limit)} MAD)</option>)}
                  </select></label>
              )}

              {threeds && (
                <div className="notice blue"><Icon name="shield" />
                  <div className="grow"><strong>Confirmation 3-D Secure</strong>
                    <p>Votre banque vous demande de confirmer {fmt(threeds.amount)} MAD chez {threeds.merchant_name}. Demande valable 2 minutes.</p>
                    <div className="row wrap" style={{ marginTop: 10 }}>
                      <button className="btn sm primary" disabled={busy} onClick={() => answer3ds(true)}>Oui, c'est moi</button>
                      <button className="btn sm danger" disabled={busy} onClick={() => answer3ds(false)}>Non, refuser</button>
                    </div></div>
                </div>
              )}

              {error && <p className="error-text" role="alert">{error}</p>}
              <button className="btn primary block" disabled={!ready || busy || !!threeds} onClick={() => submit()}>
                {busy ? <span className="spinner" /> : value > 0 ? `Payer ${fmt(value)} MAD` : "Payer"}
              </button>
            </section>
          )}

          {trace && (
            <>
              <Receipt trace={trace} merchant={merchant?.name} />
              <Pipeline trace={trace} />
              <Message trace={trace} />
            </>
          )}
        </div>
      </div>
      </div>
    </>
  );
}

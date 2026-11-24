import { fmt, when } from "../api.js";
import Icon from "./Icon.jsx";

// Une ligne du releve : paiement approuve, refuse, signale, virement ou remboursement.
export function ActivityRow({ line }) {
  const declined = line.status === "declined";
  const incoming = line.amount > 0;
  const flagged = line.review === "pending";
  const cls = declined ? "declined" : flagged ? "flag" : incoming ? "in" : "";
  const icon = declined ? "x" : flagged ? "alert" : line.kind === "transfer" ? "transfer"
    : line.kind === "refund" ? "arrowDown" : line.channel === "online" ? "cart" : "card";
  return (
    <div className="tx">
      <span className={`tx-icon ${cls}`}><Icon name={icon} /></span>
      <div className="grow">
        <div className="tx-title">{line.title}</div>
        <div className="small muted">
          {when(line.ts)}{line.place ? ` · ${line.place}` : ""}
        </div>
        {(declined || line.review) && (
          <div className="row wrap" style={{ gap: 6, marginTop: 4 }}>
            {declined && <span className="chip danger">{line.reason}</span>}
            {line.review === "pending" && <span className="chip warn">Waiting for your confirmation</span>}
            {line.review === "disputed" && <span className="chip danger">Reported as fraud, refunded</span>}
            {line.review === "confirmed" && <span className="chip ok">Confirmed by you</span>}
          </div>
        )}
      </div>
      <div className={`tx-amount ${declined ? "declined" : incoming ? "in" : ""}`}>
        {declined ? fmt(line.amount_abs) : `${incoming ? "+" : "−"}${fmt(Math.abs(line.amount))}`}
      </div>
    </div>
  );
}

// "Was this you?" : la question posee au client quand l'IA a un doute.
export function ReviewPrompt({ note, api, onDone }) {
  async function answer(mine) {
    try {
      const result = await api(`/reviews/${note.statement_id}`, { method: "POST", body: { mine } });
      onDone(result, mine);
    } catch (e) {
      onDone(null, mine, e.message);
    }
  }
  return (
    <div className="ask">
      <h2><Icon name="alert" />{note.title}</h2>
      <p>{note.body}</p>
      <div className="row wrap">
        <button className="btn primary" onClick={() => answer(true)}>Yes, it was me</button>
        <button className="btn danger" onClick={() => answer(false)}>No, block my card</button>
      </div>
    </div>
  );
}

export function PlasticCard({ card, name }) {
  return (
    <div className={`plastic ${card.brand} ${card.status === "frozen" ? "frozen" : ""}`}>
      <div className="row between">
        <span style={{ fontFamily: "var(--display)", fontSize: 19, fontWeight: 600 }}>SecuBank</span>
        <span className="small" style={{ opacity: 0.8, textTransform: "capitalize" }}>{card.type}</span>
      </div>
      {card.status === "frozen" && <span className="stamp">FROZEN</span>}
      <div className="row"><span className="emv" /><Icon name="wifi" style={{ transform: "rotate(90deg)" }} /></div>
      <div>
        <div className="pan">{card.masked}</div>
        <div className="row between small" style={{ marginTop: 8, opacity: 0.9 }}>
          <span style={{ textTransform: "uppercase", letterSpacing: "0.06em" }}>{name}</span>
          <span className="mono">{card.expiry}</span>
          <span style={{ fontWeight: 700, textTransform: "uppercase" }}>{card.brand}</span>
        </div>
      </div>
    </div>
  );
}

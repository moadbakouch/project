import { fmt } from "../api.js";
import { CARD_TYPES } from "../labels.js";
import Icon, { Brand } from "./Icon.jsx";

const time = (iso) => new Date(iso).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });

function dayLabel(iso) {
  const d = new Date(iso);
  const now = new Date();
  const start = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((start(now) - start(d)) / 86400000);
  if (diff === 0) return "Aujourd'hui";
  if (diff === 1) return "Hier";
  return d.toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long" });
}

// Releve groupe par jour, comme dans une application bancaire.
export function Transactions({ lines }) {
  const groups = [];
  for (const line of lines) {
    const label = dayLabel(line.ts);
    if (!groups.length || groups[groups.length - 1][0] !== label) groups.push([label, []]);
    groups[groups.length - 1][1].push(line);
  }
  return groups.map(([label, items]) => (
    <div key={label}>
      <div className="day">{label}</div>
      <div className="list">{items.map((line) => <TransactionRow key={line.id} line={line} />)}</div>
    </div>
  ));
}

function TransactionRow({ line }) {
  const declined = line.status === "declined";
  const incoming = line.amount > 0;
  const pending = line.review === "pending";
  const tone = declined ? "red" : pending ? "amber" : incoming ? "green" : "";
  return (
    <div className="list-row">
      <span className={`avatar ${tone}`}>
        {declined ? <Icon name="x" size={18} /> : line.kind === "transfer" ? <Icon name="transfer" size={18} />
          : line.kind === "refund" ? <Icon name="arrowDown" size={18} /> : line.title.trim()[0].toUpperCase()}
      </span>
      <div className="grow">
        <div className="title">{line.title}</div>
        <div className="sub">
          {declined ? <span className="bad-text">{line.reason.startsWith("Bloqué") ? line.reason : `Refusé. ${line.reason}`}</span>
            : pending ? <span className="warn-text">À confirmer par vous</span>
            : line.review === "disputed" ? <span className="bad-text">Signalé, remboursé</span>
            : line.place || " "}
        </div>
      </div>
      <div className="tx-side">
        <span className={`amount ${declined ? "void" : incoming ? "in" : ""}`}>
          {declined ? fmt(line.amount_abs) : `${incoming ? "+" : "−"}${fmt(Math.abs(line.amount))}`}
        </span>
        <span className="sub num">{time(line.ts)}</span>
      </div>
    </div>
  );
}

// Question posee au client quand le moteur de decision a un doute.
export function ReviewPrompt({ note, api, onDone }) {
  async function answer(mine) {
    try {
      onDone(await api(`/reviews/${note.statement_id}`, { method: "POST", body: { mine } }), mine);
    } catch (e) {
      onDone(null, mine, e.message);
    }
  }
  return (
    <div className="notice amber">
      <Icon name="alert" />
      <div className="grow">
        <strong>Avez-vous fait ce paiement ?</strong>
        <p>{note.body}</p>
        <div className="row wrap" style={{ marginTop: 10 }}>
          <button className="btn sm" onClick={() => answer(true)}>Oui, c'était moi</button>
          <button className="btn sm danger" onClick={() => answer(false)}>Non, bloquez ma carte</button>
        </div>
      </div>
    </div>
  );
}

export function PlasticCard({ card, name }) {
  const frozen = card.status === "frozen";
  return (
    <div className={`plastic ${frozen ? "frozen" : ""}`}>
      <div className="row between"><Brand /><span className="small kind" style={{ display: "inline-block" }}>{frozen ? "Bloquée" : CARD_TYPES[card.type] || card.type}</span></div>
      <span className="chip" />
      <div>
        <div className="digits">•••• {card.last4}</div>
        <div className="meta"><span>{name}</span><span className="num">{card.expiry}</span><b>{card.brand}</b></div>
      </div>
    </div>
  );
}

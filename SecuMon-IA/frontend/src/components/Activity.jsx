import { fmt } from "../api.js";
import Icon from "./Icon.jsx";

const time = (iso) => new Date(iso).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

function dayLabel(iso) {
  const d = new Date(iso);
  const now = new Date();
  const start = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((start(now) - start(d)) / 86400000);
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  return d.toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long" });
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
  const where = line.place ? ` · ${line.place}` : "";
  return (
    <div className="list-row">
      <span className={`avatar ${tone}`}>
        {declined ? <Icon name="x" size={16} /> : line.kind === "transfer" ? <Icon name="transfer" size={16} />
          : line.kind === "refund" ? <Icon name="arrowDown" size={16} /> : line.title.trim()[0].toUpperCase()}
      </span>
      <div className="grow">
        <div className="title">{line.title}</div>
        <div className="sub">
          {declined ? <span className="bad-text">{line.reason.startsWith("Blocked") ? line.reason : `Declined. ${line.reason}`}</span>
            : pending ? <span className="warn-text">Needs your confirmation</span>
            : line.review === "disputed" ? <span className="bad-text">Reported, refunded</span>
            : `${time(line.ts)}${where}`}
          {(declined || pending) && ` · ${time(line.ts)}`}
        </div>
      </div>
      <div className={`amount ${declined ? "void" : incoming ? "in" : ""}`}>
        {declined ? fmt(line.amount_abs) : `${incoming ? "+" : "-"}${fmt(Math.abs(line.amount))}`}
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
        <strong>Did you make this payment?</strong>
        <p>{note.body}</p>
        <div className="row wrap" style={{ marginTop: 10 }}>
          <button className="btn sm" onClick={() => answer(true)}>Yes, it was me</button>
          <button className="btn sm danger" onClick={() => answer(false)}>No, block my card</button>
        </div>
      </div>
    </div>
  );
}

export function PlasticCard({ card, name }) {
  return (
    <div className={`plastic ${card.status === "frozen" ? "frozen" : ""}`}>
      <div className="row between"><span className="name">SecuBank</span>
        <span className="small" style={{ textTransform: "capitalize" }}>{card.status === "frozen" ? "Frozen" : card.type}</span></div>
      <div>
        <div className="digits">•••• {card.last4}</div>
        <div className="meta" style={{ marginTop: 8 }}>
          <span>{name}</span><span>{card.expiry}</span><span>{card.brand}</span>
        </div>
      </div>
    </div>
  );
}

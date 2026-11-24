import { useEffect } from "react";
import { when } from "../api.js";
import Icon from "../components/Icon.jsx";
import { ReviewPrompt } from "../components/Activity.jsx";

const ICON = { review: "alert", fraud: "shield", card: "card", pin: "lock", otp: "lock", info: "info" };
const TONE = { fraud: "red", pin: "amber", review: "amber" };

export default function Inbox({ api, notes, refresh, notify, setOverview }) {
  useEffect(() => {
    // Ouvrir la page marque tout comme lu.
    api("/notifications/read", { method: "POST" }).then(refresh).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, notes.length]);

  function answered(result, mine, error) {
    if (error) return notify(error);
    setOverview(result.overview);
    notify(mine ? "Payment confirmed" : "Card frozen, payment refunded");
    refresh();
  }
  const prompts = notes.filter((n) => n.needs_answer);
  const rest = notes.filter((n) => !n.needs_answer);

  return (
    <div style={{ maxWidth: 640 }}>
      <div className="page-head"><h1>Notifications</h1></div>
      <div className="stack">
        {prompts.map((note) => <ReviewPrompt key={note.id} note={note} api={api} onDone={answered} />)}
        <div className="list">
          {rest.length === 0 && prompts.length === 0 && <div className="empty">No notifications</div>}
          {rest.map((note) => (
            <div key={note.id} className="list-row" style={{ alignItems: "flex-start" }}>
              <span className={`avatar ${TONE[note.kind] || ""}`}><Icon name={ICON[note.kind] || "info"} size={18} /></span>
              <div className="grow">
                <div className="row between"><span style={{ fontWeight: 600 }}>{note.title}</span><span className="sub">{when(note.ts)}</span></div>
                <div className="sub">{note.body}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

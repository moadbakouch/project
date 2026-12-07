// Icones au trait (aucune dependance). Chaque entree est le contenu d'un <svg viewBox="0 0 24 24">.
const PATHS = {
  home: <><path d="M3 11l9-7 9 7" /><path d="M5 10v10h14V10" /><path d="M10 20v-6h4v6" /></>,
  pay: <><rect x="6" y="2" width="12" height="20" rx="2.5" /><path d="M9 6h6M9 17h.01M12 17h.01M15 17h.01M9 13h6v-3H9z" /></>,
  card: <><rect x="2.5" y="5" width="19" height="14" rx="2.5" /><path d="M2.5 10h19M6 15h4" /></>,
  transfer: <><path d="M4 8h14l-4-4M20 16H6l4 4" /></>,
  bell: <><path d="M6 16V11a6 6 0 1112 0v5l2 2H4z" /><path d="M10 20a2 2 0 004 0" /></>,
  flask: <><path d="M9 3h6M10 3v6l-5 9a2 2 0 002 3h10a2 2 0 002-3l-5-9V3" /><path d="M7.5 15h9" /></>,
  radar: <><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="4.5" /><path d="M12 12l6-6" /></>,
  alert: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18h.01" /></>,
  inbox: <><path d="M3 13l3-8h12l3 8v6H3z" /><path d="M3 13h5l1 3h6l1-3h5" /></>,
  server: <><rect x="3" y="4" width="18" height="7" rx="2" /><rect x="3" y="13" width="18" height="7" rx="2" /><path d="M7 7.5h.01M7 16.5h.01" /></>,
  shield: <><path d="M12 3l8 3v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z" /><path d="M9 12l2.5 2.5L15 10" /></>,
  check: <path d="M5 12.5l4.5 4.5L19 7.5" />,
  x: <path d="M6 6l12 12M18 6L6 18" />,
  minus: <path d="M6 12h12" />,
  info: <><circle cx="12" cy="12" r="9" /><path d="M12 11v6M12 7.5h.01" /></>,
  eye: <><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>,
  lock: <><rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V8a4 4 0 118 0v3" /></>,
  snow: <><path d="M12 2v20M4 6l16 12M20 6L4 18" /><path d="M9 3.5l3 2.5 3-2.5M9 20.5l3-2.5 3 2.5" /></>,
  globe: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" /></>,
  cart: <><path d="M3 4h2l2.5 11h10L20 7H6.5" /><circle cx="9" cy="19" r="1.5" /><circle cx="17" cy="19" r="1.5" /></>,
  out: <><path d="M10 4H5v16h5M15 8l4 4-4 4M19 12H9" /></>,
  play: <path d="M7 4l13 8-13 8z" />,
  refresh: <><path d="M20 11a8 8 0 10-2.3 6.3" /><path d="M20 4v7h-7" /></>,
  sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19" /></>,
  moon: <path d="M20 14.5A8.5 8.5 0 019.5 4 8.5 8.5 0 1020 14.5z" />,
  wifi: <><path d="M8.5 16.5a5 5 0 017 0M5.5 13a9.5 9.5 0 0113 0M2.5 9.5a14 14 0 0119 0" /><path d="M12 20h.01" /></>,
  chip: <><rect x="5" y="5" width="14" height="14" rx="2.5" /><path d="M9 9h6v6H9zM2 9h3M2 15h3M19 9h3M19 15h3M9 2v3M15 2v3M9 19v3M15 19v3" /></>,
  arrowDown: <path d="M12 5v14M6 13l6 6 6-6" />,
  robot: <><rect x="4" y="8" width="16" height="11" rx="3" /><path d="M12 8V4M9 13h.01M15 13h.01M9.5 16h5" /><circle cx="12" cy="3.5" r="1" /></>,
  chevron: <path d="M9 5l7 7-7 7" />,
  back: <path d="M15 5l-7 7 7 7" />,
  del: <><path d="M9 5h11v14H9l-6-7z" /><path d="M12 9.5l5 5M17 9.5l-5 5" /></>,
  doc: <><path d="M6 3h8l4 4v14H6z" /><path d="M14 3v4h4M9 12h6M9 16h6" /></>,
  user: <><circle cx="12" cy="8" r="4" /><path d="M4 21c1-4.5 4-6 8-6s7 1.500 8 6" /></>,
};

export default function Icon({ name, size, ...rest }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true"
         style={size ? { width: size, height: size } : undefined} {...rest}>
      {PATHS[name] || PATHS.info}
    </svg>
  );
}

// Marque SecuBank : etoile a huit branches (khatim), point citron au centre.
export function Mark() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true">
      <polygon fill="currentColor" points="12,1 15.22,4.22 19.78,4.22 19.78,8.78 23,12 19.78,15.22 19.78,19.78 15.22,19.78 12,23 8.78,19.78 4.22,19.78 4.22,15.22 1,12 4.22,8.78 4.22,4.22 8.78,4.22" />
      <circle cx="12" cy="12" r="3.2" />
    </svg>
  );
}

export function Brand() {
  return <div className="brand"><Mark />SecuBank</div>;
}

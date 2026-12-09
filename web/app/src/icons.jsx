import React from 'react';

// Hand-drawn 24px stroke icons, one per section. Decorative: the label next to each is the accessible name.
const P = {
  analyze: <><path d="M13 2 4 14h7l-1 8 9-12h-7z" /></>,
  explorer: <><circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2M8.5 11h5M11 8.5v5" /></>,
  kql: <><path d="m8 7-5 5 5 5M16 7l5 5-5 5M14 5l-4 14" /></>,
  alerts: <><path d="M6 17V11a6 6 0 0 1 12 0v6l2 2H4zM10 21a2 2 0 0 0 4 0" /></>,
  chains: <><circle cx="5" cy="6" r="2.2" /><circle cx="12" cy="12" r="2.2" /><circle cx="19" cy="18" r="2.2" /><path d="M6.6 7.6 10.4 10.4M13.6 13.6l3.8 2.8" /></>,
  rules: <><path d="M12 3 4 6v6c0 4.5 3.2 7.8 8 9 4.8-1.2 8-4.5 8-9V6z" /><path d="m8.5 12 2.5 2.5 4.5-5" /></>,
  dashboards: <><rect x="3" y="3" width="8" height="10" rx="1.5" /><rect x="13" y="3" width="8" height="6" rx="1.5" /><rect x="13" y="11" width="8" height="10" rx="1.5" /><rect x="3" y="15" width="8" height="6" rx="1.5" /></>,
  import: <><path d="M12 3v12m-4.5-4.5L12 15l4.5-4.5M4 17v3h16v-3" /></>,
  parsers: <><path d="M4 5h16M4 10h9M4 15h6" /><path d="m15 14 5.5 3.5-2.3.7-1.2 2.3z" /></>,
  ocsf: <><path d="M12 3 3 8l9 5 9-5z" /><path d="m3 13 9 5 9-5M3 17.5l9 5 9-5" /></>,
  intel: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" /></>,
  admin: <><circle cx="9" cy="8" r="3.2" /><path d="M3 20c0-3.5 2.7-6 6-6s6 2.5 6 6" /><circle cx="17.5" cy="9.5" r="2.5" /><path d="M17 14.2c2.4 0 4 1.9 4 4.3" /></>,
};

export function Icon({ name, size = 18 }) {
  return (
    <svg className="ico" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {P[name]}
    </svg>
  );
}

export function Logo({ size = 22 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <rect width="32" height="32" rx="7" fill="#1e293b" />
      <path d="M4 18h5l3-9 4 15 3-10 2 4h7" fill="none" stroke="#5aa9ff" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

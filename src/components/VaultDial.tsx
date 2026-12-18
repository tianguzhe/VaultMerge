import { useId } from "react";

/** A static combination dial. No vault data is used in the drawing. */
export function VaultDial() {
  // SVG ids are document-global; scope them per instance. React 19.1 ids contain
  // non-ASCII guillemets, which are unreliable inside url(#...) references.
  const id = "dial" + useId().replace(/[^\w-]/g, "");
  const steel = `${id}-steel`, rim = `${id}-rim`, mesh = `${id}-mesh`;
  return <svg className="vault-dial" viewBox="0 0 360 240" aria-hidden="true">
    <defs>
      <radialGradient id={steel} cx=".34" cy=".2" r=".88">
        <stop stopColor="#526e98"/><stop offset="1" stopColor="#162a48"/>
      </radialGradient>
      <linearGradient id={rim} x2=".7" y2="1">
        <stop stopColor="#d0e3ff"/><stop offset=".35" stopColor="#6c8fbc"/>
        <stop offset=".63" stopColor="#29476e"/><stop offset="1" stopColor="#83a5d3"/>
      </linearGradient>
      <pattern id={mesh} width="18" height="18" patternUnits="userSpaceOnUse">
        <circle cx="1" cy="1" r=".8" fill="#a1bde9" opacity=".32"/>
      </pattern>
    </defs>
    <rect width="360" height="240" fill={`url(#${mesh})`}/>
    <g transform="translate(196 120)">
      <g fill="none" stroke="#94bfff" opacity=".3">
        <circle r="128"/><circle r="112" strokeDasharray="3 6"/>
        <path d="M-182 0H150M0 -120V120"/>
      </g>
      <circle r="96" cy="5" fill="#0c192e"/>
      <circle r="95" fill={`url(#${steel})`} stroke={`url(#${rim})`} strokeWidth="2"/>
      <circle r="84" fill="#10213c" stroke="#859ec0"/>
      {Array.from({length: 60}, (_, i) => <path key={i} transform={`rotate(${i*6})`}
        d={i%5 ? "M0 -79v5" : "M0 -79v12"} stroke={i%5 ? "#7692bb" : "#e6f1ff"} strokeWidth={i%5 ? 1 : 2}/>)}
      <circle r="60" fill={`url(#${rim})`}/>
      <circle r="55" fill={`url(#${steel})`} stroke="#112642" strokeWidth="2"/>
      <circle r="46" fill="none" stroke="#9ebde3" opacity=".35"/>
      <path d="M-6 -52H6L0 -41Z" fill="#c1dbff"/>
      <path d="M-4 -1a10 10 0 1 1 8 0l3 19H-7Z" fill="#0a172b" stroke="#91afd6" strokeWidth="1.3"/>
      <path d="M-5 -103L0 -97L5 -103Z" fill="#bedaff"/>
    </g>
  </svg>;
}

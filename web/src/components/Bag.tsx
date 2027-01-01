"use client";
import { useEffect, useRef, useState } from "react";
import type { Thing } from "@/lib/bag";

const O = "#ff8f2b", G = "#21a35a", B = "#2857f0", K = "#101d5e";
function Shape({ t }: { t: Thing }) {
  const { w, h, kind } = t, label = (y: number, fill = K, size = 19) => <text x={w / 2} y={y} textAnchor="middle" fontSize={size} fill={fill}>{t.text}</text>;
  switch (kind) {
    case "lock": case "open": return <><path d={kind === "lock" ? `M${w * .22} ${h * .48}V${h * .3}a${w * .28} ${h * .26} 0 0 1 ${w * .56} 0V${h * .48}` : `M${w * .22} ${h * .48}V${h * .24}a${w * .28} ${h * .26} 0 0 1 ${w * .56} 0`} fill="none" stroke={B} strokeWidth="11" opacity=".75" /><rect y={h * .44} width={w} height={h * .56} rx="9" fill={kind === "lock" ? G : O} opacity=".7" /><rect x="8" y={h * .5} width={w - 16} height={h * .42} rx="5" fill={B} opacity=".35" />{label(h * .82, "#fff", 21)}</>;
    case "ip": return <><rect width={w} height={h} rx="8" fill={B} opacity=".62" /><rect x="14" y="14" width={w - 28} height={h - 28} fill={K} opacity=".55" />{[0, 1, 2, 3, 4, 5].map((i) => <circle key={i} cx={34 + i * ((w - 68) / 5)} cy="36" r="9" fill={O} opacity=".9" />)}<path d={`M${w - 30} 0v-26M${w - 50} 0v-16`} stroke={K} strokeWidth="6" />{label(h - 28, "#fff", 23)}</>;
    case "name": case "mask": return <><rect width={w} height={h} rx="10" fill={O} opacity=".62" /><rect x="12" y="12" width={w - 24} height={h - 24} rx="5" fill={O} opacity=".5" />{kind === "name" ? <><circle cx="42" cy="44" r="15" fill={G} opacity=".8" /><path d="M20 78q22 -26 44 0z" fill={G} opacity=".8" /><path d={`M78 34H${w - 26}M78 50H${w - 60}`} stroke={K} strokeWidth="6" opacity=".4" /></> : <path d={`M30 30Q${w / 2} 4 ${w - 30} 30Q${w - 34} 74 ${w / 2 + 20} 62Q${w / 2} 48 ${w / 2 - 20} 62Q34 74 30 30Z`} fill={K} opacity=".8" />}{label(h - 20, K, 24)}</>;
    case "tag": return <><path d={`M0 ${h / 2}L22 0H${w}V${h}H22Z`} fill={G} opacity=".62" /><circle cx="24" cy={h / 2} r="6" fill="#fff" />{label(h / 2 + 7)}</>;
    case "folder": return <><path d={`M0 0H${w * .4}L${w * .5} 13H${w}V${h}H0Z`} fill={O} opacity=".5" /><path d={`M0 24H${w}V${h}H0Z`} fill={O} opacity=".55" />{label(h * .7)}</>;
    case "file": return <><path d={`M0 0H${w - 26}L${w} 26V${h}H0Z`} fill={G} opacity=".5" />{[24, 38].map((y) => <path key={y} d={`M14 ${y}H${w - 34}`} stroke={K} strokeWidth="5" opacity=".4" />)}{label(h - 18)}</>;
    case "danger": return <><circle cx="52" cy={h / 2 + 6} r="44" fill={K} opacity=".9" /><path d={`M74 ${h / 2 - 32}q20 -28 44 -12`} stroke={K} strokeWidth="7" fill="none" /><circle cx="122" cy={h / 2 - 44} r="11" fill={O} /><rect x="38" y={h / 2 + 2} width={w - 38} height="36" rx="6" fill={O} opacity=".92" /><text x={(w + 38) / 2} y={h / 2 + 27} textAnchor="middle" fontSize="19" fill={K}>{t.text}</text></>;
    case "wire": return <><path d={`M0 ${h * .3}c30 -40 40 50 62 10s40 40 ${w - 62} 0`} stroke={B} strokeWidth="7" fill="none" opacity=".75" /><rect x={w * .18} y={h * .5} width={w * .7} height={h * .5} rx="6" fill={B} opacity=".55" />{label(h * .83, "#fff", 18)}</>;
    case "key": return <><circle cx="32" cy={h / 2} r="27" fill="none" stroke={B} strokeWidth="13" opacity=".8" /><path d={`M58 ${h / 2}H${w}M${w - 12} ${h / 2}v24M${w - 36} ${h / 2}v18`} stroke={B} strokeWidth="12" opacity=".8" />{label(h / 2 - 14)}</>;
  }
}
const COLOURS = ["#e5487a", "#ffc62e", "#17a68a", "#8b5cf0", "#f26b2c"];
export default function Bag({ url, things, state, pick, onPick }: { url: string; things: Thing[]; state: "idle" | "scan" | "done"; pick: string | null; onPick: (id: string) => void }) {
  const svg = useRef<SVGSVGElement>(null), [lens, setLens] = useState<[number, number] | null>(null), [bar, setBar] = useState(0);
  const colour = COLOURS[[...url].reduce((a, c) => a + c.charCodeAt(0), 0) % COLOURS.length];
  useEffect(() => { if (state !== "scan") return; if (matchMedia("(prefers-reduced-motion: reduce)").matches) return setBar(860); let id = 0; const t0 = performance.now(); const f = (t: number) => { const u = Math.min(1, (t - t0) / 1500); setBar(u * 860); if (u < 1) id = requestAnimationFrame(f); }; id = requestAnimationFrame(f); return () => cancelAnimationFrame(id); }, [state, url]);
  const move = (e: React.PointerEvent) => { const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.current!.getScreenCTM()!.inverse()); setLens([p.x, p.y]); };
  const done = state === "done";
  return (
    <svg ref={svg} className={`bag ${state}`} viewBox="-30 -72 860 500" role="group" aria-label="The bag and what is inside it" onPointerMove={move} onPointerLeave={() => setLens(null)}>
      <defs><clipPath id="seen">{state === "scan" ? <rect x="-30" y="-80" width={bar} height="560" /> : lens ? <circle cx={lens[0]} cy={lens[1]} r="120" /> : <circle cx="250" cy="200" r="105" />}</clipPath></defs>
      {!done && <g><path d="M300 0V-34Q300 -58 324 -58H476Q500 -58 500 -34V0" fill="none" stroke="#0c1440" strokeWidth="17" /><rect width="800" height="380" rx="34" fill={colour} /><path d="M0 120H800M0 270H800" stroke="#0c144033" strokeWidth="13" /><rect x="120" y="0" width="36" height="380" fill="#0c1440" opacity=".85" /><rect x="644" y="0" width="36" height="380" fill="#0c1440" opacity=".85" /><rect x="110" y="170" width="56" height="44" rx="6" fill="#dfe4f5" /><rect x="634" y="170" width="56" height="44" rx="6" fill="#dfe4f5" /><text x="400" y="206" textAnchor="middle" fontSize="27" fill="#0c1440">{url.length > 34 ? `${url.slice(0, 33)}…` : url}</text><circle cx="90" cy="394" r="17" fill="#0c1440" /><circle cx="710" cy="394" r="17" fill="#0c1440" /></g>}
      <g clipPath={done ? undefined : "url(#seen)"} className="xray">
        <rect x="-40" y="-90" width="900" height="560" fill="#fff" /><path d="M300 0V-34Q300 -58 324 -58H476Q500 -58 500 -34V0" fill="none" stroke={B} strokeWidth="15" opacity=".5" /><rect width="800" height="380" rx="34" fill={O} opacity=".13" /><rect x="5" y="5" width="790" height="370" rx="30" fill="none" stroke={B} strokeWidth="9" opacity=".45" /><path d="M138 5V375M662 5V375" stroke={B} strokeWidth="5" opacity=".18" /><circle cx="90" cy="394" r="15" fill={B} opacity=".6" /><circle cx="710" cy="394" r="15" fill={B} opacity=".6" />
        {things.map((t) => <g key={t.id} className={`thing${pick === t.id ? " on" : ""}`} transform={`translate(${t.x} ${t.y}) rotate(${t.r} ${t.w / 2} ${t.h / 2})`} {...(done ? { role: "button", tabIndex: 0, "aria-label": `${t.text}. ${t.flag ? "Flagged. " : ""}${t.note}`, "aria-pressed": pick === t.id, onClick: () => onPick(t.id), onKeyDown: (e: React.KeyboardEvent) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(t.id); } } } : {})}><rect className="hit" x="-9" y="-9" width={t.w + 18} height={t.h + 18} rx="10" /><Shape t={t} />{done && t.flag && <rect className="flag" x="-11" y="-11" width={t.w + 22} height={t.h + 22} rx="4" />}</g>)}
      </g>
      {state === "scan" && <rect className="beam" x={bar - 36} y="-72" width="9" height="500" />}
      {state === "idle" && lens && <circle cx={lens[0]} cy={lens[1]} r="120" fill="none" stroke="#0c1440" strokeWidth="9" />}{state === "idle" && !lens && <circle cx="250" cy="200" r="105" fill="none" stroke="#0c1440" strokeWidth="9" />}
    </svg>);
}

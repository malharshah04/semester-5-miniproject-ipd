import type { UrlAnalysisResult } from "@/api/client";

// Turns a link into the things packed inside its bag.
export type Kind = "lock" | "open" | "name" | "ip" | "tag" | "folder" | "file" | "danger" | "wire" | "key" | "mask";
export interface Thing { id: string; kind: Kind; text: string; note: string; w: number; h: number; x: number; y: number; r: number; flag?: string }

const RISKY = /\.(exe|scr|bat|cmd|apk|msi|jar|js|vbs|ps1|zip|rar|iso|dmg)$/i;
const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
export const withScheme = (raw: string) => (raw.includes("://") ? raw.trim() : `http://${raw.trim()}`);

export function unpack(raw: string, result?: UrlAnalysisResult | null): Thing[] {
  let u: URL; try { u = new URL(withScheme(raw)); } catch { return []; }
  const out: Omit<Thing, "x" | "y" | "r">[] = [], flags = Object.fromEntries((result?.threats ?? []).map((t) => [t.threatType, t.description]));
  const add = (kind: Kind, text: string, note: string, w: number, h: number, flag?: string) => out.push({ id: `${kind}${out.length}`, kind, text, note, w, h, flag });
  const ip = /^(\d{1,3}\.){3}\d{1,3}$/.test(u.hostname) || u.hostname.startsWith("["), parts = u.hostname.split(".");
  if (u.protocol === "https:") add("lock", "https", "A closed padlock. What you send is scrambled on the way. It says nothing about who is at the other end.", 84, 104);
  else add("open", "http", "An open padlock. Anyone on the way can read what you send.", 84, 104);
  if (ip) add("ip", u.hostname, flags.PUBLIC_IP_HOSTNAME ?? "A bare number instead of a name. Real companies give their website a name.", 250, 120, flags.PUBLIC_IP_HOSTNAME);
  else {
    const two = parts.length > 2 && parts[parts.length - 1].length === 2 && parts[parts.length - 2].length <= 3 ? 3 : 2, name = parts.slice(-two).join(".");
    const flag = flags.KNOWN_THREAT_SIGNATURE ?? flags.PUNYCODE_HOMOGRAPH;
    add(u.hostname.includes("xn--") ? "mask" : "name", short(name, 24), flag ?? u.hostname.includes("xn--") ? "A name written with look-alike letters from another alphabet. It may be pretending to be someone." : "The passport. This is who really owns the link, whatever the rest says.", Math.min(300, 120 + name.length * 12), 120, flag);
    for (const s of parts.slice(0, -two).slice(-3)) add("tag", short(s, 14), "A label in front of the real name. Anyone can write a famous brand here.", 80 + Math.min(14, s.length) * 9, 62);
  }
  if (u.username) add("key", "login", flags.EMBEDDED_CREDENTIALS ?? "A name and password hidden in the link.", 150, 70, flags.EMBEDDED_CREDENTIALS);
  const path = u.pathname.split("/").filter(Boolean);
  path.slice(0, 4).forEach((p, i) => { let t = p; try { t = decodeURIComponent(p); } catch {} const last = i === path.length - 1; RISKY.test(t) ? add("danger", short(t, 16), "A file that can run on your computer. Don't open it unless you asked for it.", 170, 104, "A program, not a page.") : last && /\.\w{2,5}$/.test(t) ? add("file", short(t, 16), "One page or file on the website.", 130, 96) : add("folder", short(t, 15), "A folder on the website.", 100 + Math.min(15, t.length) * 7, 78); });
  [...u.searchParams.keys()].slice(0, 3).forEach((k) => add("wire", short(k, 12), "Extra information sent along with the click.", 120, 74));
  return pack(out);
}
// Big things first, in rows, a little untidy like a real bag.
function pack(list: Omit<Thing, "x" | "y" | "r">[]): Thing[] {
  const W = 760, H = 340; let k = 1.45, rows: (typeof list)[] = [], high: number[] = [], total = 0;
  for (; k > 0.5; k -= 0.05) { // the largest size at which everything fits
    rows = [[]]; let used = 0;
    for (const t of list) { if ((used + t.w) * k > W - 20 && rows[rows.length - 1].length) { rows.push([]); used = 0; } rows[rows.length - 1].push(t); used += t.w + 20; }
    high = rows.map((r) => Math.max(...r.map((t) => t.h))); total = high.reduce((a, b) => a + b, 0); if (total * k + 22 * (rows.length + 1) <= H) break;
  }
  const gap = (H - total * k) / (rows.length + 1); let y = gap;
  return rows.flatMap((r, i) => { const wide = r.reduce((a, t) => a + t.w * k, 0), g = (W - wide) / (r.length + 1); let x = g; const placed = r.map((t, j) => { const o = { ...t, w: t.w * k, h: t.h * k, x: 20 + x, y: 20 + y + (high[i] * k - t.h * k) / 2, r: ((i * 7 + j * 5) % 9) - 4 }; x += t.w * k + g; return o; }); y += high[i] * k + gap; return placed; });
}

"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { checkBackendHealth } from "@/api/client";
const PAGES = [["/", "Links"], ["/traffic", "Traffic"], ["/ask", "Ask"]];
export default function Top() {
  const at = usePathname(), [up, setUp] = useState<boolean | null>(null);
  useEffect(() => { let on = true; const f = () => checkBackendHealth().then((r) => on && setUp(!!r)); f(); const t = setInterval(f, 20_000); return () => { on = false; clearInterval(t); }; }, []);
  return <header className="top"><Link href="/" className="brand">CyberSentinel</Link><nav>{PAGES.map(([h, t]) => <Link key={h} href={h} aria-current={at === h ? "page" : undefined}>{t}</Link>)}</nav><p className={`state ${up === false ? "off" : ""}`} role="status">{up === null ? "" : up ? "Scanner on" : "Scanner off"}</p></header>;
}

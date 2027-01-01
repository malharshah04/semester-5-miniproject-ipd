"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { chatWithAssistant, getChatbotCategories, getChatbotHealth } from "@/api/client";
import { Answer } from "@/lib/text";
interface Turn { role: "user" | "assistant"; content: string; failed?: boolean }
export default function Ask() {
  const [turns, setTurns] = useState<Turn[]>([]), [text, setText] = useState(""), [busy, setBusy] = useState(false), [terms, setTerms] = useState<string[]>([]), [local, setLocal] = useState(false), id = useRef<string>(undefined), end = useRef<HTMLDivElement>(null), all = useRef<Turn[]>([]), started = useRef(false);
  const ask = useCallback(async (q: string, ctx?: Record<string, unknown>) => {
    const message = q.trim(); if (!message) return; const history = all.current.filter((t) => !t.failed).slice(-10).map(({ role, content }) => ({ role, content }));
    const push = (t: Turn) => { all.current = [...all.current, t]; setTurns(all.current); }; push({ role: "user", content: message }); setText(""); setBusy(true);
    const { data, error } = await chatWithAssistant({ message, conversationId: id.current, history, mlContext: ctx }); setBusy(false);
    if (data) { id.current = data.conversationId; push({ role: "assistant", content: data.reply.replace(/^>\s*\*Note: OpenRouter API key[^\n]*\n+/, "") }); } else push({ role: "assistant", content: error ?? "No answer came back.", failed: true });
  }, []);
  useEffect(() => {
    void getChatbotHealth().then((h) => setLocal(!!h && !h.hasApiKey)); void getChatbotCategories().then((c) => { if (c) setTerms(Object.values(c.categories).flatMap((l) => l.slice(0, 3)).slice(0, 24)); });
    if (started.current) return; started.current = true; try { const w = JSON.parse(sessionStorage.getItem("ask") ?? ""); sessionStorage.removeItem("ask"); void ask(w.q, w.ctx); } catch {}
  }, [ask]);
  useEffect(() => { if (turns.length) end.current?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "end" }); }, [turns, busy]);
  return (
    <main className="ask"><aside><h1>Ask the desk</h1><p>Paste an odd message, a log line or a word you don&apos;t know.{local ? " Answers come from the built-in guide." : ""}</p><div className="terms">{terms.map((t, i) => <button key={t} style={{ "--r": `${((i * 37) % 7) - 3}deg` } as React.CSSProperties} disabled={busy} onClick={() => ask(`What is ${t}?`)}>{t}</button>)}</div></aside>
      <section className="talk"><div className="log" role="log" aria-live="polite">{!turns.length && <p className="empty">Pick a tag, or write below.</p>}{turns.map((t, i) => <div key={i} className={`turn ${t.role}${t.failed ? " failed" : ""}`}>{t.role === "assistant" ? <Answer text={t.content} /> : <p>{t.content}</p>}</div>)}{busy && <div className="turn assistant wait" aria-label="Writing"><i /><i /><i /></div>}<div ref={end} /></div>
        <form onSubmit={(e) => { e.preventDefault(); void ask(text); }}><textarea value={text} onChange={(e) => setText(e.target.value)} rows={2} maxLength={10000} aria-label="Your question" placeholder="Is this message real?" onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); if (!busy) void ask(text); } }} /><button className="go" disabled={busy || !text.trim()}>Ask</button></form></section></main>);
}

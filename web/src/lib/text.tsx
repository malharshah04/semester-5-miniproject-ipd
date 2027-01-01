import type { ReactNode } from "react";
// A small, safe reader for the answers: headings, lists, quotes, **bold** and `code`. Nothing is inserted as HTML.
const inline = (s: string): ReactNode[] => s.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)/g).map((p, i) => p.startsWith("**") ? <b key={i}>{p.slice(2, -2)}</b> : p.startsWith("`") && p.length > 2 ? <code key={i}>{p.slice(1, -1)}</code> : /^\*[^*]+\*$/.test(p) ? <em key={i}>{p.slice(1, -1)}</em> : p);
export function Answer({ text }: { text: string }) {
  const out: ReactNode[] = []; let list: string[] = [], code: string[] | null = null;
  const flush = () => { if (list.length) { const l = list; out.push(<ul key={out.length}>{l.map((x, i) => <li key={i}>{inline(x)}</li>)}</ul>); list = []; } };
  for (const line of text.split("\n")) {
    if (line.trim().startsWith("```")) { if (code) { out.push(<pre key={out.length}>{code.join("\n")}</pre>); code = null; } else { flush(); code = []; } continue; }
    if (code) { code.push(line); continue; }
    const li = line.match(/^\s*(?:[-*•]|\d+\.)\s+(.*)/); if (li) { list.push(li[1]); continue; } flush();
    const h = line.match(/^#{1,6}\s+(?:\d+\.\s*)?(.*)/); if (h) out.push(<h3 key={out.length}>{inline(h[1])}</h3>); else if (line.startsWith(">")) out.push(<blockquote key={out.length}>{inline(line.slice(1).trim())}</blockquote>); else if (line.trim()) out.push(<p key={out.length}>{inline(line)}</p>);
  }
  flush(); if (code) out.push(<pre key="end">{(code as string[]).join("\n")}</pre>); return <>{out}</>;
}

"use client";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { analyzeUrl, isResultVerifiedClean, type UrlAnalysisResult } from "@/api/client";
import Bag from "@/components/Bag";
import { unpack } from "@/lib/bag";

const TRY = [["A page of docs", "https://docs.python.org/3/library/unittest.html"], ["A known bad one", "https://evil.com/login"], ["A program on a bare number", "http://185.220.101.45/bin/payload.exe?auth=login"], ["A home router", "http://192.168.1.1/admin"]];
function verdict(r: UrlAnalysisResult): [string, string, string] {
  if (r.verdict === "MALICIOUS") return ["stop", "Stopped", "Don't open this link."];
  if (r.verdict === "SUSPICIOUS") return ["aside", "Pulled aside", "Something in here looks wrong."];
  if (isResultVerifiedClean(r)) return ["pass", "Waved through", "Google's list has nothing on it, and neither do our rules."];
  if (r.verdict === "INVALID") return ["aside", "Not a link", r.reason ?? "This can't be read as a web address."];
  return ["unsure", "Can't be sure", "Nothing bad was found, but nobody has confirmed it is safe."];
}
const PROVIDER = { SUCCESS: "found a match", NO_MATCH: "found nothing", ERROR: "didn't answer", TIMEOUT: "took too long", DISABLED: "is off, because no key is set", SKIPPED: "was not needed" };
const words = (k: string) => k.replace(/^num_/, "number of ").replace(/_/g, " ");

export default function Scan() {
  const router = useRouter(), [url, setUrl] = useState(TRY[2][1]), [seen, setSeen] = useState(TRY[2][1]), [state, setState] = useState<"idle" | "scan" | "done">("idle"), [res, setRes] = useState<UrlAnalysisResult | null>(null), [err, setErr] = useState(""), [pick, setPick] = useState<string | null>(null);
  const things = useMemo(() => unpack(seen, res), [seen, res]), chosen = things.find((t) => t.id === pick) ?? things.find((t) => t.flag) ?? things.find((t) => t.kind === "name" || t.kind === "mask");
  async function scan(raw: string) {
    if (!raw.trim() || state === "scan") return; setUrl(raw); setSeen(raw.trim()); setRes(null); setErr(""); setPick(null); setState("scan");
    const [{ data, error }] = await Promise.all([analyzeUrl(raw), new Promise((r) => setTimeout(r, 1550))]);
    if (data) { setRes(data); setState("done"); } else { setErr(error ?? "The scan failed."); setState("idle"); }
  }
  const v = res && verdict(res), ml = res?.mlPrediction;
  return (
    <main className="scan">
      <section className="screen">
        <div className="say"><h1>{v ? v[1] : "What's in that link?"}</h1><p>{v ? v[2] : "Move over the bag to look inside. Then send your own link through."}</p>
          {state === "done" && chosen && <p className={`caption${chosen.flag ? " bad" : ""}`} role="status"><b>{chosen.text}</b>{chosen.note}</p>}
          {res && <p className="risk"><b>{res.riskScore}</b> out of 100 for risk</p>}{err && <p className="caption bad" role="alert"><b>No scan</b>{err}</p>}</div>
        <Bag url={seen} things={things} state={state} pick={chosen?.id ?? null} onPick={setPick} />
        {v && <p key={res!.checkedAt} className={`stamp ${v[0]}`} aria-hidden="true">{res!.verdict.toLowerCase()}</p>}
      </section>
      <form className="belt" onSubmit={(e) => { e.preventDefault(); void scan(url); }}><label><span>Link</span><input value={url} onChange={(e) => { setUrl(e.target.value); setErr(""); if (state !== "scan") { setState("idle"); setSeen(e.target.value.trim() || " "); setRes(null); } }} spellCheck={false} autoCapitalize="off" autoCorrect="off" aria-label="Link to check" /></label><button className="go" disabled={state === "scan" || !url.trim()}>{state === "scan" ? "Scanning" : "Send it through"}</button></form>
      <div className="tries"><span>Or try</span>{TRY.map(([t, u]) => <button key={u} onClick={() => scan(u)}>{t}</button>)}</div>
      {res && res.verdict !== "INVALID" && <section className="report"><h2>How we decided</h2><div className="why">
        <div><h3>The list</h3><p>Google Safe Browsing {PROVIDER[res.providerStatus]}.</p></div>
        <div><h3>The rules</h3>{res.threats.length ? <ul>{res.threats.map((t) => <li key={t.threatType + t.source}>{t.description}</li>)}</ul> : <p>None of our rules matched.</p>}</div>
        <div><h3>The model</h3>{ml?.available ? <><p>{Math.round(ml.rawScore * 100)} of every 100 votes said {ml.predictedClass === "MALICIOUS" ? "bad" : "bad, which is under the line"}.</p><div className="votes" style={{ "--v": `${ml.rawScore * 100}%`, "--t": `${ml.decisionThreshold * 100}%` } as React.CSSProperties} aria-hidden="true"><i /><u /></div><p className="small">It only gives advice. It is right about 3 times in 4, so it never clears a link alone.</p></> : <p>The model isn&apos;t available.</p>}</div></div>
        {ml?.available && <details><summary>The {Object.keys(ml.features).length} things the model measured</summary><dl>{Object.entries(ml.features).map(([k, n]) => <div key={k}><dt>{words(k)}</dt><dd>{n}</dd></div>)}</dl></details>}
        <button className="text" onClick={() => { sessionStorage.setItem("ask", JSON.stringify({ q: `Why might this link be risky, and what should I do? ${res.url}`, ctx: { url: res.url, verdict: res.verdict, riskScore: res.riskScore, threats: res.threats } })); router.push("/ask"); }}>Ask about this link</button></section>}
    </main>);
}

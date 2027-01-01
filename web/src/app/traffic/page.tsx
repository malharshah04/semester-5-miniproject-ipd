"use client";
import { useMemo, useRef, useState } from "react";
import { analyzeNidsSample, getSampleCsv, uploadNidsCsv, type NidsAnalysisResult, type NidsPredictionRecord } from "@/api/client";

const SAMPLES = [["mixed", "A mix"], ["normal", "Normal only"], ["attacks", "Attacks only"], ["unlabelled", "No answers given"]] as const;
const SHOWN = 300;
function Case({ r, i, on, pick }: { r: NidsPredictionRecord; i: number; on: boolean; pick: () => void }) {
  const wrong = r.isCorrect === false;
  return <button className={`case ${r.prediction.toLowerCase()}${wrong ? " wrong" : ""}${on ? " on" : ""}`} style={{ "--i": Math.min(i, 60) } as React.CSSProperties} onClick={pick} aria-pressed={on} aria-label={`Row ${r.index + 1}, ${r.prediction}${wrong ? ", wrong" : ""}`}><svg viewBox="0 0 60 50" aria-hidden="true"><path d="M20 12V5h20v7" fill="none" stroke="#0c1440" strokeWidth="5" /><rect y="11" width="60" height="38" rx="7" /><path d="M14 11v38M46 11v38" stroke="#0c1440" strokeWidth="5" />{wrong && <path d="M20 20l20 20M40 20l-20 20" stroke="#fff" strokeWidth="6" strokeLinecap="round" />}</svg></button>;
}
export default function Traffic() {
  const [res, setRes] = useState<NidsAnalysisResult | null>(null), [busy, setBusy] = useState(""), [err, setErr] = useState(""), [pick, setPick] = useState<number | null>(null), [over, setOver] = useState(false), file = useRef<HTMLInputElement>(null), top = useRef<HTMLElement>(null);
  const take = async (name: string, job: Promise<{ data: NidsAnalysisResult | null; error: string | null }>) => { setBusy(name); setErr(""); const { data, error } = await job; setBusy(""); if (data?.success) { setRes(data); setPick(null); requestAnimationFrame(() => top.current?.scrollIntoView({ behavior: "smooth", block: "start" })); } else setErr(error ?? data?.error ?? "The file couldn't be read."); };
  const upload = (f?: File | null) => { if (!f) return; if (!/\.csv$/i.test(f.name)) return setErr("Choose a .csv file."); void take(f.name, uploadNidsCsv(f)); };
  async function save() { const csv = await getSampleCsv("mixed"); if (!csv) return setErr("The sample isn't available."); const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" })); a.download = "sample_mixed.csv"; a.click(); URL.revokeObjectURL(a.href); }
  const [good, bad] = useMemo(() => { const p = res?.predictions.slice(0, SHOWN) ?? []; return [p.filter((r) => r.prediction === "Normal"), p.filter((r) => r.prediction === "Attack")]; }, [res]);
  const r = res?.predictions.find((x) => x.index === pick), m = res?.confusionMatrix, pile = (l: NidsPredictionRecord[]) => l.map((x, i) => <Case key={x.index} r={x} i={i} on={x.index === pick} pick={() => setPick(x.index)} />);
  return (
    <main className="traffic">
      <section className={`drop${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={(e) => { e.preventDefault(); setOver(false); upload(e.dataTransfer.files[0]); }}>
        <h1>Every row is a bag</h1><p>Drop a CSV of network traffic here. Each connection rolls down the belt and lands on one side.</p>
        <div className="acts"><button className="go" onClick={() => file.current?.click()} disabled={!!busy}>{busy ? "Sorting" : "Choose a file"}</button><input ref={file} type="file" accept=".csv,text/csv" hidden onChange={(e) => { upload(e.target.files?.[0]); e.target.value = ""; }} />{SAMPLES.map(([k, t]) => <button key={k} className="chip" disabled={!!busy} onClick={() => take(t, analyzeNidsSample(k))}>{t}</button>)}</div>
        <p className="small">It needs the columns of the UNSW-NB15 dataset. <button className="text" onClick={save}>Download the sample</button></p>{err && <p className="caption bad" role="alert"><b>Not sorted</b>{err}</p>}
        <div className={`roller${busy ? " run" : ""}`} aria-hidden="true">{Array.from({ length: 14 }, (_, i) => <i key={i} />)}</div>
      </section>
      {res && <section className="sorted" ref={top}>
        <div className="side ok"><h2>{res.normalCount} normal</h2><div className="pile">{pile(good)}</div></div><div className="side no"><h2>{res.attackCount} {res.attackCount === 1 ? "attack" : "attacks"}</h2><div className="pile">{pile(bad)}</div></div>
        <div className="about">{r ? <p role="status"><b>Row {r.index + 1}: {r.prediction.toLowerCase()}, {Math.round(r.confidence * (r.confidence <= 1 ? 100 : 1))}% sure.</b> {r.proto.toUpperCase()}{r.service && r.service !== "-" ? ` to ${r.service}` : ""}, {r.dur} seconds, {r.sbytes.toLocaleString("en-IN")} bytes out and {r.dbytes.toLocaleString("en-IN")} back.{r.actualLabel ? ` The file says it was ${r.actualLabel === "Attack" ? "an attack" : "normal"}.` : ""}</p> : <p>Press a bag to see what was in it.{m ? " A cross means the model got it wrong." : ""}</p>}
          {m && <p>It caught {m.truePositive} of {m.truePositive + m.falseNegative} attacks, and wrongly stopped {m.falsePositive} of {m.falsePositive + m.trueNegative} normal connections.</p>}{res.totalRecords > SHOWN && <p>Showing the first {SHOWN} of {res.totalRecords.toLocaleString("en-IN")} rows.</p>}<p className="small">{res.disclaimer}</p></div>
      </section>}
    </main>);
}

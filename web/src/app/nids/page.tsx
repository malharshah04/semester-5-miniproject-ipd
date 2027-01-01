"use client";

import { useState, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
  FileText,
  AlertTriangle,
  CheckCircle,
  Database,
  Info,
  RefreshCw,
  Search,
  Activity,
  Layers,
  ChevronLeft,
  ChevronRight,
  Cpu,
} from "lucide-react";
import {
  uploadNidsCsv,
  analyzeNidsSample,
  NidsAnalysisResult,
  NidsPredictionRecord,
} from "@/api/client";

export default function NidsPage() {
  const [file, setFile] = useState<File | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<NidsAnalysisResult | null>(null);
  const [filterType, setFilterType] = useState<"ALL" | "ATTACK" | "NORMAL">("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [currentPage, setCurrentPage] = useState(1);
  const [activeSample, setActiveSample] = useState<string | null>(null);
  const itemsPerPage = 10;
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const selected = e.target.files[0];
      if (!selected.name.toLowerCase().endsWith(".csv")) {
        setError("Invalid file format. Please upload a .csv network flow file.");
        setFile(null);
        return;
      }
      setFile(selected);
      setError(null);
      setActiveSample(null);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const selected = e.dataTransfer.files[0];
      if (!selected.name.toLowerCase().endsWith(".csv")) {
        setError("Invalid file format. Please drop a .csv network flow file.");
        return;
      }
      setFile(selected);
      setError(null);
      setActiveSample(null);
    }
  };

  const handleAnalyzeUpload = async () => {
    if (!file) {
      setError("Please select or drop a CSV file to analyze.");
      return;
    }

    if (file.size > 15 * 1024 * 1024) {
      setError("CSV content must not exceed 15MB.");
      return;
    }

    setIsLoading(true);
    setError(null);

    try {
      const csvText = await file.text();
      if (!csvText || !csvText.trim()) {
        setError("csvContent should not be empty");
        setIsLoading(false);
        return;
      }

      const res = await uploadNidsCsv(csvText, file.name);
      setIsLoading(false);

      if (res.error) {
        setError(res.error);
        setResult(null);
      } else {
        setResult(res.data);
        setCurrentPage(1);
      }
    } catch (err: unknown) {
      setIsLoading(false);
      const errorObj = err as { message?: string };
      setError(errorObj?.message || "Failed to read CSV file.");
    }
  };

  const handleRunSample = async (type: "normal" | "attacks" | "mixed" | "unlabelled") => {
    setIsLoading(true);
    setError(null);
    setActiveSample(type);
    setFile(null);

    const res = await analyzeNidsSample(type);
    setIsLoading(false);

    if (res.error) {
      setError(res.error);
      setResult(null);
    } else {
      setResult(res.data);
      setCurrentPage(1);
    }
  };

  // Filtered and searched predictions
  const filteredPredictions = (result?.predictions || []).filter((item: NidsPredictionRecord) => {
    const matchesFilter =
      filterType === "ALL" ||
      (filterType === "ATTACK" && item.prediction === "Attack") ||
      (filterType === "NORMAL" && item.prediction === "Normal");

    const matchesSearch =
      searchQuery === "" ||
      item.proto.toLowerCase().includes(searchQuery.toLowerCase()) ||
      item.service.toLowerCase().includes(searchQuery.toLowerCase()) ||
      item.state.toLowerCase().includes(searchQuery.toLowerCase()) ||
      item.prediction.toLowerCase().includes(searchQuery.toLowerCase()) ||
      String(item.index).includes(searchQuery);

    return matchesFilter && matchesSearch;
  });

  const totalPages = Math.ceil(filteredPredictions.length / itemsPerPage);
  const displayedPredictions = filteredPredictions.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );

  return (
    <div className="max-w-6xl mx-auto space-y-8 pb-16">
      {/* Page Header */}
      <div>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400 text-xs font-semibold uppercase tracking-wider mb-2">
              <Cpu size={14} /> UNSW-NB15 Machine Learning Classifier
            </div>
            <h1 className="text-3xl font-extrabold tracking-tight text-white flex items-center gap-3">
              <Activity className="text-blue-500" />
              Network Intrusion Detection System
            </h1>
            <p className="text-zinc-400 text-sm mt-1 max-w-3xl">
              Inspect network flow traffic for anomalous intrusion patterns using our Random Forest classifier (150 estimators).
              Upload network capture CSVs or test using benchmark UNSW-NB15 flow samples.
            </p>
          </div>

          <div className="flex items-center gap-3 self-start md:self-auto">
            <div className="glass-panel px-4 py-2 rounded-lg flex items-center gap-2 border border-zinc-800">
              <div className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" />
              <div className="text-left">
                <p className="text-[10px] text-zinc-400 font-semibold uppercase tracking-wider">Engine Status</p>
                <p className="text-xs text-zinc-200 font-bold">150 Trees Active</p>
              </div>
            </div>
          </div>
        </div>

        {/* Disclaimer Alert */}
        <div className="mt-4 p-3.5 bg-blue-950/30 border border-blue-800/40 rounded-lg flex items-start gap-3">
          <Info className="text-blue-400 shrink-0 mt-0.5" size={18} />
          <p className="text-xs text-blue-200/90 leading-relaxed">
            <strong className="text-white">ML Advisory Analysis:</strong> This system evaluates tabular network telemetry (UNSW-NB15 feature schema) offline. Predictions indicate probabilistic machine-learned anomaly patterns and do not represent verified real-world attacks or live packet monitoring.
          </p>
        </div>
      </div>

      {/* CSV Upload & Preset Demo Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Upload Box */}
        <div className="lg:col-span-2 glass-panel p-6 rounded-xl border border-zinc-800 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <UploadCloud className="text-blue-400" size={18} />
                Upload Network Traffic CSV
              </h2>
              <span className="text-xs text-zinc-500">Max: 10,000 rows • UTF-8 CSV</span>
            </div>

            {/* Drag & Drop Zone */}
            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className="border-2 border-dashed border-zinc-700 hover:border-blue-500/60 hover:bg-blue-500/5 transition-all rounded-xl p-8 text-center cursor-pointer flex flex-col items-center justify-center group"
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv"
                className="hidden"
                onChange={handleFileChange}
              />
              <div className="p-3 bg-zinc-900 group-hover:bg-blue-500/10 rounded-full border border-zinc-800 group-hover:border-blue-500/30 transition-colors mb-3">
                <FileText className="text-zinc-400 group-hover:text-blue-400 transition-colors" size={28} />
              </div>

              {file ? (
                <div>
                  <p className="text-sm font-semibold text-white">{file.name}</p>
                  <p className="text-xs text-zinc-400 mt-1">{(file.size / 1024).toFixed(1)} KB • Ready for inference</p>
                </div>
              ) : (
                <div>
                  <p className="text-sm font-medium text-zinc-200">
                    Drag and drop your network traffic <span className="text-blue-400 font-semibold">.CSV</span> file here
                  </p>
                  <p className="text-xs text-zinc-500 mt-1">or click to browse from your device</p>
                </div>
              )}
            </div>

            {error && (
              <div className="mt-4 p-3 bg-red-950/40 border border-red-800/60 rounded-lg flex items-center justify-between gap-3 text-red-300 text-xs">
                <div className="flex items-center gap-2">
                  <AlertTriangle size={16} className="text-red-400 shrink-0" />
                  <span>{error}</span>
                </div>
                <button
                  onClick={() => setError(null)}
                  className="text-zinc-400 hover:text-white text-xs underline cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
            )}
          </div>

          <div className="mt-6 flex flex-col sm:flex-row items-center justify-between gap-4 pt-4 border-t border-zinc-800/80">
            <span className="text-xs text-zinc-500">
              Columns auto-mapped to UNSW-NB15 flow schema. Target labels (if present) are excluded from model features.
            </span>
            <button
              onClick={handleAnalyzeUpload}
              disabled={!file || isLoading}
              className="w-full sm:w-auto px-6 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:bg-zinc-800 disabled:text-zinc-600 text-white font-semibold rounded-lg text-sm transition-all flex items-center justify-center gap-2 shadow-lg shadow-blue-600/20 cursor-pointer disabled:cursor-not-allowed"
            >
              {isLoading ? (
                <>
                  <RefreshCw className="animate-spin" size={16} />
                  Running Inference...
                </>
              ) : (
                <>
                  <Activity size={16} />
                  Analyze CSV Traffic
                </>
              )}
            </button>
          </div>
        </div>

        {/* 1-Click Preloaded Samples Card */}
        <div className="glass-panel p-6 rounded-xl border border-zinc-800 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2 mb-2">
              <Database className="text-purple-400" size={18} />
              Quick Test Benchmark
            </h2>
            <p className="text-xs text-zinc-400 leading-relaxed mb-4">
              Don&apos;t have a dataset handy? Run inference on pre-bundled authentic UNSW-NB15 flow test samples:
            </p>

            <div className="space-y-2.5">
              <button
                onClick={() => handleRunSample("mixed")}
                disabled={isLoading}
                className={`w-full text-left p-3 rounded-lg border transition-all flex items-center justify-between cursor-pointer ${
                  activeSample === "mixed"
                    ? "bg-blue-500/10 border-blue-500/40 text-white"
                    : "bg-zinc-900/60 border-zinc-800 hover:border-zinc-700 text-zinc-300"
                }`}
              >
                <div>
                  <div className="text-xs font-bold text-white flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-blue-400" />
                    Balanced Benchmark Sample
                  </div>
                  <div className="text-[11px] text-zinc-500 mt-0.5">20 flows (Normal + Attacks) with ground truth</div>
                </div>
                <span className="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-zinc-800 text-zinc-400">
                  Confusion Matrix
                </span>
              </button>

              <button
                onClick={() => handleRunSample("attacks")}
                disabled={isLoading}
                className={`w-full text-left p-3 rounded-lg border transition-all flex items-center justify-between cursor-pointer ${
                  activeSample === "attacks"
                    ? "bg-red-500/10 border-red-500/40 text-white"
                    : "bg-zinc-900/60 border-zinc-800 hover:border-zinc-700 text-zinc-300"
                }`}
              >
                <div>
                  <div className="text-xs font-bold text-white flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-red-400" />
                    Attack Traffic Sample
                  </div>
                  <div className="text-[11px] text-zinc-500 mt-0.5">10 flows (Exploits, DoS, Fuzzers, Backdoors)</div>
                </div>
                <span className="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-red-950/60 text-red-300 border border-red-900/30">
                  Attacks
                </span>
              </button>

              <button
                onClick={() => handleRunSample("normal")}
                disabled={isLoading}
                className={`w-full text-left p-3 rounded-lg border transition-all flex items-center justify-between cursor-pointer ${
                  activeSample === "normal"
                    ? "bg-emerald-500/10 border-emerald-500/40 text-white"
                    : "bg-zinc-900/60 border-zinc-800 hover:border-zinc-700 text-zinc-300"
                }`}
              >
                <div>
                  <div className="text-xs font-bold text-white flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-emerald-400" />
                    Normal Traffic Sample
                  </div>
                  <div className="text-[11px] text-zinc-500 mt-0.5">10 benign flows (HTTP, DNS, SSL, SSH)</div>
                </div>
                <span className="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-900/30">
                  Clean
                </span>
              </button>

              <button
                onClick={() => handleRunSample("unlabelled")}
                disabled={isLoading}
                className={`w-full text-left p-3 rounded-lg border transition-all flex items-center justify-between cursor-pointer ${
                  activeSample === "unlabelled"
                    ? "bg-purple-500/10 border-purple-500/40 text-white"
                    : "bg-zinc-900/60 border-zinc-800 hover:border-zinc-700 text-zinc-300"
                }`}
              >
                <div>
                  <div className="text-xs font-bold text-white flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-purple-400" />
                    Unlabelled Raw Flows
                  </div>
                  <div className="text-[11px] text-zinc-500 mt-0.5">20 flows with zero ground truth columns</div>
                </div>
                <span className="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-zinc-800 text-zinc-400">
                  Raw
                </span>
              </button>
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-zinc-800/80 text-[11px] text-zinc-500 flex items-center gap-1.5">
            <Layers size={13} />
            <span>Preprocessing: Median & Mode imputation + One-Hot encoding</span>
          </div>
        </div>
      </div>

      {/* Results Section */}
      <AnimatePresence>
        {result && (
          <motion.div
            initial={{ opacity: 0, y: 15 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -15 }}
            transition={{ duration: 0.3 }}
            className="space-y-6"
          >
            {/* Prominent Attack Alert / Clean Banner */}
            {result.attackCount > 0 ? (
              <div className="p-5 bg-red-950/40 border-2 border-red-500/40 rounded-xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 shadow-lg shadow-red-950/30">
                <div className="flex items-start gap-3">
                  <div className="p-2.5 bg-red-500/20 rounded-lg border border-red-500/40 shrink-0">
                    <AlertTriangle className="text-red-400" size={24} />
                  </div>
                  <div>
                    <h3 className="text-base font-black text-red-200 uppercase tracking-wide">
                      Warning: Network Intrusions Detected
                    </h3>
                    <p className="text-xs text-red-300/80 mt-1 leading-relaxed">
                      The ML classifier identified <strong className="text-white">{result.attackCount} anomalous intrusion flows</strong> ({result.attackPercentage}% of analyzed traffic) matching known attack signatures.
                    </p>
                  </div>
                </div>
                <div className="px-3.5 py-1.5 rounded-lg bg-red-500/20 border border-red-500/40 text-red-300 font-extrabold text-xs whitespace-nowrap self-end md:self-auto">
                  HIGH THREAT RATIO: {result.attackPercentage}%
                </div>
              </div>
            ) : (
              <div className="p-5 bg-emerald-950/30 border-2 border-emerald-500/30 rounded-xl flex items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-emerald-500/20 rounded-lg border border-emerald-500/40">
                    <CheckCircle className="text-emerald-400" size={22} />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-emerald-200">Traffic Posture: All Flows Clean</h3>
                    <p className="text-xs text-emerald-300/70 mt-0.5">
                      Zero attack patterns detected across all {result.totalRecords} inspected flow records.
                    </p>
                  </div>
                </div>
                <div className="px-3 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-bold text-xs">
                  0% Intrusion Rate
                </div>
              </div>
            )}

            {/* 4 Key Summary Metric Cards */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="glass-panel p-5 rounded-xl border border-zinc-800">
                <p className="text-xs text-zinc-400 font-semibold uppercase tracking-wider">Total Records</p>
                <p className="text-3xl font-black text-white mt-2">{result.totalRecords.toLocaleString()}</p>
                <p className="text-[11px] text-zinc-500 mt-1">Flows evaluated</p>
              </div>

              <div className="glass-panel p-5 rounded-xl border border-zinc-800">
                <p className="text-xs text-zinc-400 font-semibold uppercase tracking-wider">Normal Traffic</p>
                <p className="text-3xl font-black text-emerald-400 mt-2">{result.normalCount.toLocaleString()}</p>
                <p className="text-[11px] text-zinc-500 mt-1">
                  {((result.normalCount / result.totalRecords) * 100).toFixed(1)}% of total
                </p>
              </div>

              <div className="glass-panel p-5 rounded-xl border border-zinc-800">
                <p className="text-xs text-zinc-400 font-semibold uppercase tracking-wider">Detected Attacks</p>
                <p className="text-3xl font-black text-red-400 mt-2">{result.attackCount.toLocaleString()}</p>
                <p className="text-[11px] text-zinc-500 mt-1">Anomalous flows</p>
              </div>

              <div className="glass-panel p-5 rounded-xl border border-zinc-800">
                <p className="text-xs text-zinc-400 font-semibold uppercase tracking-wider">Attack Ratio</p>
                <p className={`text-3xl font-black mt-2 ${result.attackPercentage > 30 ? "text-red-400" : "text-emerald-400"}`}>
                  {result.attackPercentage}%
                </p>
                <p className="text-[11px] text-zinc-500 mt-1">Intrusion percentage</p>
              </div>
            </div>

            {/* Conditional Confusion Matrix (ONLY when ground truth labels exist) */}
            {result.hasActualLabels && result.confusionMatrix && (
              <div className="glass-panel p-6 rounded-xl border border-zinc-800 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <h3 className="text-base font-bold text-white flex items-center gap-2">
                      <Layers className="text-blue-400" size={18} />
                      Validation Confusion Matrix & Metrics
                    </h3>
                    <p className="text-xs text-zinc-400 mt-0.5">
                      Ground truth labels were present in the uploaded dataset. Comparing ML predictions against actual classes:
                    </p>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <span className="px-2.5 py-1 rounded bg-blue-500/10 border border-blue-500/20 text-blue-400 font-bold">
                      Accuracy: {(result.confusionMatrix.accuracy * 100).toFixed(1)}%
                    </span>
                    <span className="px-2.5 py-1 rounded bg-purple-500/10 border border-purple-500/20 text-purple-400 font-bold">
                      F1-Score: {(result.confusionMatrix.f1Score * 100).toFixed(1)}%
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2">
                  {/* 2x2 Matrix */}
                  <div className="bg-zinc-900/60 p-4 rounded-xl border border-zinc-800">
                    <p className="text-xs font-semibold text-zinc-400 mb-3 text-center uppercase tracking-wider">
                      Confusion Matrix (2 × 2)
                    </p>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="bg-emerald-950/30 border border-emerald-500/30 p-3.5 rounded-lg text-center">
                        <span className="text-[11px] text-emerald-400 uppercase font-bold block">True Negative (TN)</span>
                        <span className="text-2xl font-black text-emerald-300 mt-1 block">
                          {result.confusionMatrix.trueNegative}
                        </span>
                        <span className="text-[10px] text-zinc-400 block mt-0.5">Correct Normal</span>
                      </div>

                      <div className="bg-yellow-950/30 border border-yellow-500/30 p-3.5 rounded-lg text-center">
                        <span className="text-[11px] text-yellow-400 uppercase font-bold block">False Positive (FP)</span>
                        <span className="text-2xl font-black text-yellow-300 mt-1 block">
                          {result.confusionMatrix.falsePositive}
                        </span>
                        <span className="text-[10px] text-zinc-400 block mt-0.5">Normal flagged as Attack</span>
                      </div>

                      <div className="bg-rose-950/30 border border-rose-500/30 p-3.5 rounded-lg text-center">
                        <span className="text-[11px] text-rose-400 uppercase font-bold block">False Negative (FN)</span>
                        <span className="text-2xl font-black text-rose-300 mt-1 block">
                          {result.confusionMatrix.falseNegative}
                        </span>
                        <span className="text-[10px] text-zinc-400 block mt-0.5">Attack missed as Normal</span>
                      </div>

                      <div className="bg-blue-950/30 border border-blue-500/30 p-3.5 rounded-lg text-center">
                        <span className="text-[11px] text-blue-400 uppercase font-bold block">True Positive (TP)</span>
                        <span className="text-2xl font-black text-blue-300 mt-1 block">
                          {result.confusionMatrix.truePositive}
                        </span>
                        <span className="text-[10px] text-zinc-400 block mt-0.5">Correct Attack Detected</span>
                      </div>
                    </div>
                  </div>

                  {/* Benchmark Breakdown */}
                  <div className="bg-zinc-900/60 p-4 rounded-xl border border-zinc-800 flex flex-col justify-between">
                    <p className="text-xs font-semibold text-zinc-400 mb-3 uppercase tracking-wider">
                      Statistical Evaluation
                    </p>
                    <div className="space-y-3">
                      <div>
                        <div className="flex justify-between text-xs font-medium mb-1">
                          <span className="text-zinc-300">Precision (Attack Reliability)</span>
                          <span className="text-white font-bold">{(result.confusionMatrix.precision * 100).toFixed(1)}%</span>
                        </div>
                        <div className="w-full h-2 bg-zinc-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-blue-500 rounded-full"
                            style={{ width: `${result.confusionMatrix.precision * 100}%` }}
                          />
                        </div>
                      </div>

                      <div>
                        <div className="flex justify-between text-xs font-medium mb-1">
                          <span className="text-zinc-300">Recall / Sensitivity (Attack Detection Rate)</span>
                          <span className="text-white font-bold">{(result.confusionMatrix.recall * 100).toFixed(1)}%</span>
                        </div>
                        <div className="w-full h-2 bg-zinc-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-emerald-500 rounded-full"
                            style={{ width: `${result.confusionMatrix.recall * 100}%` }}
                          />
                        </div>
                      </div>

                      <div>
                        <div className="flex justify-between text-xs font-medium mb-1">
                          <span className="text-zinc-300">F1 Harmonic Mean</span>
                          <span className="text-white font-bold">{(result.confusionMatrix.f1Score * 100).toFixed(1)}%</span>
                        </div>
                        <div className="w-full h-2 bg-zinc-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-purple-500 rounded-full"
                            style={{ width: `${result.confusionMatrix.f1Score * 100}%` }}
                          />
                        </div>
                      </div>
                    </div>

                    <p className="text-[11px] text-zinc-500 mt-2">
                      Zero data leakage: actual labels are isolated prior to inference and never input into the model.
                    </p>
                  </div>
                </div>
              </div>
            )}

            {/* Predictions Table Card */}
            <div className="glass-panel p-6 rounded-xl border border-zinc-800 space-y-4">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div>
                  <h3 className="text-base font-bold text-white flex items-center gap-2">
                    <FileText className="text-blue-400" size={18} />
                    Flow Prediction Records
                  </h3>
                  <p className="text-xs text-zinc-400 mt-0.5">
                    Showing {displayedPredictions.length} of {filteredPredictions.length} records ({result.totalRecords} total in batch)
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  {/* Search box */}
                  <div className="relative">
                    <Search className="absolute left-2.5 top-2.5 text-zinc-500" size={14} />
                    <input
                      type="text"
                      placeholder="Search protocol, state..."
                      value={searchQuery}
                      onChange={(e) => {
                        setSearchQuery(e.target.value);
                        setCurrentPage(1);
                      }}
                      className="pl-8 pr-3 py-1.5 bg-zinc-900 border border-zinc-800 rounded-lg text-xs text-white placeholder-zinc-500 focus:outline-none focus:border-blue-500 w-44"
                    />
                  </div>

                  {/* Filter Pills */}
                  <div className="flex items-center gap-1 bg-zinc-900 p-1 rounded-lg border border-zinc-800 text-xs">
                    {(["ALL", "ATTACK", "NORMAL"] as const).map((mode) => (
                      <button
                        key={mode}
                        onClick={() => {
                          setFilterType(mode);
                          setCurrentPage(1);
                        }}
                        className={`px-2.5 py-1 rounded font-medium transition-colors cursor-pointer ${
                          filterType === mode
                            ? "bg-blue-600 text-white font-bold"
                            : "text-zinc-400 hover:text-white"
                        }`}
                      >
                        {mode === "ALL" ? "All" : mode === "ATTACK" ? "Attacks" : "Normal"}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Table */}
              <div className="overflow-x-auto rounded-lg border border-zinc-800">
                <table className="w-full text-left text-xs">
                  <thead className="bg-zinc-900/90 text-zinc-400 font-semibold border-b border-zinc-800">
                    <tr>
                      <th className="py-3 px-3">#</th>
                      <th className="py-3 px-3">Proto</th>
                      <th className="py-3 px-3">Service</th>
                      <th className="py-3 px-3">State</th>
                      <th className="py-3 px-3">Duration (s)</th>
                      <th className="py-3 px-3">Bytes (Src / Dst)</th>
                      <th className="py-3 px-3">ML Prediction</th>
                      <th className="py-3 px-3">Confidence</th>
                      {result.hasActualLabels && <th className="py-3 px-3">Actual / Match</th>}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60 font-mono text-zinc-300">
                    {displayedPredictions.length === 0 ? (
                      <tr>
                        <td colSpan={result.hasActualLabels ? 9 : 8} className="py-8 text-center text-zinc-500 font-sans">
                          No flow records match the current search and filter.
                        </td>
                      </tr>
                    ) : (
                      displayedPredictions.map((row) => (
                        <tr key={row.index} className="hover:bg-zinc-800/40 transition-colors">
                          <td className="py-2.5 px-3 text-zinc-500">{row.index}</td>
                          <td className="py-2.5 px-3 font-semibold text-zinc-200 uppercase">{row.proto}</td>
                          <td className="py-2.5 px-3 text-zinc-400">{row.service}</td>
                          <td className="py-2.5 px-3 text-zinc-400">{row.state}</td>
                          <td className="py-2.5 px-3 text-zinc-400">{row.dur.toFixed(4)}</td>
                          <td className="py-2.5 px-3 text-zinc-400">
                            {row.sbytes.toLocaleString()} / {row.dbytes.toLocaleString()}
                          </td>
                          <td className="py-2.5 px-3">
                            {row.prediction === "Attack" ? (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-500/10 border border-red-500/30 text-red-400 font-bold text-[11px]">
                                <ShieldAlert size={12} /> Attack
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-bold text-[11px]">
                                <ShieldCheck size={12} /> Normal
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-3 font-bold text-zinc-200">
                            {row.confidence}%
                          </td>
                          {result.hasActualLabels && (
                            <td className="py-2.5 px-3 font-sans">
                              {row.isCorrect ? (
                                <span className="text-emerald-400 font-medium text-[11px] flex items-center gap-1">
                                  <CheckCircle size={12} /> {row.actualLabel}
                                </span>
                              ) : (
                                <span className="text-red-400 font-medium text-[11px] flex items-center gap-1">
                                  <AlertTriangle size={12} /> Miss ({row.actualLabel})
                                </span>
                              )}
                            </td>
                          )}
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {/* Pagination */}
              {totalPages > 1 && (
                <div className="flex items-center justify-between pt-2 text-xs text-zinc-400">
                  <span>
                    Page {currentPage} of {totalPages}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                      disabled={currentPage === 1}
                      className="px-2.5 py-1 rounded bg-zinc-900 border border-zinc-800 disabled:opacity-40 hover:bg-zinc-800 transition-colors cursor-pointer disabled:cursor-not-allowed"
                    >
                      <ChevronLeft size={14} />
                    </button>
                    <button
                      onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                      disabled={currentPage === totalPages}
                      className="px-2.5 py-1 rounded bg-zinc-900 border border-zinc-800 disabled:opacity-40 hover:bg-zinc-800 transition-colors cursor-pointer disabled:cursor-not-allowed"
                    >
                      <ChevronRight size={14} />
                    </button>
                  </div>
                </div>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

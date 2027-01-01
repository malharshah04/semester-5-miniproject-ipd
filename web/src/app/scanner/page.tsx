"use client";

import { useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Search,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  HelpCircle,
  Activity,
  Cpu,
  Lock,
  Globe,
  RefreshCw,
  ChevronDown,
  ChevronUp,
  Info,
  ArrowRight,
  Sliders,
} from "lucide-react";
import clsx from "clsx";
import Link from "next/link";
import { analyzeUrl, isResultVerifiedClean, getPolicyBadge, UrlAnalysisResult } from "@/api/client";

type ScannerTab = "url" | "darkweb";

export default function ScannerPage() {
  const [activeTab, setActiveTab] = useState<ScannerTab>("url");

  // URL Scanner State
  const [urlInput, setUrlInput] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [scanResult, setScanResult] = useState<UrlAnalysisResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [showRawFeatures, setShowRawFeatures] = useState(false);

  // Dark Web Scanner State
  const [darkWebInput, setDarkWebInput] = useState("");
  const [isDarkWebChecking, setIsDarkWebChecking] = useState(false);
  const [darkWebCheckResult, setDarkWebCheckResult] = useState<{ checked: boolean; identifier: string } | null>(null);

  // Quick preset test samples
  const samplePresets = [
    { label: "Legitimate Docs", url: "https://docs.python.org/3/library/unittest.html" },
    { label: "Known Threat", url: "https://evil.com/login" },
    { label: "High-Risk IP", url: "http://185.220.101.45/bin/payload.exe?auth=login" },
    { label: "Internal Router", url: "http://192.168.1.1/admin" },
  ];

  const handleScan = async (targetUrl?: string) => {
    const raw = targetUrl ?? urlInput;
    const url = raw.trim();
    if (!url) return;

    if (targetUrl) {
      setUrlInput(targetUrl);
    }

    // Reset previous scan result immediately to prevent displaying stale data during or after a failed scan
    setScanResult(null);
    setIsScanning(true);
    setScanError(null);

    const { data, error } = await analyzeUrl(url);
    setIsScanning(false);

    if (error) {
      setScanError(error);
      setScanResult(null);
    } else {
      setScanResult(data);
      setScanError(null);
    }
  };

  const handleDarkWebCheck = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const query = darkWebInput.trim();
    if (!query) return;

    setIsDarkWebChecking(true);
    setDarkWebCheckResult(null);

    setTimeout(() => {
      setIsDarkWebChecking(false);
      setDarkWebCheckResult({ checked: true, identifier: query });
    }, 800);
  };

  // Helper to determine styling based on security verdict
  const getVerdictPresentation = (result: UrlAnalysisResult) => {
    const verdict = result.verdict;

    if (verdict === "MALICIOUS") {
      return {
        badge: "MALICIOUS",
        badgeColor: "bg-red-500/20 text-red-400 border-red-500/40",
        cardBorder: "border-red-500/30",
        glow: "shadow-[0_0_30px_rgba(239,68,68,0.15)]",
        title: "Malicious Threat Confirmed",
        description:
          result.reason || "Destination matched known malicious threat databases or signature indicators.",
        icon: ShieldAlert,
        iconColor: "text-red-500",
      };
    }

    if (verdict === "SUSPICIOUS") {
      return {
        badge: "SUSPICIOUS",
        badgeColor: "bg-yellow-500/20 text-yellow-400 border-yellow-500/40",
        cardBorder: "border-yellow-500/30",
        glow: "shadow-[0_0_30px_rgba(234,179,8,0.15)]",
        title: "Suspicious Indicators Flagged",
        description:
          result.reason || "Structural heuristic anomalies or suspicious indicators were detected.",
        icon: AlertTriangle,
        iconColor: "text-yellow-500",
      };
    }

    // Strict Defense-in-depth: Verified clean ONLY when live threat provider confirms NO_MATCH and isSafe is true.
    // Provider timeout, disabled provider, private network, or advisory ML predictions alone NEVER qualify.
    if (isResultVerifiedClean(result)) {
      return {
        badge: "VERIFIED CLEAN",
        badgeColor: "bg-green-500/20 text-green-400 border-green-500/40",
        cardBorder: "border-green-500/30",
        glow: "shadow-[0_0_30px_rgba(34,197,94,0.15)]",
        title: "Verified Clean Destination",
        description:
          "Confirmed zero threat matches across Google Safe Browsing and heuristic security feeds.",
        icon: ShieldCheck,
        iconColor: "text-green-500",
      };
    }

    if (verdict === "INVALID") {
      return {
        badge: "INVALID URL",
        badgeColor: "bg-red-500/20 text-red-400 border-red-500/40",
        cardBorder: "border-red-500/30",
        glow: "",
        title: "Invalid or Malformed URL",
        description: result.reason || "The submitted URL could not be parsed as a standard HTTP/HTTPS address.",
        icon: XCircle,
        iconColor: "text-red-400",
      };
    }

    // Default to INCONCLUSIVE (Unverified Destination)
    return {
      badge: "UNVERIFIED DESTINATION",
      badgeColor: "bg-zinc-800 text-zinc-300 border-zinc-700",
      cardBorder: "border-zinc-700",
      glow: "",
      title: "Unverified / Inconclusive",
      description:
        result.reason ||
        "No live threat intelligence flags were found, but this destination has not been certified safe by live external providers.",
      icon: HelpCircle,
      iconColor: "text-zinc-400",
    };
  };

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="max-w-5xl mx-auto space-y-8">
      {/* Page Header */}
      <div>
        <h1 className="text-3xl font-bold text-white mb-2 flex items-center gap-3">
          <Globe className="text-blue-500 w-8 h-8" />
          Threat Intelligence & URL Scanner
        </h1>
        <p className="text-zinc-400">
          Multi-layered threat analysis combining live threat intelligence feeds, rule heuristics, and an
          in-process Random Forest decision classifier.
        </p>
      </div>

      {/* Tab Switcher */}
      <div className="flex border-b border-zinc-800 gap-2">
        <button
          onClick={() => setActiveTab("url")}
          className={clsx(
            "flex items-center gap-2 px-5 py-3 text-sm font-semibold border-b-2 transition-colors cursor-pointer",
            activeTab === "url"
              ? "border-blue-500 text-white"
              : "border-transparent text-zinc-400 hover:text-white"
          )}
        >
          <Search size={16} />
          URL Threat Scanner
        </button>
        <button
          onClick={() => setActiveTab("darkweb")}
          className={clsx(
            "flex items-center gap-2 px-5 py-3 text-sm font-semibold border-b-2 transition-colors cursor-pointer",
            activeTab === "darkweb"
              ? "border-blue-500 text-white"
              : "border-transparent text-zinc-400 hover:text-white"
          )}
        >
          <Lock size={16} />
          Dark Web Breach Check <span className="text-[10px] px-1.5 py-0.5 rounded bg-zinc-800 text-zinc-400 font-normal">Demo</span>
        </button>
      </div>

      {/* TAB 1: URL THREAT SCANNER */}
      {activeTab === "url" && (
        <div className="space-y-8">
          {/* Input & Search Box */}
          <div className="glass-panel p-6 rounded-xl border border-zinc-800">
            <h2 className="text-lg font-bold text-white mb-2 flex items-center gap-2">
              <Search className="w-5 h-5 text-blue-500" />
              Analyze Destination URL
            </h2>
            <p className="text-xs text-zinc-400 mb-4">
              Enter any fully-qualified or bare URL to evaluate for phishing, malicious redirection, and
              domain structural risks.
            </p>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleScan();
              }}
              className="flex flex-col sm:flex-row gap-3"
            >
              <div className="relative flex-1">
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/login or bare domain..."
                  className="w-full bg-zinc-900 border border-zinc-700 text-white px-4 py-3 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono text-sm"
                />
                {urlInput && (
                  <button
                    type="button"
                    onClick={() => setUrlInput("")}
                    className="absolute right-3 top-3 text-zinc-500 hover:text-white"
                  >
                    &times;
                  </button>
                )}
              </div>
              <button
                type="submit"
                disabled={isScanning || !urlInput.trim()}
                className="bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white px-6 py-3 rounded-lg font-medium transition-colors flex items-center justify-center gap-2 whitespace-nowrap cursor-pointer"
              >
                {isScanning ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    Scanning...
                  </>
                ) : (
                  <>
                    Scan Destination
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </form>

            {/* Quick Test Presets */}
            <div className="flex flex-wrap items-center gap-2 mt-4 pt-3 border-t border-zinc-800/80">
              <span className="text-xs text-zinc-500 font-medium">Quick presets:</span>
              {samplePresets.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => handleScan(preset.url)}
                  disabled={isScanning}
                  className="text-xs bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-white px-2.5 py-1 rounded border border-zinc-800 transition-colors cursor-pointer"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          {/* Error Message */}
          {scanError && (
            <motion.div
              initial={{ opacity: 0, y: -10 }}
              animate={{ opacity: 1, y: 0 }}
              className="p-4 rounded-xl border border-red-500/30 bg-red-500/10 text-red-400 text-sm flex items-start gap-3"
            >
              <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5 text-red-400" />
              <div>
                <p className="font-semibold text-white">Scan Request Error</p>
                <p className="mt-1 text-xs text-red-300">{scanError}</p>
              </div>
            </motion.div>
          )}

          {/* Loading Skeleton */}
          {isScanning && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="glass-panel p-8 rounded-xl border border-blue-500/30 text-center space-y-4 animate-pulse"
            >
              <div className="inline-flex p-3 bg-blue-500/10 rounded-full ring-1 ring-blue-500/30">
                <RefreshCw className="w-6 h-6 text-blue-400 animate-spin" />
              </div>
              <h3 className="text-lg font-bold text-white">Evaluating Destination Security</h3>
              <div className="max-w-md mx-auto text-xs text-zinc-400 space-y-1">
                <p>&bull; Extracting 18 lexical and statistical URL features</p>
                <p>&bull; Evaluating 40 decision tree estimators in local Random Forest</p>
                <p>&bull; Cross-referencing threat intelligence feeds & heuristic database</p>
              </div>
            </motion.div>
          )}

          {/* SCAN RESULTS DISPLAY */}
          <AnimatePresence>
            {scanResult && !isScanning && (
              <motion.div
                initial={{ opacity: 0, y: 15 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="space-y-6"
              >
                {/* 1. OVERALL SECURITY POSTURE BANNER */}
                {(() => {
                  const pres = getVerdictPresentation(scanResult);
                  const VerdictIcon = pres.icon;
                  const policy = getPolicyBadge(scanResult);

                  return (
                    <div
                      className={clsx(
                        "glass-panel p-6 rounded-xl border",
                        pres.cardBorder,
                        pres.glow
                      )}
                    >
                      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-zinc-800">
                        <div className="flex items-start gap-4">
                          <div className={clsx("p-3 rounded-xl bg-zinc-900 border border-zinc-800", pres.iconColor)}>
                            <VerdictIcon className="w-8 h-8" />
                          </div>
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={clsx(
                                  "text-xs px-2.5 py-0.5 rounded-full border font-bold uppercase tracking-wider",
                                  pres.badgeColor
                                )}
                              >
                                {pres.badge}
                              </span>
                              <span
                                className={clsx(
                                  "text-xs px-2.5 py-0.5 rounded-full font-bold uppercase",
                                  policy.colorClass
                                )}
                              >
                                {policy.label}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-2 mt-1">
                              <p className="text-xs text-zinc-400 break-all font-mono">
                                {scanResult.url}
                              </p>
                              {urlInput.trim() &&
                                scanResult.url.replace(/^https?:\/\//, "").replace(/\/$/, "") !==
                                  urlInput.trim().replace(/^https?:\/\//, "").replace(/\/$/, "") && (
                                  <span className="text-[10px] text-amber-300 bg-amber-500/10 border border-amber-500/20 px-2 py-0.5 rounded">
                                    Displaying prior scan &bull; Click &quot;Scan Destination&quot; to update
                                  </span>
                                )}
                            </div>
                          </div>
                        </div>

                        {/* Cyber Risk Score Badge */}
                        <div className="flex items-center gap-4 bg-zinc-900/80 px-4 py-3 rounded-lg border border-zinc-800 self-start md:self-auto">
                          <div>
                            <p className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold">
                              Cyber Risk Score
                            </p>
                            <p
                              className={clsx(
                                "text-2xl font-black",
                                scanResult.riskScore >= 70
                                  ? "text-red-400"
                                  : scanResult.riskScore >= 40
                                  ? "text-yellow-400"
                                  : "text-green-400"
                              )}
                            >
                              {scanResult.riskScore}
                              <span className="text-xs text-zinc-500 font-normal"> / 100</span>
                            </p>
                          </div>
                          <div
                            className={clsx(
                              "w-3 h-10 rounded-full overflow-hidden bg-zinc-800 flex flex-col justify-end"
                            )}
                          >
                            <div
                              className={clsx(
                                "w-full transition-all duration-500",
                                scanResult.riskScore >= 70
                                  ? "bg-red-500"
                                  : scanResult.riskScore >= 40
                                  ? "bg-yellow-500"
                                  : "bg-green-500"
                              )}
                              style={{ height: `${scanResult.riskScore}%` }}
                            />
                          </div>
                        </div>
                      </div>

                      {/* Explicit Security Invariant Explanation */}
                      <div className="mt-4 text-xs text-zinc-300 leading-relaxed bg-zinc-900/60 p-3.5 rounded-lg border border-zinc-800/80">
                        <p>{pres.description}</p>
                        {scanResult.verdict === "INCONCLUSIVE" && (
                          <div className="mt-2 pt-2 border-t border-zinc-800 text-amber-300/90 flex items-start gap-1.5">
                            <Info className="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-400" />
                            <span>
                              <strong>Safety Notice:</strong> This URL is currently unverified. Even though the
                              advisory ML model may indicate benign structural traits, a low ML score alone does
                              <strong> not</strong> certify that an unverified URL is safe.
                            </span>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })()}

                {/* 2. SPLIT ANALYTICAL PANELS */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* LEFT PANEL: VERIFIED THREAT INTELLIGENCE & HEURISTICS */}
                  <div className="glass-panel p-6 rounded-xl border border-zinc-800 flex flex-col justify-between">
                    <div>
                      <div className="flex items-center justify-between pb-3 border-b border-zinc-800">
                        <div className="flex items-center gap-2">
                          <ShieldCheck className="w-5 h-5 text-blue-400" />
                          <h4 className="font-bold text-white text-sm">Verified Threat Intelligence</h4>
                        </div>
                        <span className="text-[11px] px-2 py-0.5 rounded bg-zinc-900 text-zinc-400 border border-zinc-800">
                          Provider: {scanResult.providerStatus}
                        </span>
                      </div>

                      <div className="mt-4 space-y-3">
                        <div className="flex justify-between items-center text-xs">
                          <span className="text-zinc-400">External Provider Lookup:</span>
                          <span
                            className={clsx(
                              "font-medium",
                              scanResult.providerQueried ? "text-green-400" : "text-zinc-500"
                            )}
                          >
                            {scanResult.providerQueried ? "Active (Queried)" : "Skipped / Offline"}
                          </span>
                        </div>
                        <div className="flex justify-between items-center text-xs">
                          <span className="text-zinc-400">Provider Match Status:</span>
                          <span className="font-mono text-zinc-300">{scanResult.providerStatus}</span>
                        </div>
                        <div className="flex justify-between items-center text-xs">
                          <span className="text-zinc-400">Heuristic Signatures Matched:</span>
                          <span className="font-bold text-white">{scanResult.threats.length}</span>
                        </div>

                        {/* Threats List */}
                        <div className="pt-2">
                          <p className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider mb-2">
                            Detected Threat Indicators
                          </p>
                          {scanResult.threats.length > 0 ? (
                            <div className="space-y-2">
                              {scanResult.threats.map((threat, idx) => (
                                <div
                                  key={idx}
                                  className="p-2.5 rounded bg-zinc-900 border border-red-500/20 text-xs"
                                >
                                  <div className="flex items-center justify-between text-red-400 font-semibold mb-0.5">
                                    <span>{threat.threatType}</span>
                                    <span className="text-[10px] text-zinc-500">{threat.source}</span>
                                  </div>
                                  <p className="text-zinc-300 text-[11px]">{threat.description}</p>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="p-3 rounded bg-zinc-900/50 border border-zinc-800/80 text-xs text-zinc-400 flex items-center gap-2">
                              <CheckCircle2 className="w-4 h-4 text-green-500" />
                              <span>Zero confirmed threat signatures detected in database.</span>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="mt-6 pt-3 border-t border-zinc-800/80 text-[11px] text-zinc-500">
                      Rule-based and signature checks provide verified security boundaries; they strictly
                      override advisory predictions.
                    </div>
                  </div>

                  {/* RIGHT PANEL: MACHINE LEARNING DECISION FOREST (ADVISORY) */}
                  <div className="glass-panel p-6 rounded-xl border border-purple-500/30 bg-purple-950/10 flex flex-col justify-between">
                    <div>
                      <div className="flex items-center justify-between pb-3 border-b border-purple-500/20">
                        <div className="flex items-center gap-2">
                          <Cpu className="w-5 h-5 text-purple-400" />
                          <h4 className="font-bold text-white text-sm">
                            Machine Learning Classifier{" "}
                            <span className="text-[10px] font-normal text-purple-300 ml-1">
                              (Advisory Only)
                            </span>
                          </h4>
                        </div>
                        {scanResult.mlPrediction?.available && (
                          <span
                            className={clsx(
                              "text-xs px-2.5 py-0.5 rounded-full font-bold border",
                              scanResult.mlPrediction.predictedClass === "MALICIOUS"
                                ? "bg-red-500/20 text-red-400 border-red-500/30"
                                : "bg-purple-500/20 text-purple-300 border-purple-500/30"
                            )}
                          >
                            {scanResult.mlPrediction.predictedClass}
                          </span>
                        )}
                      </div>

                      {scanResult.mlPrediction?.available ? (
                        <div className="mt-4 space-y-4">
                          {/* Raw Decision Forest Score Meter */}
                          <div>
                            <div className="flex justify-between items-center text-xs mb-1">
                              <span className="text-zinc-300 font-medium">
                                Mean Decision Tree Vote (Advisory Score)
                              </span>
                              <span className="font-mono text-purple-300 font-bold">
                                {scanResult.mlPrediction.rawScore.toFixed(4)} (
                                {(scanResult.mlPrediction.rawScore * 100).toFixed(1)}%)
                              </span>
                            </div>

                            {/* Gauge bar with 0.50 threshold pin */}
                            <div className="relative w-full h-3 bg-zinc-900 rounded-full overflow-hidden border border-zinc-800">
                              <div
                                className={clsx(
                                  "h-full transition-all duration-500",
                                  scanResult.mlPrediction.rawScore >= 0.50
                                    ? "bg-gradient-to-r from-purple-500 to-red-500"
                                    : "bg-gradient-to-r from-blue-500 to-purple-500"
                                )}
                                style={{
                                  width: `${Math.min(
                                    100,
                                    Math.max(2, scanResult.mlPrediction.rawScore * 100)
                                  )}%`,
                                }}
                              />
                              {/* 0.50 Decision Threshold marker line */}
                              <div
                                className="absolute top-0 bottom-0 w-0.5 bg-white/80 z-10"
                                style={{ left: "50%" }}
                                title="Decision Threshold: 0.50"
                              />
                            </div>
                            <div className="flex justify-between text-[10px] text-zinc-500 mt-1 font-mono">
                              <span>0.0 (Benign)</span>
                              <span className="text-purple-300 font-semibold">&bull; Threshold: 0.50</span>
                              <span>1.0 (Malicious)</span>
                            </div>
                          </div>

                          {/* Advisory Disclaimer Notice */}
                          <div className="p-3 bg-purple-900/20 rounded-lg border border-purple-500/20 text-[11px] text-purple-200/90 leading-relaxed">
                            <p>
                              <strong>Advisory Prediction:</strong> Random Forest vote (40 estimators) evaluated
                              on 18 extracted URL features. Not a verified threat certificate or calibrated
                              probability.
                            </p>
                          </div>

                          {/* Global Model Feature Weights (Training Priorities) */}
                          <div className="pt-2">
                            <div className="flex items-center justify-between mb-2">
                              <p className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider flex items-center gap-1">
                                <Sliders className="w-3.5 h-3.5 text-purple-400" />
                                Global Model Feature Weights (Training Priorities)
                              </p>
                              <span className="text-[10px] text-zinc-500">MDI Importance</span>
                            </div>

                            <div className="space-y-2">
                              {scanResult.mlPrediction.modelFeatureImportances.map((item, idx) => (
                                <div key={idx} className="bg-zinc-900/60 p-2 rounded border border-zinc-800">
                                  <div className="flex justify-between items-center text-xs mb-1">
                                    <span className="font-mono text-zinc-300 font-medium text-[11px]">
                                      {item.feature}
                                    </span>
                                    <div className="flex items-center gap-2">
                                      <span className="text-zinc-500 text-[10px]">
                                        URL Value:{" "}
                                        <span className="text-white font-mono">{item.value}</span>
                                      </span>
                                      <span className="font-mono text-purple-400 text-xs font-bold">
                                        {(item.globalImportance * 100).toFixed(1)}%
                                      </span>
                                    </div>
                                  </div>
                                  <div className="w-full h-1 bg-zinc-800 rounded-full overflow-hidden">
                                    <div
                                      className="h-full bg-purple-500 rounded-full"
                                      style={{ width: `${item.globalImportance * 100 * 3}%` }}
                                    />
                                  </div>
                                </div>
                              ))}
                            </div>

                            <p className="text-[10px] text-zinc-500 mt-2 italic">
                              *Note: These weights reflect global significance across all training trees, NOT
                              causal reasons for this specific URL&apos;s prediction.
                            </p>
                          </div>
                        </div>
                      ) : (
                        <div className="mt-6 p-4 rounded-lg bg-zinc-900/50 border border-zinc-800 text-xs text-zinc-400">
                          <p className="font-medium text-white mb-1">ML Model Offline</p>
                          <p>
                            Decision forest model artifact was not loaded on the backend. Analysis completed
                            using rule-based signatures only.
                          </p>
                        </div>
                      )}
                    </div>

                    <div className="mt-4 pt-3 border-t border-purple-500/20 text-[11px] text-zinc-500 flex justify-between items-center">
                      <span>scikit-learn Random Forest Model v1.0.0</span>
                      {scanResult.mlPrediction?.available && (
                        <button
                          type="button"
                          onClick={() => setShowRawFeatures(!showRawFeatures)}
                          className="text-purple-400 hover:text-purple-300 flex items-center gap-1 font-medium cursor-pointer"
                        >
                          {showRawFeatures ? (
                            <>
                              Hide Extracted Features <ChevronUp size={14} />
                            </>
                          ) : (
                            <>
                              Inspect 18 Raw Features <ChevronDown size={14} />
                            </>
                          )}
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                {/* 3. COLLAPSIBLE RAW FEATURES INSPECTOR */}
                {showRawFeatures && scanResult.mlPrediction?.features && (
                  <motion.div
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                    className="glass-panel p-6 rounded-xl border border-zinc-800 overflow-hidden"
                  >
                    <div className="flex items-center justify-between mb-4">
                      <h4 className="font-bold text-white text-sm flex items-center gap-2">
                        <Activity className="w-4 h-4 text-purple-400" />
                        Extracted Lexical & Statistical URL Features (Raw Vector)
                      </h4>
                      <span className="text-xs text-zinc-500 font-mono">18 Features Extracted</span>
                    </div>

                    <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3">
                      {Object.entries(scanResult.mlPrediction.features).map(([feat, val]) => (
                        <div
                          key={feat}
                          className="p-2.5 rounded bg-zinc-900 border border-zinc-800 text-center"
                        >
                          <p className="text-[10px] text-zinc-500 font-mono truncate" title={feat}>
                            {feat}
                          </p>
                          <p className="text-sm font-bold text-white mt-1 font-mono">{val}</p>
                        </div>
                      ))}
                    </div>
                  </motion.div>
                )}
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      )}

      {/* TAB 2: DARK WEB SCANNER (DEMO / MOCKUP) */}
      {activeTab === "darkweb" && (
        <div className="space-y-8">
          <div className="glass-panel p-8 rounded-xl border border-zinc-800 text-center">
            <div className="inline-flex p-4 bg-zinc-900 rounded-full mb-3 ring-1 ring-zinc-800">
              <Search className="w-8 h-8 text-blue-500" />
            </div>
            <div>
              <span className="text-[11px] font-bold px-3 py-1 rounded-full bg-zinc-800 border border-zinc-700 text-zinc-300 uppercase tracking-wider inline-block mb-3">
                Demo Interface &bull; Simulated Lookup
              </span>
            </div>
            <h2 className="text-xl font-bold text-white mb-2">Simulated Breach Security Check</h2>
            <p className="text-sm text-zinc-400 max-w-lg mx-auto mb-4">
              Demonstrates a k-anonymity workflow where partial hash prefixes are compared against breach registries.
              Your full credentials never leave your browser.
            </p>

            <div className="max-w-lg mx-auto p-3 mb-6 bg-zinc-900/70 border border-zinc-800 rounded-lg text-xs text-zinc-400 text-left flex items-start gap-2">
              <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
              <span>
                <strong>Demonstration Mode:</strong> No external breach checking service is queried in this local build.
                Results shown below are template simulations for user interface evaluation only.
              </span>
            </div>

            <form onSubmit={handleDarkWebCheck} className="flex gap-4 max-w-lg mx-auto">
              <input
                type="text"
                value={darkWebInput}
                onChange={(e) => setDarkWebInput(e.target.value)}
                placeholder="Enter email or username to test workflow..."
                className="flex-1 bg-zinc-900 border border-zinc-700 text-white px-4 py-3 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 text-sm"
              />
              <button
                type="submit"
                disabled={isDarkWebChecking || !darkWebInput.trim()}
                className="bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white px-6 py-3 rounded-lg font-medium transition-colors cursor-pointer flex items-center gap-2 whitespace-nowrap text-sm"
              >
                {isDarkWebChecking ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    Checking...
                  </>
                ) : (
                  "Test Workflow"
                )}
              </button>
            </form>

            {darkWebCheckResult && (
              <div className="mt-4 p-3 bg-zinc-900 border border-zinc-700 text-zinc-300 rounded-lg text-xs max-w-lg mx-auto flex items-center justify-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-blue-400 shrink-0" />
                <span>
                  [Simulation Complete] Simulated k-anonymity workflow for &quot;{darkWebCheckResult.identifier}&quot;. (Live queries require an external breach intelligence provider).
                </span>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mt-8">
            <div className="glass-panel p-6 rounded-xl border border-red-500/20 bg-red-500/5 flex items-start gap-4">
              <ShieldAlert className="text-red-500 mt-1 flex-shrink-0" />
              <div>
                <span className="text-[10px] uppercase font-bold text-red-400 bg-red-500/10 px-2 py-0.5 rounded border border-red-500/20">
                  Sample Demonstration
                </span>
                <h3 className="font-bold text-white mt-1.5">Adobe Breach (Historical Sample)</h3>
                <p className="text-sm text-zinc-400 mt-1">
                  Illustrative historical breach scenario for SOC triage demonstration. Not a verified user finding.
                </p>
                <Link
                  href="/chatbot"
                  className="inline-block text-sm text-red-400 font-medium mt-3 hover:underline cursor-pointer"
                >
                  View AI Action Plan &rarr;
                </Link>
              </div>
            </div>
            <div className="glass-panel p-6 rounded-xl border border-green-500/20 bg-green-500/5 flex items-start gap-4">
              <CheckCircle2 className="text-green-500 mt-1 flex-shrink-0" />
              <div>
                <span className="text-[10px] uppercase font-bold text-green-400 bg-green-500/10 px-2 py-0.5 rounded border border-green-500/20">
                  Sample Demonstration
                </span>
                <h3 className="font-bold text-white mt-1.5">Recent Password Audit (Sample)</h3>
                <p className="text-sm text-zinc-400 mt-1">
                  Illustrative sample status card for demonstration purposes.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}
    </motion.div>
  );
}

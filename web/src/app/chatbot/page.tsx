"use client";

import React, { useState, useEffect, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Bot,
  Send,
  Trash2,
  AlertTriangle,
  ShieldCheck,
  ShieldAlert,
  Sparkles,
  Copy,
  Check,
  Terminal,
  Cpu,
  RefreshCw,
  Lightbulb,
} from "lucide-react";
import {
  chatWithAssistant,
  getChatbotHealth,
  type ChatMessage,
  type ChatbotHealth,
} from "@/api/client";

const STARTER_PROMPTS = [
  { label: "What is phishing?", text: "What is phishing and how can I avoid it?" },
  { label: "Protect from malware", text: "How do I protect my computer from malware and ransomware?" },
  { label: "Secure my Wi-Fi", text: "How can I secure my home Wi-Fi network?" },
  { label: "What is 2FA / MFA?", text: "What is two-factor authentication and why is it important?" },
  { label: "What is DNS spoofing?", text: "What is DNS spoofing and what does it do?" },
];

const SAMPLE_LOGS = [
  {
    label: "Windows Defender Trojan Alert",
    text: "Windows Defender: Threat detected Trojan:Win32/Wacatac.B!ml in file C:\\Users\\User\\Downloads\\invoice_oct.pdf.exe. Action: Quarantined.",
  },
  {
    label: "Firewall RDP Block",
    text: "[FIREWALL-ALERT] DROP IN=eth0 OUT= SRC=198.51.100.24 DST=192.168.1.100 PROTO=TCP SPT=44812 DPT=3389 (RDP) SYN_SENT",
  },
  {
    label: "Suspicious Login Alert",
    text: "[SECURITY-NOTICE] Unusual sign-in attempt detected for account admin@mycompany.com from IP 203.0.113.195 (Unknown device, Tor exit node).",
  },
];

const INITIAL_WELCOME_MESSAGE: ChatMessage = {
  id: "welcome-msg",
  role: "assistant",
  content:
    "Hi! I'm your **CyberSentinel Cybersecurity Assistant**.\n\nI can help explain security warnings, understand technical logs, answer cybersecurity questions, and provide practical tips to keep your devices and accounts safe. What would you like to know?",
  timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
  category: ["GENERAL_CYBERSECURITY"],
  modelUsed: "CyberSentinel Engine",
};

export default function ChatbotPage() {
  const [messages, setMessages] = useState<ChatMessage[]>([INITIAL_WELCOME_MESSAGE]);
  const [input, setInput] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [conversationId, setConversationId] = useState<string>("");
  const [health, setHealth] = useState<ChatbotHealth | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [showLogMenu, setShowLogMenu] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const messagesEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // Check health and configuration on load
  useEffect(() => {
    const fetchHealth = async () => {
      const h = await getChatbotHealth();
      setHealth(h);
    };
    fetchHealth();
  }, []);

  // Auto-scroll to bottom on new messages
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, isLoading]);

  const handleSend = async (textToSend?: string) => {
    const messageText = (textToSend !== undefined ? textToSend : input).trim();
    if (!messageText || isLoading) return;

    setErrorMessage(null);
    setInput("");

    const userMessage: ChatMessage = {
      id: "usr-" + Date.now(),
      role: "user",
      content: messageText,
      timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    };

    setMessages((prev) => [...prev, userMessage]);
    setIsLoading(true);

    // Prepare history payload (last 6 messages)
    const historyPayload = messages
      .filter((m) => m.id !== "welcome-msg")
      .slice(-6)
      .map((m) => ({
        role: m.role,
        content: m.content,
      }));

    try {
      const response = await chatWithAssistant({
        message: messageText,
        conversationId: conversationId || undefined,
        history: historyPayload,
      });

      if (response.error || !response.data) {
        setErrorMessage(response.error || "Failed to receive response from assistant.");
        const errorAssistantMsg: ChatMessage = {
          id: "err-" + Date.now(),
          role: "assistant",
          content:
            "⚠️ **Could not connect to assistant**\n\n" +
            (response.error || "Please verify that the backend server is running."),
          timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          severity: "HIGH",
        };
        setMessages((prev) => [...prev, errorAssistantMsg]);
      } else {
        const data = response.data;
        if (data.conversationId) {
          setConversationId(data.conversationId);
        }

        const assistantMsg: ChatMessage = {
          id: "asst-" + Date.now(),
          role: "assistant",
          content: data.reply,
          timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          category: data.category,
          severity: data.severity,
          isLogAnalysis: data.isLogAnalysis,
          matchedTerms: data.matchedTerms,
          modelUsed: data.modelUsed,
          isFallback: data.isFallback,
        };

        setMessages((prev) => [...prev, assistantMsg]);
      }
    } catch (err: any) {
      setErrorMessage(err.message || "An unexpected error occurred.");
    } finally {
      setIsLoading(false);
      inputRef.current?.focus();
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const handleClearChat = () => {
    setMessages([
      {
        ...INITIAL_WELCOME_MESSAGE,
        timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      },
    ]);
    setConversationId("");
    setErrorMessage(null);
  };

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const getSeverityBadgeClass = (severity?: string) => {
    switch (severity?.toUpperCase()) {
      case "CRITICAL":
        return "bg-red-500/20 text-red-400 border-red-500/40";
      case "HIGH":
        return "bg-orange-500/20 text-orange-400 border-orange-500/40";
      case "MEDIUM":
        return "bg-yellow-500/20 text-yellow-400 border-yellow-500/40";
      case "LOW":
        return "bg-blue-500/20 text-blue-400 border-blue-500/40";
      case "INFORMATIONAL":
        return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
      default:
        return "bg-zinc-800 text-zinc-400 border-zinc-700";
    }
  };

  // Beginner-friendly custom Markdown rendering
  const renderMarkdown = (content: string) => {
    const lines = content.split("\n");
    return lines.map((line, idx) => {
      // Headers
      if (line.startsWith("### ")) {
        return (
          <h3
            key={idx}
            className="text-base font-semibold text-white mt-4 mb-2 flex items-center gap-2 border-b border-zinc-800 pb-1"
          >
            {line.replace("### ", "")}
          </h3>
        );
      }
      if (line.startsWith("## ")) {
        return (
          <h2 key={idx} className="text-lg font-bold text-white mt-4 mb-2">
            {line.replace("## ", "")}
          </h2>
        );
      }
      if (line.startsWith("# ")) {
        return (
          <h1 key={idx} className="text-xl font-bold text-white mt-4 mb-2">
            {line.replace("# ", "")}
          </h1>
        );
      }

      // Blockquotes / notices
      if (line.startsWith("> ")) {
        return (
          <div
            key={idx}
            className="p-3 my-2 bg-blue-950/40 border-l-4 border-blue-500 text-blue-300 text-xs rounded-r"
          >
            {line.replace("> ", "")}
          </div>
        );
      }

      // Numbered lists
      const numberedMatch = line.match(/^(\d+)\.\s+(.*)/);
      if (numberedMatch) {
        return (
          <div key={idx} className="flex gap-2 my-1.5 ml-2 text-sm text-zinc-200">
            <span className="font-bold text-blue-400 shrink-0">{numberedMatch[1]}.</span>
            <div>{renderInlineFormatting(numberedMatch[2])}</div>
          </div>
        );
      }

      // Bullet lists
      if (line.startsWith("- ") || line.startsWith("* ")) {
        return (
          <div key={idx} className="flex gap-2 my-1.5 ml-2 text-sm text-zinc-200">
            <span className="text-blue-500 shrink-0">•</span>
            <div>{renderInlineFormatting(line.substring(2))}</div>
          </div>
        );
      }

      // Empty line spacer
      if (!line.trim()) {
        return <div key={idx} className="h-2" />;
      }

      // Standard paragraph
      return (
        <p key={idx} className="text-sm text-zinc-200 leading-relaxed my-1">
          {renderInlineFormatting(line)}
        </p>
      );
    });
  };

  const renderInlineFormatting = (text: string) => {
    // Split by bold (**...**)
    const parts = text.split(/(\*\*.*?\*\*|`.*?`)/g);
    return parts.map((part, i) => {
      if (part.startsWith("**") && part.endsWith("**")) {
        return (
          <strong key={i} className="font-semibold text-white">
            {part.slice(2, -2)}
          </strong>
        );
      }
      if (part.startsWith("`") && part.endsWith("`")) {
        return (
          <code
            key={i}
            className="px-1.5 py-0.5 rounded bg-zinc-800 text-blue-300 font-mono text-xs border border-zinc-700"
          >
            {part.slice(1, -1)}
          </code>
        );
      }
      return part;
    });
  };

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="max-w-5xl mx-auto h-[88vh] flex flex-col"
    >
      {/* Top Header */}
      <div className="flex items-center justify-between mb-4 shrink-0">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-3">
            <div className="p-2 rounded-lg bg-blue-600/20 text-blue-400 border border-blue-500/30">
              <Bot size={24} />
            </div>
            CyberSentinel AI Assistant
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Beginner-friendly guidance, log translation, and actionable threat explanations.
          </p>
        </div>

        <div className="flex items-center gap-3">
          {/* Health / Mode Indicator */}
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-800 text-xs text-zinc-300">
            <Cpu size={14} className="text-blue-400" />
            <span>
              {health?.mode === "LLM_GENERATIVE"
                ? `OpenRouter (${health.configuredModel.split("/").pop()})`
                : "Local Knowledge Base"}
            </span>
          </div>

          {/* New Chat Button */}
          <button
            onClick={handleClearChat}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-800 text-xs transition-colors"
            title="Start New Conversation"
          >
            <Trash2 size={14} className="text-zinc-400" />
            <span>New Chat</span>
          </button>
        </div>
      </div>

      {/* Main Chat Frame */}
      <div className="flex-1 glass-panel rounded-xl flex flex-col overflow-hidden border border-zinc-800 bg-[#121214]">
        {/* Messages Container */}
        <div className="flex-1 p-6 overflow-y-auto space-y-6">
          <AnimatePresence initial={false}>
            {messages.map((msg) => {
              const isAssistant = msg.role === "assistant";

              return (
                <motion.div
                  key={msg.id}
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.2 }}
                  className={`flex gap-3 max-w-4xl ${isAssistant ? "mr-auto" : "ml-auto flex-row-reverse"}`}
                >
                  {/* Avatar */}
                  <div
                    className={`w-8 h-8 rounded-full flex items-center justify-center shrink-0 mt-1 ${
                      isAssistant
                        ? "bg-blue-600/30 border border-blue-500/40 text-blue-400"
                        : "bg-zinc-700 text-zinc-200"
                    }`}
                  >
                    {isAssistant ? <Bot size={16} /> : <span className="text-xs font-bold">ME</span>}
                  </div>

                  {/* Message Bubble */}
                  <div
                    className={`relative group rounded-xl p-4 transition-all ${
                      isAssistant
                        ? "bg-zinc-900/90 border border-zinc-800 text-zinc-200 shadow-sm"
                        : "bg-blue-600 text-white rounded-tr-sm"
                    }`}
                  >
                    {/* Assistant Metadata Badges */}
                    {isAssistant && (msg.severity || msg.category?.length || msg.matchedTerms?.length) && (
                      <div className="flex flex-wrap items-center gap-1.5 mb-3 pb-2 border-b border-zinc-800/80">
                        {msg.severity && (
                          <span
                            className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${getSeverityBadgeClass(
                              msg.severity
                            )}`}
                          >
                            Severity: {msg.severity}
                          </span>
                        )}
                        {msg.isLogAnalysis && (
                          <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-purple-500/20 text-purple-300 border border-purple-500/40 flex items-center gap-1">
                            <Terminal size={11} /> Log Analysis
                          </span>
                        )}
                        {msg.category?.slice(0, 2).map((cat) => (
                          <span
                            key={cat}
                            className="px-2 py-0.5 rounded text-[10px] uppercase font-medium bg-zinc-800 text-zinc-400 border border-zinc-700/60"
                          >
                            {cat.replace("_", " ")}
                          </span>
                        ))}
                      </div>
                    )}

                    {/* Content */}
                    <div className="prose prose-invert max-w-none">
                      {isAssistant ? (
                        renderMarkdown(msg.content)
                      ) : (
                        <p className="text-sm whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                      )}
                    </div>

                    {/* Footer / Timestamp / Copy */}
                    <div className="flex items-center justify-between gap-4 mt-2 pt-1 text-[11px] text-zinc-500">
                      <span>{msg.timestamp}</span>

                      {isAssistant && (
                        <div className="flex items-center gap-2">
                          {msg.modelUsed && (
                            <span className="text-[10px] text-zinc-500 hidden sm:inline">
                              via {msg.modelUsed.split("/").pop()}
                            </span>
                          )}
                          <button
                            onClick={() => handleCopy(msg.content, msg.id)}
                            className="p-1 rounded hover:bg-zinc-800 text-zinc-400 hover:text-white transition-colors"
                            title="Copy message"
                          >
                            {copiedId === msg.id ? (
                              <Check size={12} className="text-green-400" />
                            ) : (
                              <Copy size={12} />
                            )}
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </motion.div>
              );
            })}
          </AnimatePresence>

          {/* Typing Indicator */}
          {isLoading && (
            <motion.div
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              className="flex gap-3 max-w-md mr-auto"
            >
              <div className="w-8 h-8 rounded-full bg-blue-600/30 border border-blue-500/40 text-blue-400 flex items-center justify-center shrink-0">
                <Bot size={16} />
              </div>
              <div className="bg-zinc-900 border border-zinc-800 p-4 rounded-xl flex items-center gap-2 text-zinc-400 text-xs">
                <div className="flex space-x-1">
                  <div className="w-1.5 h-1.5 bg-blue-500 rounded-full animate-bounce [animation-delay:-0.3s]" />
                  <div className="w-1.5 h-1.5 bg-blue-500 rounded-full animate-bounce [animation-delay:-0.15s]" />
                  <div className="w-1.5 h-1.5 bg-blue-500 rounded-full animate-bounce" />
                </div>
                <span>Analyzing cybersecurity context...</span>
              </div>
            </motion.div>
          )}

          <div ref={messagesEndRef} />
        </div>

        {/* Input Bar & Starter Prompts */}
        <div className="p-4 bg-zinc-950/80 border-t border-zinc-800/80 space-y-3">
          {/* Starter / Quick Action Chips */}
          <div className="flex items-center justify-between gap-2 overflow-x-auto pb-1 text-xs scrollbar-none">
            <div className="flex items-center gap-1.5 shrink-0">
              <span className="text-zinc-500 flex items-center gap-1">
                <Sparkles size={12} className="text-yellow-500" /> Quick Topics:
              </span>
              {STARTER_PROMPTS.map((p) => (
                <button
                  key={p.label}
                  onClick={() => handleSend(p.text)}
                  disabled={isLoading}
                  className="px-2.5 py-1 rounded-full bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 hover:text-white transition-colors whitespace-nowrap text-[11px]"
                >
                  {p.label}
                </button>
              ))}
            </div>

            {/* Paste Sample Log Dropdown Toggle */}
            <div className="relative shrink-0">
              <button
                onClick={() => setShowLogMenu(!showLogMenu)}
                className="px-2.5 py-1 rounded-full bg-blue-950/50 hover:bg-blue-900/50 border border-blue-800/50 text-blue-300 text-[11px] flex items-center gap-1 transition-colors"
              >
                <Terminal size={12} />
                <span>Test Sample Logs</span>
              </button>

              {showLogMenu && (
                <div className="absolute right-0 bottom-8 w-72 bg-zinc-900 border border-zinc-800 rounded-xl shadow-2xl p-2 z-20 space-y-1">
                  <div className="text-[10px] font-semibold text-zinc-400 px-2 py-1 uppercase tracking-wider">
                    Select a sample log to test:
                  </div>
                  {SAMPLE_LOGS.map((sample) => (
                    <button
                      key={sample.label}
                      onClick={() => {
                        setShowLogMenu(false);
                        handleSend(sample.text);
                      }}
                      className="w-full text-left px-2 py-1.5 rounded-lg text-xs text-zinc-200 hover:bg-zinc-800 hover:text-white transition-colors"
                    >
                      <div className="font-medium text-blue-400">{sample.label}</div>
                      <div className="text-[10px] text-zinc-400 truncate">{sample.text}</div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Textarea Input */}
          <div className="relative flex items-center">
            <textarea
              ref={inputRef}
              rows={2}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask a cybersecurity question or paste an antivirus alert / firewall log..."
              disabled={isLoading}
              className="w-full bg-zinc-900 border border-zinc-700/80 text-white pl-4 pr-14 py-3 rounded-xl focus:outline-none focus:border-blue-500 transition-colors text-sm resize-none"
            />
            <button
              onClick={() => handleSend()}
              disabled={isLoading || !input.trim()}
              className="absolute right-2.5 p-2.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-40 disabled:hover:bg-blue-600 text-white rounded-lg transition-all"
              title="Send Message"
            >
              <Send size={16} />
            </button>
          </div>
        </div>
      </div>
    </motion.div>
  );
}

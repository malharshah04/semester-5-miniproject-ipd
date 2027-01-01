"use client";

import { motion } from "framer-motion";
import { Shield, ShieldAlert, Lock, Activity, Cpu } from "lucide-react";
import Link from "next/link";

export default function Home() {
  return (
    <div className="max-w-5xl mx-auto py-12">
      <motion.div 
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5 }}
        className="space-y-6 text-center"
      >
        <div className="inline-flex items-center justify-center p-4 bg-blue-500/10 rounded-full mb-4 ring-1 ring-blue-500/20">
          <Shield className="w-12 h-12 text-blue-500" />
        </div>
        <h1 className="text-5xl font-extrabold tracking-tight text-white">
          CyberSentinel <span className="text-blue-500">AI</span>
        </h1>
        <p className="text-xl text-zinc-400 max-w-2xl mx-auto">
          Your personal Security Operations Center. Monitor your threat exposure, network intrusions, and digital safety in real-time.
        </p>
      </motion.div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mt-16">
        {[
          {
            title: "Threat Dashboard",
            desc: "View your unified Cyber Risk Score and active alerts.",
            icon: Activity,
            href: "/dashboard",
            color: "text-green-500",
            bg: "bg-green-500/10",
            border: "border-green-500/20"
          },
          {
            title: "Threat & URL Scanner",
            desc: "Live URL threat intelligence, ML advisory classification, and breach monitoring.",
            icon: Lock,
            href: "/scanner",
            color: "text-blue-500",
            bg: "bg-blue-500/10",
            border: "border-blue-500/20"
          },
          {
            title: "Network Intrusion",
            desc: "ML flow analysis (UNSW-NB15) to detect anomalous intrusion patterns.",
            icon: Cpu,
            href: "/nids",
            color: "text-purple-500",
            bg: "bg-purple-500/10",
            border: "border-purple-500/20"
          },
          {
            title: "AI Assistant",
            desc: "Chat with your AI SOC analyst to understand threats.",
            icon: ShieldAlert,
            href: "/chatbot",
            color: "text-emerald-500",
            bg: "bg-emerald-500/10",
            border: "border-emerald-500/20"
          }
        ].map((feature, idx) => (
          <motion.div
            key={feature.title}
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.5, delay: 0.1 * (idx + 1) }}
          >
            <Link href={feature.href} className="block h-full">
              <div className="glass-panel p-6 rounded-xl hover:bg-zinc-800/80 transition-colors h-full flex flex-col items-start gap-4">
                <div className={`p-3 rounded-lg ${feature.bg} ${feature.border} border`}>
                  <feature.icon className={`w-6 h-6 ${feature.color}`} />
                </div>
                <div>
                  <h3 className="text-lg font-bold text-white mb-2">{feature.title}</h3>
                  <p className="text-sm text-zinc-400 leading-relaxed">{feature.desc}</p>
                </div>
              </div>
            </Link>
          </motion.div>
        ))}
      </div>
    </div>
  );
}

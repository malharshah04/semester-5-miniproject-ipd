"use client";

import { motion } from "framer-motion";
import { Activity, ShieldCheck, AlertTriangle } from "lucide-react";

export default function DashboardPage() {
  return (
    <motion.div 
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="space-y-8 max-w-6xl mx-auto"
    >
      <div>
        <h1 className="text-3xl font-bold text-white mb-2">SOC Dashboard</h1>
        <p className="text-zinc-400">Overview of your current security posture and recent telemetry.</p>
      </div>

      {/* Cyber Risk Score Area */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="glass-panel p-6 rounded-xl md:col-span-1 flex flex-col justify-center items-center text-center">
          <h3 className="text-sm font-medium text-zinc-400 uppercase tracking-widest mb-4">Cyber Risk Score</h3>
          <div className="relative w-40 h-40 flex items-center justify-center">
            {/* Placeholder for Recharts RadialBar */}
            <div className="absolute inset-0 rounded-full border-8 border-zinc-800" />
            <motion.div 
              initial={{ rotate: -90, pathLength: 0 }}
              animate={{ rotate: -90, pathLength: 0.82 }}
              transition={{ duration: 1.5, ease: "easeOut" }}
              className="absolute inset-0 rounded-full border-8 border-green-500 border-t-transparent border-r-transparent border-b-transparent shadow-[0_0_15px_rgba(34,197,94,0.3)]"
            />
            <div className="z-10 flex flex-col items-center">
              <span className="text-5xl font-black text-white">82</span>
              <span className="text-xs text-green-400 font-bold mt-1">GOOD</span>
            </div>
          </div>
        </div>

        <div className="md:col-span-2 glass-panel p-6 rounded-xl flex flex-col justify-between">
          <div className="flex justify-between items-start mb-6">
            <div>
              <h3 className="text-lg font-bold text-white">Recent Telemetry</h3>
              <p className="text-sm text-zinc-400">Browser extension activity over the last 7 days.</p>
            </div>
            <Activity className="text-zinc-500" />
          </div>
          {/* Placeholder for Recharts AreaChart */}
          <div className="flex-1 w-full bg-zinc-900/50 rounded-lg border border-zinc-800 flex items-center justify-center text-zinc-500">
            [ Activity Chart Visualization ]
          </div>
        </div>
      </div>

      {/* Threat Logs */}
      <div>
        <h3 className="text-xl font-bold text-white mb-4">Active Alerts</h3>
        <div className="space-y-3">
          {[
            { id: 1, title: "Suspicious Tracker Blocked", source: "Browser Extension", time: "10 mins ago", type: "warning", icon: AlertTriangle, color: "text-yellow-500" },
            { id: 2, title: "Clean Scan Complete", source: "Scheduled Audit", time: "2 hours ago", type: "success", icon: ShieldCheck, color: "text-green-500" },
          ].map((log) => (
            <div key={log.id} className="glass-panel p-4 rounded-lg flex items-center gap-4">
              <div className={`p-2 bg-zinc-900 rounded-md border border-zinc-800 ${log.color}`}>
                <log.icon size={18} />
              </div>
              <div className="flex-1">
                <h4 className="font-bold text-white text-sm">{log.title}</h4>
                <p className="text-xs text-zinc-400">{log.source}</p>
              </div>
              <span className="text-xs font-medium text-zinc-500">{log.time}</span>
            </div>
          ))}
        </div>
      </div>
    </motion.div>
  );
}

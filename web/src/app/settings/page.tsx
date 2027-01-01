"use client";

import { motion } from "framer-motion";
import { Settings, Puzzle, Check } from "lucide-react";

export default function SettingsPage() {
  return (
    <motion.div 
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="max-w-4xl mx-auto space-y-8"
    >
      <div>
        <h1 className="text-3xl font-bold text-white mb-2">Audit & Settings</h1>
        <p className="text-zinc-400">Manage your connected browser extension and account preferences.</p>
      </div>

      <div className="grid gap-6">
        <div className="glass-panel p-6 rounded-xl border border-zinc-800">
          <div className="flex items-center gap-3 mb-6">
            <Puzzle className="text-blue-500" />
            <h2 className="text-xl font-bold text-white">Browser Extension Status</h2>
          </div>
          
          <div className="bg-zinc-900/50 border border-green-500/20 p-4 rounded-lg flex items-center justify-between">
            <div>
              <p className="font-bold text-white flex items-center gap-2">
                <Check size={16} className="text-green-500" />
                Extension Connected
              </p>
              <p className="text-sm text-zinc-400 mt-1">Telemetry is actively syncing with your SOC dashboard.</p>
            </div>
            <button className="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 text-white text-sm font-medium rounded-lg transition-colors">
              Force Sync
            </button>
          </div>
        </div>

        <div className="glass-panel p-6 rounded-xl border border-zinc-800">
          <div className="flex items-center gap-3 mb-6">
            <Settings className="text-zinc-400" />
            <h2 className="text-xl font-bold text-white">Account Preferences</h2>
          </div>
          
          <div className="space-y-4">
            <div className="flex items-center justify-between p-4 bg-zinc-900/50 rounded-lg border border-zinc-800">
              <div>
                <p className="font-bold text-white">Email Notifications</p>
                <p className="text-sm text-zinc-400">Receive instant alerts for high-risk threats.</p>
              </div>
              <div className="w-12 h-6 bg-blue-600 rounded-full relative cursor-pointer">
                <div className="w-4 h-4 bg-white rounded-full absolute right-1 top-1" />
              </div>
            </div>
            <div className="flex items-center justify-between p-4 bg-zinc-900/50 rounded-lg border border-zinc-800">
              <div>
                <p className="font-bold text-white">Auto-Block Malicious Domains</p>
                <p className="text-sm text-zinc-400">Allow extension to inject warning overlays automatically.</p>
              </div>
              <div className="w-12 h-6 bg-blue-600 rounded-full relative cursor-pointer">
                <div className="w-4 h-4 bg-white rounded-full absolute right-1 top-1" />
              </div>
            </div>
          </div>
        </div>
      </div>
    </motion.div>
  );
}

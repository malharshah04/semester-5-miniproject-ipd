"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { LayoutDashboard, ShieldAlert, Bot, Settings, Home, Activity } from "lucide-react";
import { motion } from "framer-motion";
import clsx from "clsx";

const navItems = [
  { name: "Home", href: "/", icon: Home },
  { name: "Dashboard", href: "/dashboard", icon: LayoutDashboard },
  { name: "Threat Scanner", href: "/scanner", icon: ShieldAlert },
  { name: "Network Intrusion (NIDS)", href: "/nids", icon: Activity },
  { name: "AI SOC Assistant", href: "/chatbot", icon: Bot },
  { name: "Audit & Settings", href: "/settings", icon: Settings },
];

import { useState, useEffect } from "react";
import { checkBackendHealth } from "@/api/client";

export default function Sidebar() {
  const pathname = usePathname();
  const [isBackendConnected, setIsBackendConnected] = useState<boolean | null>(null);

  useEffect(() => {
    const verifyConnection = async () => {
      const data = await checkBackendHealth();
      setIsBackendConnected(!!data);
    };
    verifyConnection();
    // Ping every 30 seconds
    const interval = setInterval(verifyConnection, 30000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="w-64 h-screen fixed left-0 top-0 border-r border-[#27272a] bg-[#18181b] flex flex-col z-50">
      <div className="p-6">
        <h1 className="text-xl font-bold tracking-wider text-white flex items-center gap-2">
          <ShieldAlert className="text-blue-500" />
          CyberSentinel
        </h1>
      </div>

      <nav className="flex-1 px-4 mt-6 space-y-2">
        {navItems.map((item) => {
          const isActive = pathname === item.href;
          const Icon = item.icon;

          return (
            <Link
              key={item.name}
              href={item.href}
              className="relative block"
            >
              <div
                className={clsx(
                  "flex items-center gap-3 px-4 py-3 rounded-lg transition-colors z-10 relative",
                  isActive ? "text-white" : "text-zinc-400 hover:text-white hover:bg-zinc-800/50"
                )}
              >
                <Icon size={20} />
                <span className="font-medium text-sm">{item.name}</span>
              </div>
              
              {isActive && (
                <motion.div
                  layoutId="active-nav-indicator"
                  className="absolute inset-0 bg-blue-500/10 border border-blue-500/20 rounded-lg z-0"
                  initial={false}
                  transition={{ type: "spring", stiffness: 400, damping: 30 }}
                />
              )}
            </Link>
          );
        })}
      </nav>

      <div className="p-4 m-4 rounded-lg bg-zinc-900 border border-zinc-800">
        <p className="text-xs text-zinc-400">System Status</p>
        <div className="flex items-center gap-2 mt-2">
          {isBackendConnected === null ? (
             <>
               <div className="w-2 h-2 rounded-full bg-yellow-500 animate-pulse" />
               <span className="text-sm text-yellow-400 font-medium">Connecting...</span>
             </>
          ) : isBackendConnected ? (
             <>
               <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
               <span className="text-sm text-green-400 font-medium">Backend Connected</span>
             </>
          ) : (
             <>
               <div className="w-2 h-2 rounded-full bg-red-500" />
               <span className="text-sm text-red-400 font-medium">Backend Offline</span>
             </>
          )}
        </div>
      </div>
    </div>
  );
}

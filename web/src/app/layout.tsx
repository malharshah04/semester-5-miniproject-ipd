import type { Metadata } from "next";
import Top from "@/components/Top";
import "./globals.css";
export const metadata: Metadata = { title: "CyberSentinel AI", description: "Put a link through the X-ray before you open it.", icons: { icon: "/icon.svg" } };
export default function RootLayout({ children }: { children: React.ReactNode }) { return <html lang="en"><body><Top />{children}</body></html>; }

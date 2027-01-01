import type { NextConfig } from "next";

const headers = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  agentRules: false,
  headers: async () => [{ source: "/:path*", headers }],
  redirects: async () => [
    { source: "/scanner", destination: "/", permanent: false },
    { source: "/dashboard", destination: "/", permanent: false },
    { source: "/nids", destination: "/traffic", permanent: false },
    { source: "/chatbot", destination: "/ask", permanent: false },
  ],
};

export default nextConfig;

import type { NextConfig } from "next";

// Where this build runs, and the response headers that follow from it. Kept in
// this file: importing a local TypeScript module here breaks the CSS loader.

type Mode = "local" | "hosted";

type Env = Record<string, string | undefined>;

const LOCAL_WORKER = "http://127.0.0.1:8788";
const BRIDGE_ORIGINS = ["http://127.0.0.1:8789", "ws://127.0.0.1:8789"];

/** `local` unless told otherwise; Vercel is never somebody's own machine. */
export function resolveMode(env: Env): Mode {
  const mode = env.NEXT_PUBLIC_TENON_MODE || (env.VERCEL ? "hosted" : "local");
  if (mode !== "local" && mode !== "hosted") {
    throw new Error(`NEXT_PUBLIC_TENON_MODE must be "local" or "hosted", not "${mode}"`);
  }
  return mode;
}

export function resolveWorkerUrl(env: Env, mode: Mode): string {
  const url = env.NEXT_PUBLIC_TENON_WORKER_URL || env.TENON_WORKER_URL;
  if (url) return url.replace(/\/+$/, "");
  if (mode === "hosted") {
    throw new Error(
      "Hosted mode needs TENON_WORKER_URL (or NEXT_PUBLIC_TENON_WORKER_URL): the address of your deployed tenon-worker.",
    );
  }
  // 127.0.0.1, never `localhost`: Node on Windows may resolve that to ::1.
  return LOCAL_WORKER;
}

export function securityHeaders({
  mode,
  workerUrl,
  supabaseUrl,
  dev,
}: {
  mode: Mode;
  workerUrl: string;
  supabaseUrl: string | undefined;
  dev: boolean;
}): { key: string; value: string }[] {
  const connect = [
    "'self'",
    new URL(workerUrl).origin,
    "https://api.github.com",
    ...(supabaseUrl ? [new URL(supabaseUrl).origin] : []),
    // A hosted page never talks to a visitor's proxy.
    ...(mode === "local" ? BRIDGE_ORIGINS : []),
  ];
  const csp = [
    "default-src 'self'",
    // Next.js and the theme script are inline; React needs eval in development only.
    `script-src 'self' 'unsafe-inline'${dev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src ${connect.join(" ")}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
  return [
    { key: "Content-Security-Policy", value: csp },
    { key: "X-Frame-Options", value: "DENY" },
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "no-referrer" },
  ];
}

const mode = resolveMode(process.env);
const workerUrl = resolveWorkerUrl(process.env, mode);
const headers = securityHeaders({
  mode,
  workerUrl,
  supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL,
  dev: process.env.NODE_ENV === "development",
});

const nextConfig: NextConfig = {
  env: { NEXT_PUBLIC_TENON_WORKER_URL: workerUrl, NEXT_PUBLIC_TENON_MODE: mode },
  poweredByHeader: false,
  headers: async () => [{ source: "/:path*", headers }],
  // The scanner lives on the home page; a typed or guessed /scan goes to it.
  redirects: async () => [{ source: "/scan", destination: "/#scan", permanent: false }],
  allowedDevOrigins: ["127.0.0.1"],
  images: {
    remotePatterns: [{ protocol: "https", hostname: "avatars.githubusercontent.com" }],
  },
};

export default nextConfig;

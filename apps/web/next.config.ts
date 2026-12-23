import type { NextConfig } from "next";

// 127.0.0.1, never `localhost`: Node on Windows may resolve that to ::1.
const workerUrl =
  process.env.NEXT_PUBLIC_TENON_WORKER_URL ||
  process.env.TENON_WORKER_URL ||
  "http://127.0.0.1:8788";

const nextConfig: NextConfig = {
  env: { NEXT_PUBLIC_TENON_WORKER_URL: workerUrl },
  allowedDevOrigins: ["127.0.0.1"],
  images: {
    remotePatterns: [{ protocol: "https", hostname: "avatars.githubusercontent.com" }],
  },
};

export default nextConfig;

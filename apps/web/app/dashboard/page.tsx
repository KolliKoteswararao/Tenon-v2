import type { Metadata } from "next";
import { Dashboard } from "@/components/dashboard/dashboard";

export const metadata: Metadata = { title: "Dashboard · Tenon" };

export default function Page() {
  return <Dashboard />;
}

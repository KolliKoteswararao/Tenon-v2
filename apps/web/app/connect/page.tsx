import type { Metadata } from "next";
import { ConnectHub } from "@/components/connect/hub";

export const metadata: Metadata = { title: "Connectors: Tenon" };

export default function ConnectPage() {
  return <ConnectHub />;
}

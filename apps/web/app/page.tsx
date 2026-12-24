import type { Metadata } from "next";
import { Blueprint } from "@/components/blueprint/blueprint";
import { Hero } from "@/components/hero";
import { Faq } from "@/components/landing/faq";
import { HowItWorks } from "@/components/landing/how-it-works";
import { UndoSection } from "@/components/landing/undo-section";
import { Visualizer } from "@/components/visualizer/visualizer";
import { HOSTED } from "@/lib/config";

export const metadata: Metadata = {
  title: "Tenon: security guardrails and deterministic undo for MCP agents",
  description:
    "Scan public MCP repos statically, then run one local Rust proxy that pins tool definitions, guards files and undoes your agent's file edits.",
};

export default function Home() {
  return (
    <>
      <Hero />
      <HowItWorks />
      <UndoSection />
      <Visualizer />
      <Blueprint />
      <Faq hosted={HOSTED} />
    </>
  );
}

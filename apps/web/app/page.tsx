import { Blueprint } from "@/components/blueprint/blueprint";
import { Hero } from "@/components/hero";
import { Faq } from "@/components/landing/faq";
import { HowItWorks } from "@/components/landing/how-it-works";
import { UndoSection } from "@/components/landing/undo-section";
import { Visualizer } from "@/components/visualizer/visualizer";
import { HOSTED } from "@/lib/config";

export default function Home() {
  return (
    <>
      <Hero />
      <HowItWorks />
      <UndoSection />
      <Blueprint />
      <Visualizer />
      <Faq hosted={HOSTED} />
    </>
  );
}

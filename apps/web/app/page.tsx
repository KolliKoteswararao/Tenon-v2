import { Blueprint } from "@/components/blueprint/blueprint";
import { Hero } from "@/components/hero";
import { Visualizer } from "@/components/visualizer/visualizer";

export default function Home() {
  return (
    <>
      <Hero />
      <Visualizer />
      <Blueprint />
    </>
  );
}

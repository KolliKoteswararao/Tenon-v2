import { Upcoming } from "@/components/upcoming";

export default function Page() {
  return (
    <Upcoming
      title="Dashboard"
      phase={7}
      will="stream your local proxy's tool calls and let you approve held ones"
      today={{ href: "/#how-it-works", label: "Watch a simulated session" }}
    />
  );
}

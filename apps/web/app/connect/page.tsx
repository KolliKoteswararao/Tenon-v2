import { Upcoming } from "@/components/upcoming";

export default function Page() {
  return (
    <Upcoming
      title="Connectors"
      phase={6}
      will="connect GitHub, Claude Code and a Docker shield from one place"
      today={{ href: "/#scan", label: "Audit an .mcp.json now" }}
    />
  );
}

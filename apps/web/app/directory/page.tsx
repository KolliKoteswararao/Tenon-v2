import { Upcoming } from "@/components/upcoming";

export default function Page() {
  return (
    <Upcoming
      title="Directory"
      phase={7}
      will="list scanned MCP servers you can search and filter"
      today={{ href: "/scan/tenon-fixtures/vulnerable-mcp-server", label: "See a sample scan" }}
    />
  );
}

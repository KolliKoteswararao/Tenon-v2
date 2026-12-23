import { Upcoming } from "@/components/upcoming";

export default function Page() {
  return (
    <Upcoming
      title="Trust Center"
      phase={7}
      will="publish a vendor's live handshake status and lockfile proof"
      today={{ href: "/#how-it-works", label: "Watch the handshake" }}
    />
  );
}

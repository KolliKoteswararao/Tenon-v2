import { redirect } from "next/navigation";
import { DEMO_SLUG } from "@/lib/trust";

export default function Page() {
  redirect(`/trust/${DEMO_SLUG}`);
}

import type { Metadata } from "next";
import Link from "next/link";
import { TrustView } from "@/components/trust/trust-view";
import { DEMO_SLUG, findTrust } from "@/lib/trust";

export const metadata: Metadata = { title: "Trust Center · Tenon" };
export const dynamic = "force-dynamic";

export default async function Page({ params }: { params: Promise<{ orgSlug: string }> }) {
  const { orgSlug } = await params;
  const found = await findTrust(orgSlug);
  return (
    <div className="mx-auto min-h-[60vh] max-w-7xl px-4 py-10 sm:px-6">
      {found.kind === "page" ? (
        <TrustView page={found.page} />
      ) : (
        <div role="status" className="max-w-prose">
          <h1 className="font-serif text-4xl">
            {found.kind === "missing" ? "No trust page here" : "The trust page could not be loaded"}
          </h1>
          <p className="mt-3 text-sm break-words text-muted">{found.reason}</p>
          <Link href={`/trust/${DEMO_SLUG}`} className="mt-4 inline-block underline">
            See the demo trust page
          </Link>
        </div>
      )}
    </div>
  );
}

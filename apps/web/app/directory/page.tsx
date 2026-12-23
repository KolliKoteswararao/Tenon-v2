import type { Metadata } from "next";
import Link from "next/link";
import { DirectoryTable } from "@/components/directory/table";
import type { ScanRow } from "@/lib/directory";
import { fromWorker } from "@/lib/server-worker";

export const metadata: Metadata = { title: "Directory · Tenon" };
export const dynamic = "force-dynamic";

export default async function Page() {
  const scans = await fromWorker<{ scans: ScanRow[] }>("/v1/scans");
  return (
    <div className="mx-auto min-h-[60vh] max-w-7xl px-4 py-10 sm:px-6">
      <h1 className="font-serif text-4xl sm:text-5xl">Directory</h1>
      <p className="mt-2 mb-6 max-w-prose text-muted">
        Static scan results for public MCP servers this worker has seen, plus four built-in samples.
        A grade describes the code as scanned, not how a server behaves when running.{" "}
        <Link href="/#scan" className="underline">
          Scan a repository
        </Link>
        .
      </p>
      {scans.ok ? (
        <DirectoryTable rows={scans.value.scans} />
      ) : (
        <p role="alert" className="rounded-md border border-block bg-surface p-4 text-sm break-words">
          {scans.error}
        </p>
      )}
    </div>
  );
}

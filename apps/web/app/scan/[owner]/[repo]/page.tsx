import type { Metadata } from "next";
import { ScanView } from "@/components/scan-view";

interface Props {
  params: Promise<{ owner: string; repo: string }>;
  searchParams: Promise<{ ref?: string }>;
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { owner, repo } = await params;
  return { title: `${owner}/${repo}: Tenon scan` };
}

export default async function ScanPage({ params, searchParams }: Props) {
  const { owner, repo } = await params;
  const { ref } = await searchParams;
  return <ScanView key={`${owner}/${repo}/${ref ?? ""}`} owner={owner} repo={repo} gitRef={ref} />;
}

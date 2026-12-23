"use client";

import { Check, Copy, Download } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { download } from "@/lib/download";
import { highlight, type Lang } from "@/lib/shiki";

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      toast.success(`Copied ${label}`);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      toast.error("The browser blocked the clipboard. Select the text and copy it.");
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      aria-label={`Copy ${label}`}
      className="flex items-center gap-1.5 rounded border border-line px-2 py-1 text-xs text-muted hover:border-line-strong hover:text-ink"
    >
      {copied ? <Check size={12} /> : <Copy size={12} />}
      Copy
    </button>
  );
}

/** Highlighted code. Shows the plain text until the highlighter is ready. */
export function Code({ code, lang }: { code: string; lang: Lang }) {
  const [result, setResult] = useState<{ code: string; html: string } | null>(null);
  useEffect(() => {
    let live = true;
    highlight(code, lang)
      .then((html) => live && setResult({ code, html }))
      .catch((error: unknown) => console.error("highlighting failed", error));
    return () => {
      live = false;
    };
  }, [code, lang]);

  return result?.code === code ? (
    <div dangerouslySetInnerHTML={{ __html: result.html }} />
  ) : (
    <pre className="shiki">{code}</pre>
  );
}

export function Snippet({
  title,
  code,
  lang,
  filename,
}: {
  title: string;
  code: string;
  lang: Lang;
  /** Offers the content as a file of this name. */
  filename?: string;
}) {
  return (
    <figure className="min-w-0 overflow-hidden rounded-md border border-line bg-surface">
      <figcaption className="flex items-center justify-between gap-3 border-b border-line px-3 py-1.5">
        <span className="min-w-0 truncate font-mono text-xs">{title}</span>
        <span className="flex shrink-0 gap-1.5">
          {filename && (
            <button
              type="button"
              onClick={() => download(filename, code)}
              className="flex items-center gap-1.5 rounded border border-line px-2 py-1 text-xs text-muted hover:border-line-strong hover:text-ink"
            >
              <Download size={12} />
              Download
            </button>
          )}
          <CopyButton text={code} label={title} />
        </span>
      </figcaption>
      <div className="max-h-112 overflow-y-auto" data-lenis-prevent>
        <Code code={code} lang={lang} />
      </div>
    </figure>
  );
}

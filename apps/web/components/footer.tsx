import { REPO } from "@/lib/nav";

export function SiteFooter() {
  return (
    <footer className="border-t border-line">
      <div className="mx-auto flex max-w-7xl flex-wrap items-baseline justify-between gap-x-6 gap-y-2 px-4 py-8 text-sm text-muted sm:px-6">
        <p>
          Tenon decides with fixed rules, signatures and parsers. No model sits in the security
          path.
        </p>
        <a href={REPO} className="text-ink underline">
          Source on GitHub
        </a>
      </div>
    </footer>
  );
}

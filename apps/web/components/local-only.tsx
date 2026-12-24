import { InstallLink } from "./install-link";

/** Shown by a hosted build wherever a feature needs the visitor's own machine. */
export function LocalOnly({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-w-0 rounded-md border border-line bg-surface p-4">
      <p className="text-sm">
        Live <code className="font-mono">tenon proxy</code> telemetry runs locally.
      </p>
      <p className="mt-1 max-w-prose text-sm text-muted">{children}</p>
      <p className="mt-2">
        <InstallLink />
      </p>
    </div>
  );
}

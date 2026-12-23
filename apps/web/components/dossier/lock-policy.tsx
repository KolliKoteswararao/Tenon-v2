import type { ScanPayload } from "@/lib/types";
import { Snippet } from "../code";

export function LockPolicy({ scan }: { scan: ScanPayload }) {
  const lock = scan.lock ? `${JSON.stringify(scan.lock, null, 2)}\n` : null;
  return (
    <div className="space-y-4">
      <p className="max-w-prose text-sm">
        Put both files next to your <code className="font-mono">.mcp.json</code>.{" "}
        <code className="font-mono">tenon proxy</code> reads them, and{" "}
        <code className="font-mono">tenon shield</code> takes the lockfile as{" "}
        <code className="font-mono">lock_file</code>. The policy starts in audit mode, which records
        and never blocks.
      </p>
      {lock ? (
        <>
          {!scan.lock_hash && (
            <p className="max-w-prose text-sm text-tainted">
              The tools are not pinned yet: a static scan cannot see what the server will answer. Run{" "}
              <code className="font-mono">tenon lock</code> to pin them.
            </p>
          )}
          <Snippet title="mcp-lock.json" filename="mcp-lock.json" code={lock} lang="json" />
        </>
      ) : (
        <p className="rounded-md border border-line bg-surface p-4 text-sm">
          No lockfile: this repository declares no MCP tools or servers.
        </p>
      )}
      <Snippet title="tenon.toml" filename="tenon.toml" code={scan.policy_toml} lang="toml" />
    </div>
  );
}

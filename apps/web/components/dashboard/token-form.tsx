"use client";

import { useState } from "react";
import { input } from "../connect/field";

/** The fallback when the web app cannot read `.tenon/bridge.token` itself. */
export function TokenForm({
  problem,
  onSubmit,
}: {
  problem: string | null;
  onSubmit: (token: string) => void;
}) {
  const [value, setValue] = useState("");
  return (
    <form
      className="min-w-0 rounded-md border border-tainted bg-surface p-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (value.trim()) onSubmit(value);
        setValue("");
      }}
    >
      <p className="text-sm break-words">
        A proxy is running, but this page is not connected to it, so held calls cannot be seen or
        answered here.
      </p>
      {problem && <p className="mt-1 font-mono text-xs break-all text-muted">{problem}</p>}
      <label className="mt-3 block text-sm">
        Bridge token, from <code className="font-mono">.tenon/bridge.token</code>
        <div className="mt-1.5 flex min-w-0 flex-wrap gap-2">
          <input
            type="password"
            value={value}
            onChange={(event) => setValue(event.target.value)}
            autoComplete="off"
            spellCheck={false}
            className={`${input} min-w-0 flex-1`}
          />
          <button
            type="submit"
            disabled={!value.trim()}
            className="rounded bg-ink px-3 py-1.5 text-sm text-paper disabled:opacity-50"
          >
            Connect
          </button>
        </div>
      </label>
    </form>
  );
}

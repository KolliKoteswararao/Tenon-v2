"use client";

import { useEffect, useState } from "react";
import { isPublicKey } from "@/lib/generators";
import { keyId, rotationToml, sha256Hex } from "@/lib/rotation";
import { supabase } from "@/lib/supabase";
import { CopyButton, Snippet } from "../code";
import { Field, input } from "../connect/field";

const COMMANDS = `# A new identity beside the current one. The secret stays in the file.
tenon keygen --out .tenon/client.next.key

# After the shield has the new entry, point tenon.toml at the new file:
#   [servers.<name>.shield]
#   key_file = ".tenon/client.next.key"
`;

function useKeyId(publicKey: string): string | null {
  const [kid, setKid] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    void keyId(publicKey).then((id) => live && setKid(id));
    return () => {
      live = false;
    };
  }, [publicKey]);
  return kid;
}

function KeyField({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const kid = useKeyId(value);
  return (
    <Field
      label={label}
      hint={
        kid ? `kid ${kid}` : value ? "64 hexadecimal characters" : "the public key, never the secret"
      }
    >
      <input
        className={input}
        value={value}
        onChange={(event) => onChange(event.target.value.trim())}
        spellCheck={false}
        autoComplete="off"
      />
    </Field>
  );
}

function Rotation() {
  const [clientId, setClientId] = useState("tenon-proxy");
  const [oldKey, setOldKey] = useState("");
  const [newKey, setNewKey] = useState("");
  const [graceHours, setGraceHours] = useState(24);
  const [compromised, setCompromised] = useState(false);
  const [now, setNow] = useState(0);
  useEffect(() => setNow(Date.now()), [oldKey, newKey, graceHours]);
  const toml = rotationToml({ clientId, oldKey, newKey, graceHours, compromised }, now);
  return (
    <section aria-labelledby="rotate-title" className="space-y-3">
      <h3 id="rotate-title" className="font-serif text-xl">
        Rotate a client key
      </h3>
      <Snippet title="terminal" code={COMMANDS} lang="bash" />
      <div className="grid gap-3 md:grid-cols-2">
        <KeyField label="Current public key" value={oldKey} onChange={setOldKey} />
        <KeyField label="New public key" value={newKey} onChange={setNewKey} />
        <Field label="Client id">
          <input
            className={input}
            value={clientId}
            onChange={(event) => setClientId(event.target.value)}
          />
        </Field>
        <Field label="Hours the old key stays valid">
          <input
            type="number"
            min={0}
            className={`${input} disabled:opacity-50`}
            value={graceHours}
            disabled={compromised}
            onChange={(event) => setGraceHours(Number(event.target.value))}
          />
        </Field>
      </div>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={compromised}
          onChange={(event) => setCompromised(event.target.checked)}
        />
        The old key leaked: refuse it immediately
      </label>
      {toml ? (
        <Snippet title="shield.toml (replace this client's entry)" code={toml} lang="toml" />
      ) : (
        <p className="text-sm text-muted">
          Enter two different public keys to get the shield.toml entry.
          {oldKey && newKey && isPublicKey(oldKey) && oldKey === newKey && " These are identical."}
        </p>
      )}
      <p className="text-xs text-muted">The shield reads it at start: restart it to apply.</p>
    </section>
  );
}

function IngestToken() {
  const [made, setMade] = useState<{ token: string; hash: string } | null>(null);
  const generate = async () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const token = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    setMade({ token, hash: await sha256Hex(new TextEncoder().encode(token)) });
  };
  return (
    <section aria-labelledby="token-title" className="space-y-2">
      <h3 id="token-title" className="font-serif text-xl">
        Receipt ingest token
      </h3>
      <p className="max-w-prose text-sm text-muted">
        CI and gateways use this to post receipts to the worker. It is generated in this browser and
        shown once; the worker is given only its hash.
      </p>
      <button
        type="button"
        onClick={generate}
        className="rounded border border-line-strong bg-surface px-3 py-1.5 text-sm hover:border-ink"
      >
        Generate token
      </button>
      {made &&
        (
          [
            ["Token, for the sender", made.token],
            ["Worker setting", `TENON_INGEST_TOKEN_SHA256=default:${made.hash}`],
          ] as const
        ).map(([label, value]) => (
          <div key={label} className="flex min-w-0 items-center gap-2">
            <span className="w-36 shrink-0 text-xs text-muted">{label}</span>
            <code className="min-w-0 flex-1 overflow-x-auto rounded-sm bg-sunken px-2 py-1 font-mono text-xs whitespace-nowrap">
              {value}
            </code>
            <CopyButton text={value} label={label} />
          </div>
        ))}
    </section>
  );
}

// Nothing in v1 writes `gateway_identities`. Set this once a backend of yours does.
const REGISTRY_WRITER = process.env.NEXT_PUBLIC_TENON_SUPABASE_WRITER === "1";

interface Identity {
  id: string;
  client_id: string;
  kind: string;
  kid: string;
  status: string;
  accept_until: string | null;
}

function Registry() {
  const [rows, setRows] = useState<Identity[] | null>(null);
  const [note, setNote] = useState<string>("Loading");
  useEffect(() => {
    const client = supabase();
    if (!client) {
      setNote(
        "Supabase is not configured. Set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY to see your organization's registered keys here.",
      );
      return;
    }
    void (async () => {
      const { data: session } = await client.auth.getSession();
      if (!session.session) return setNote("Sign in with GitHub to see your organization's keys.");
      const { data, error } = await client
        .from("gateway_identities")
        .select("id, client_id, kind, kid, status, accept_until")
        .order("created_at", { ascending: false });
      if (error) return setNote(`Supabase: ${error.message}`);
      setRows(data);
      setNote(data.length ? "" : "No keys are registered for your organizations.");
    })();
  }, []);
  return (
    <section aria-labelledby="registry-title" className="space-y-2">
      <h3 id="registry-title" className="font-serif text-xl">
        Registered keys
      </h3>
      <p className="max-w-prose text-xs text-muted">
        A record for your team. A shield trusts what its shield.toml says, not this table.
      </p>
      {note && <p className="max-w-prose text-sm break-words text-muted">{note}</p>}
      {rows && rows.length > 0 && (
        <ul className="divide-y divide-line rounded-md border border-line bg-surface">
          {rows.map((row) => (
            <li key={row.id} className="flex flex-wrap gap-x-4 gap-y-1 px-4 py-2 font-mono text-xs">
              <span>{row.client_id}</span>
              <span className="text-muted">{row.kind}</span>
              <span>kid {row.kid}</span>
              <span className={row.status === "revoked" ? "text-block-text" : ""}>
                {row.status}
              </span>
              {row.accept_until && (
                <span className="text-muted">
                  until {new Date(row.accept_until).toLocaleString()}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function Keys() {
  return (
    <div className="space-y-8">
      <Rotation />
      <IngestToken />
      {REGISTRY_WRITER && <Registry />}
    </div>
  );
}

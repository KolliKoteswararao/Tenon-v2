import { ShieldCheck, ShieldOff } from "lucide-react";
import Link from "next/link";
import type { Attestation, LockProof, TrustPage } from "@/lib/trust";
import { OwaspMatrix } from "../dossier/owasp-matrix";

const PHASE: Record<string, string> = {
  SYN: "The proxy signed who it is and the tool list it approved.",
  "SYN-ACK": "The shield signed the tool list the server offers now.",
  ACK: "The proxy compared the two and signed its acceptance.",
};

function Handshake({ attestation }: { attestation: Attestation }) {
  return (
    <>
      <p className="mt-2 max-w-prose text-sm text-muted">
        Run when you loaded this page, between a proxy and a shield inside the Tenon worker with
        keys made for this run. It shows the protocol working, not a remote deployment.
      </p>
      <ol className="mt-3 grid min-w-0 gap-2 md:grid-cols-3">
        {attestation.steps.map((step) => (
          <li key={step.phase} className="min-w-0 rounded-md border border-line bg-surface p-3">
            <p className="flex items-center justify-between gap-2 font-mono text-xs">
              <span>{step.phase}</span>
              <span className="text-clean">signature verified</span>
            </p>
            <p className="mt-1 text-sm">{PHASE[step.phase]}</p>
            <p className="mt-2 font-mono text-[11px] break-all text-muted">
              kid {step.kid} · sig {step.signature.slice(0, 32)}
            </p>
          </li>
        ))}
      </ol>
      <p className="mt-2 font-mono text-xs break-all text-muted">
        session {attestation.session_id} · shield key {attestation.server_public_key} ·{" "}
        {new Date(attestation.attested_at_ms).toISOString()}
      </p>
    </>
  );
}

function Lock({ lock }: { lock: LockProof }) {
  const matches = lock.computed === lock.lockHash;
  return (
    <figure className="min-w-0 overflow-hidden rounded-md border border-line bg-surface">
      <figcaption className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2">
        <span className="font-mono text-xs break-all">mcp-lock.json · {lock.server}</span>
        <span
          className={`rounded-sm border px-1.5 text-xs ${
            matches ? "border-clean text-clean" : "border-block text-block-text"
          }`}
        >
          {matches ? "Digest matches" : "Digest MISMATCH"}
        </span>
      </figcaption>
      <dl className="divide-y divide-line">
        {lock.tools.map(([name, hash]) => (
          <div key={name} className="grid min-w-0 gap-x-4 px-4 py-2 sm:grid-cols-[10rem_minmax(0,1fr)]">
            <dt className="font-mono text-xs break-all">{name}</dt>
            <dd className="font-mono text-xs break-all text-muted">{hash}</dd>
          </div>
        ))}
      </dl>
      <div className="space-y-1 border-t border-line bg-sunken px-4 py-2 font-mono text-[11px] break-all">
        <p>published lock hash {lock.lockHash}</p>
        <p>recomputed here&nbsp;&nbsp;&nbsp;&nbsp; {lock.computed}</p>
        {lock.recordedAt && <p className="text-muted">recorded {lock.recordedAt}</p>}
      </div>
    </figure>
  );
}

export function TrustView({ page }: { page: TrustPage }) {
  const attested = page.attestation !== null;
  const Icon = attested ? ShieldCheck : ShieldOff;
  return (
    <div className="space-y-10">
      <header>
        <p className="text-xs text-muted">{attested ? "Verified MCP Trust Center" : "MCP Trust Center"}</p>
        <h1 className="mt-1 font-serif text-4xl break-words sm:text-5xl">{page.name}</h1>
        <p className="mt-2 max-w-prose text-muted">{page.description}</p>
        <p
          className={`mt-4 inline-flex items-center gap-2 rounded-sm border px-2.5 py-1 text-sm ${
            attested ? "border-clean text-clean" : "border-line-strong text-muted"
          }`}
        >
          <Icon size={15} strokeWidth={1.5} />
          {attested ? "3-Way Handshake attested" : "No public handshake attestation"}
          {page.demo && " (demo)"}
        </p>
        {page.problems.map((problem) => (
          <p key={problem} role="alert" className="mt-2 text-sm break-words text-block-text">
            {problem}
          </p>
        ))}
      </header>

      <section aria-labelledby="attest-title">
        <h2 id="attest-title" className="font-serif text-2xl">
          Handshake
        </h2>
        {page.attestation ? (
          <Handshake attestation={page.attestation} />
        ) : (
          <p className="mt-2 max-w-prose text-sm text-muted">
            {page.attestationNote ?? "No attestation could be produced."}
          </p>
        )}
      </section>

      {page.scorecards.length === 0 ? (
        <p className="text-sm text-muted">No published scan yet.</p>
      ) : (
        page.scorecards.map((card) => (
          <section key={card.repository} className="min-w-0 space-y-2">
            <p className="flex flex-wrap items-center gap-x-3 font-mono text-sm break-all">
              {card.link ? (
                <Link href={card.link} className="underline">
                  {card.repository}
                </Link>
              ) : (
                card.repository
              )}
              <span className="text-muted">
                grade {card.grade ?? "?"} · {card.score ?? "?"}/100
                {card.scannedAt && ` · ${card.scannedAt.slice(0, 10)}`}
              </span>
            </p>
            <OwaspMatrix matrix={card.matrix} />
          </section>
        ))
      )}

      <section aria-labelledby="lock-title" className="space-y-3">
        <h2 id="lock-title" className="font-serif text-2xl">
          Lockfile integrity
        </h2>
        {page.locks.length === 0 ? (
          <p className="text-sm text-muted">No lockfile snapshot is published.</p>
        ) : (
          page.locks.map((lock) => <Lock key={lock.server} lock={lock} />)
        )}
      </section>
    </div>
  );
}

"use client";

import { useState } from "react";
import { HOSTED } from "@/lib/config";
import { isWebhookUrl, payload, SAMPLE_ALERT, type Service } from "@/lib/webhook";
import { Snippet } from "../code";
import { Field, input } from "../connect/field";

export function Alerts() {
  const [service, setService] = useState<Service>("slack");
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const [sending, setSending] = useState(false);
  const valid = isWebhookUrl(service, url);

  const send = async (event: React.FormEvent) => {
    event.preventDefault();
    setSending(true);
    setResult(null);
    try {
      const response = await fetch("/api/webhook", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ service, url }),
      });
      const body = (await response.json()) as { error?: string };
      setResult(
        response.ok
          ? { ok: true, text: "Delivered. Check the channel." }
          : { ok: false, text: body.error ?? `The web app answered ${response.status}` },
      );
    } catch {
      setResult({ ok: false, text: "Could not reach the web app's own server." });
    }
    setSending(false);
  };

  const picker = (
    <fieldset className="flex gap-4 text-sm">
      <legend className="sr-only">Service</legend>
      {(["slack", "discord"] as const).map((id) => (
        <label key={id} className="flex items-center gap-2">
          <input
            type="radio"
            name="service"
            checked={service === id}
            onChange={() => {
              setService(id);
              setResult(null);
            }}
          />
          {id === "slack" ? "Slack" : "Discord"}
        </label>
      ))}
    </fieldset>
  );
  const preview = (
    <div className="min-w-0">
      <Snippet
        title="Payload"
        lang="json"
        code={JSON.stringify(payload(service, SAMPLE_ALERT, true), null, 2)}
      />
    </div>
  );

  // The test route refuses every caller that is not on this machine, so a
  // hosted page does not ask for a webhook it could only throw away.
  if (HOSTED) {
    return (
      <div className="grid min-w-0 gap-6 lg:grid-cols-2">
        <div className="min-w-0 space-y-3">
          <p className="max-w-prose text-sm">
            Test alerts work only in the web app on your own machine.
          </p>
          <p className="max-w-prose text-sm text-muted">
            Tenon does not send alerts on its own yet. A test would send this body.
          </p>
          {picker}
        </div>
        {preview}
      </div>
    );
  }

  return (
    <div className="grid min-w-0 gap-6 lg:grid-cols-2">
      <form onSubmit={send} className="min-w-0 space-y-3">
        <p className="max-w-prose text-sm text-muted">
          Check that an incoming webhook reaches your channel and see the exact body Tenon sends.
          Tenon does not send alerts on its own yet.
        </p>
        {picker}
        <Field
          label="Incoming webhook URL"
          hint={
            service === "slack"
              ? "https://hooks.slack.com/services/..."
              : "https://discord.com/api/webhooks/..."
          }
        >
          <input
            type="password"
            className={input}
            value={url}
            onChange={(event) => setUrl(event.target.value.trim())}
            autoComplete="off"
          />
        </Field>
        {url && !valid && (
          <p className="text-xs text-block-text">That is not a {service} webhook address.</p>
        )}
        <button
          type="submit"
          disabled={!valid || sending}
          className="rounded bg-ink px-3 py-1.5 text-sm text-paper disabled:opacity-50"
        >
          {sending ? "Sending" : "Send test alert"}
        </button>
        {result && (
          <p role="status" className={`text-sm ${result.ok ? "text-clean" : "text-block-text"}`}>
            {result.text}
          </p>
        )}
      </form>
      {preview}
    </div>
  );
}

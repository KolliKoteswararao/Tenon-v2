import assert from "node:assert/strict";
import { test } from "node:test";
import { isWebhookUrl, payload, SAMPLE_ALERT } from "./webhook.ts";

test("only the named service's webhook addresses are accepted", () => {
  assert.ok(isWebhookUrl("slack", "https://hooks.slack.com/services/T0/B0/abc"));
  assert.ok(isWebhookUrl("discord", "https://discord.com/api/webhooks/1/a-b_c"));
  for (const [service, url] of [
    ["slack", "http://hooks.slack.com/services/T0/B0/abc"],
    ["slack", "https://hooks.slack.com.evil.test/services/T0"],
    ["slack", "https://user@hooks.slack.com/services/T0"],
    ["slack", "https://127.0.0.1/services/T0"],
    ["slack", "https://hooks.slack.com:8443/services/T0"],
    ["discord", "https://hooks.slack.com/services/T0"],
    ["discord", "https://discord.com/api/users/@me"],
    ["discord", "not a url"],
  ] as const) {
    assert.ok(!isWebhookUrl(service, url), url);
  }
});

test("an alert cannot ping a channel", () => {
  const hostile = { ...SAMPLE_ALERT, tool: "@everyone <!channel>" };
  const discord = payload("discord", hostile, false);
  assert.deepEqual(discord.allowed_mentions, { parse: [] });
  assert.ok(!JSON.stringify(payload("slack", hostile, true)).includes("mrkdwn"));
});

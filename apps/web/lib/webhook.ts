// Slack and Discord alert bodies, and the only addresses a test may be sent to.

export type Service = "slack" | "discord";

export interface Alert {
  decision: "BLOCK" | "HOLD" | "RST";
  tool: string;
  server: string;
  reason: string;
  session: string;
}

export const SAMPLE_ALERT: Alert = {
  decision: "BLOCK",
  tool: "write_file",
  server: "filesystem",
  reason: "path `~/.bashrc` is protected",
  session: "sample",
};

const HOSTS: Record<Service, { hosts: string[]; path: RegExp }> = {
  slack: { hosts: ["hooks.slack.com"], path: /^\/services\/[A-Za-z0-9/_-]+$/ },
  discord: {
    hosts: ["discord.com", "discordapp.com"],
    path: /^\/api\/webhooks\/\d+\/[A-Za-z0-9._-]+$/,
  },
};

/** A test request leaves this machine, so it may only go to the service named. */
export function isWebhookUrl(service: Service, text: string): boolean {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return false;
  }
  const rule = HOSTS[service];
  return (
    url.protocol === "https:" &&
    url.port === "" &&
    url.username === "" &&
    url.password === "" &&
    rule.hosts.includes(url.hostname) &&
    rule.path.test(url.pathname)
  );
}

export function payload(service: Service, alert: Alert, test: boolean): Record<string, unknown> {
  const title = `${test ? "[test] " : ""}Tenon ${alert.decision}: ${alert.tool} on ${alert.server}`;
  const detail = `${alert.reason}\nsession ${alert.session}`;
  if (service === "slack") {
    // `plain_text` so a hostile tool name cannot format or mention anyone.
    return {
      text: title,
      blocks: [
        { type: "header", text: { type: "plain_text", text: title.slice(0, 150) } },
        { type: "section", text: { type: "plain_text", text: detail.slice(0, 3000) } },
      ],
    };
  }
  return {
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: title.slice(0, 256),
        description: detail.slice(0, 4096),
        color: alert.decision === "HOLD" ? 0xb45309 : 0xd94414,
      },
    ],
  };
}

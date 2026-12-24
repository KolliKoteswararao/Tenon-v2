"use client";

import { Command } from "cmdk";
import { useRouter } from "next/navigation";
import { FIXTURE_OWNER, FIXTURES } from "@/lib/config";
import { LINKS } from "@/lib/nav";
import { SCENARIOS } from "@/lib/scenarios";
import { useApp } from "./providers";

export function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const app = useApp();
  const router = useRouter();
  const then = (action: () => void) => () => {
    onOpenChange(false);
    action();
  };

  return (
    <Command.Dialog
      open={open}
      onOpenChange={onOpenChange}
      label="Command palette"
      className="overflow-hidden rounded-md border border-line-strong bg-surface text-ink"
    >
      <Command.Input
        placeholder="Run an attack, scan a fixture, go to a page"
        className="w-full border-b border-line bg-transparent px-4 py-3 text-sm outline-none placeholder:text-muted"
      />
      <Command.List className="max-h-[50vh] overflow-y-auto p-1.5" data-lenis-prevent>
        <Command.Empty className="px-3 py-6 text-sm text-muted">No matching command.</Command.Empty>
        <Command.Group heading="Watch an attack being stopped">
          {SCENARIOS.map((s) => (
            <Command.Item key={s.id} onSelect={then(() => app.runScenario(s.id))}>
              {s.label}
            </Command.Item>
          ))}
        </Command.Group>
        <Command.Group heading="Scan">
          <Command.Item onSelect={then(app.pasteConfig)}>Paste an .mcp.json</Command.Item>
          {FIXTURES.map((name) => (
            <Command.Item
              key={name}
              onSelect={then(() => router.push(`/scan/${FIXTURE_OWNER}/${name}`))}
            >
              Scan fixture {name}
            </Command.Item>
          ))}
        </Command.Group>
        <Command.Group heading="Go to">
          {LINKS.map((link) => (
            <Command.Item key={link.href} onSelect={then(() => router.push(link.href))}>
              {link.label}
            </Command.Item>
          ))}
        </Command.Group>
        <Command.Group heading="Preferences">
          <Command.Item onSelect={then(app.openConnect)}>Connect GitHub</Command.Item>
          <Command.Item onSelect={then(app.toggleTheme)}>Switch light or dark theme</Command.Item>
        </Command.Group>
      </Command.List>
    </Command.Dialog>
  );
}

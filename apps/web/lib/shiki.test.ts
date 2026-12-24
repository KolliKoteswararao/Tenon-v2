import assert from "node:assert/strict";
import { test } from "node:test";
import { highlight } from "./shiki.ts";

const luminance = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((at) => {
    const value = parseInt(hex.slice(at, at + 2), 16) / 255;
    return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
};
const contrast = (a: string, b: string) => {
  const [low, high] = [luminance(a), luminance(b)].sort((x, y) => x - y);
  return (high! + 0.05) / (low! + 0.05);
};

// `--surface` in globals.css: what a code block sits on.
const SURFACE = { light: "#fdfcfa", dark: "#101216" };

async function assertReadable(code: string, lang: Parameters<typeof highlight>[1]) {
  const html = await highlight(code, lang);
  for (const [theme, surface] of Object.entries(SURFACE)) {
    const colors = [...html.matchAll(new RegExp(`--shiki-${theme}:(#[0-9a-fA-F]{6})`, "g"))].map(
      (match) => match[1]!,
    );
    assert.ok(colors.length > 0, `${lang} ${theme}`);
    for (const color of colors) {
      assert.ok(contrast(color, surface) >= 4.5, `${lang} ${theme}: ${color} on ${surface}`);
    }
  }
}

test("shell comments and commands stay readable in both themes", async () => {
  await assertReadable("tenon undo --last 1  # take one back", "bash");
});

// A finding shows the line it flagged and its patch, so every word colour a
// language can produce has to be readable, not only the common ones.
test("flagged code and patches stay readable in both themes", async () => {
  await assertReadable(
    'export const run = async (args: { ref: string }) => exec(`git checkout ${args.ref}`); // bad',
    "typescript",
  );
  await assertReadable("server.tool('a', async ({ cmd }) => { return eval(cmd) })", "javascript");
  await assertReadable("def run(cmd: str) -> None:\n    subprocess.run(cmd, shell=True)", "python");
  await assertReadable('func run(cmd string) error { return exec.Command("sh", "-c", cmd).Run() }', "go");
  await assertReadable('pub fn run(cmd: &str) -> bool { Command::new(cmd).status().is_ok() }', "rust");
  await assertReadable("--- a/x.ts\n+++ b/x.ts\n@@ -1 +1 @@\n-exec(cmd)\n+execFile(bin, [arg])", "diff");
  await assertReadable('{ "mcpServers": { "a": { "args": [1, true, null] } } }', "json");
  await assertReadable('[lanes]\nwrite_file = "L1"  # note\ncount = 2', "toml");
  await assertReadable("on: [push]\njobs:\n  scan:\n    runs-on: ubuntu-latest # note", "yaml");
});

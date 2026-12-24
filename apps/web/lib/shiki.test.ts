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

test("shell comments and commands stay readable in both themes", async () => {
  const html = await highlight("tenon undo --last 1  # take one back", "bash");
  for (const [theme, surface] of Object.entries(SURFACE)) {
    const colors = [...html.matchAll(new RegExp(`--shiki-${theme}:(#[0-9a-fA-F]{6})`, "g"))].map(
      (match) => match[1]!,
    );
    assert.ok(colors.length > 2, theme);
    for (const color of colors) {
      assert.ok(contrast(color, surface) >= 4.5, `${theme}: ${color} on ${surface}`);
    }
  }
});

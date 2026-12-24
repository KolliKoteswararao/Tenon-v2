import { createHighlighterCore, type HighlighterCore } from "shiki/core";
import { createJavaScriptRegexEngine } from "shiki/engine/javascript";

export type Lang =
  | "json"
  | "bash"
  | "toml"
  | "yaml"
  | "diff"
  | "typescript"
  | "javascript"
  | "python"
  | "go"
  | "rust"
  | "text";

const BY_EXTENSION: Record<string, Lang> = {
  ts: "typescript",
  tsx: "typescript",
  mts: "typescript",
  cts: "typescript",
  js: "javascript",
  jsx: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  py: "python",
  go: "go",
  rs: "rust",
  json: "json",
  toml: "toml",
  yaml: "yaml",
  yml: "yaml",
  sh: "bash",
};

export function langOf(path: string): Lang {
  return BY_EXTENSION[path.slice(path.lastIndexOf(".") + 1).toLowerCase()] ?? "text";
}

// One highlighter per JavaScript realm, kept on `globalThis` so hot reloads and
// repeated renders never pay the load again.
const store = globalThis as typeof globalThis & { __tenonShiki?: Promise<HighlighterCore> };

function highlighter(): Promise<HighlighterCore> {
  store.__tenonShiki ??= createHighlighterCore({
    themes: [import("shiki/themes/github-light.mjs"), import("shiki/themes/github-dark.mjs")],
    langs: [
      import("shiki/langs/json.mjs"),
      import("shiki/langs/bash.mjs"),
      import("shiki/langs/toml.mjs"),
      import("shiki/langs/yaml.mjs"),
      import("shiki/langs/diff.mjs"),
      import("shiki/langs/typescript.mjs"),
      import("shiki/langs/javascript.mjs"),
      import("shiki/langs/python.mjs"),
      import("shiki/langs/go.mjs"),
      import("shiki/langs/rust.mjs"),
    ],
    engine: createJavaScriptRegexEngine(),
  });
  return store.__tenonShiki;
}

export async function highlight(code: string, lang: Lang): Promise<string> {
  return (await highlighter()).codeToHtml(code, {
    lang,
    themes: { light: "github-light", dark: "github-dark" },
    defaultColor: false,
    // Theme colours under 4.5:1 on our surfaces: comment grey on obsidian, and
    // keyword red and parameter orange on paper.
    colorReplacements: {
      "github-light": { "#d73a49": "#cf222e", "#e36209": "#953800" },
      "github-dark": { "#6a737d": "#8b949e" },
    },
  });
}

import { createHighlighterCore, type HighlighterCore } from "shiki/core";
import { createJavaScriptRegexEngine } from "shiki/engine/javascript";

export type Lang = "json" | "bash" | "toml" | "yaml";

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
  });
}

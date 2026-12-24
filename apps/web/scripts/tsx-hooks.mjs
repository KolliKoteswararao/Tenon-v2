// Test-only module hooks: let `node --test` import the app's components. They are
// compiled with the TypeScript already installed, and `@/` and extensionless
// imports resolve the way Next resolves them.

import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = new URL("../", import.meta.url).href;
const ours = (url) => url.startsWith(root) && !url.includes("/node_modules/");

export async function resolve(specifier, context, nextResolve) {
  let base = null;
  if (specifier.startsWith("@/")) base = new URL(specifier.slice(2), root);
  else if (specifier.startsWith(".") && context.parentURL && ours(context.parentURL)) {
    base = new URL(specifier, context.parentURL);
  }
  if (base) {
    const found = [".ts", ".tsx", ""]
      .map((extension) => new URL(base.href + extension))
      .find((url) => /\.(tsx?|mjs|json)$/.test(url.pathname) && existsSync(url));
    if (found) return { url: found.href, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
  if (!ours(url) || !/\.tsx?$/.test(url)) return nextLoad(url, context);
  const { outputText } = ts.transpileModule(await readFile(new URL(url), "utf8"), {
    fileName: fileURLToPath(url),
    compilerOptions: {
      jsx: ts.JsxEmit.ReactJSX,
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
  });
  return { format: "module", source: outputText, shortCircuit: true };
}

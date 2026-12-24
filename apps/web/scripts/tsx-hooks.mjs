// Test-only module hooks: let `node --test` import the app's components. They are
// compiled with the TypeScript already installed, and `@/` and extensionless
// imports resolve the way Next resolves them.

import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = new URL("../", import.meta.url).href;
const ours = (url) => url.startsWith(root) && !url.includes("/node_modules/");

/** `next/link` is CommonJS, so a plain import gives the exports object, not the component. */
const LINK_SHIM = `import link from "${new URL("node_modules/next/link.js", root).href}";
export default link.default ?? link;`;

export async function resolve(specifier, context, nextResolve) {
  if (specifier === "next/link") return { url: "tenon-test:next-link", shortCircuit: true };
  // Next has no "exports" map, so Node needs the file name its bundler guesses.
  if (/^next\/[\w/.-]+$/.test(specifier) && !specifier.endsWith(".js")) {
    return nextResolve(`${specifier}.js`, context);
  }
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
  if (url === "tenon-test:next-link") {
    return { format: "module", source: LINK_SHIM, shortCircuit: true };
  }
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

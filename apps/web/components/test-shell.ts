// Test only: renders components inside the providers and router they expect.
// Import it after `register`ing scripts/tsx-hooks.mjs and setting the mode.
import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const { AppRouterContext } = await import("next/dist/shared/lib/app-router-context.shared-runtime.js");
const { PathnameContext } = await import(
  "next/dist/shared/lib/hooks-client-context.shared-runtime.js"
);
const { Providers } = await import("./providers.tsx");

export { createElement };

const nothing = () => {};
const router = {
  push: nothing,
  replace: nothing,
  refresh: nothing,
  back: nothing,
  forward: nothing,
  prefetch: nothing,
};

export function inShell(child: ReactNode): string {
  return renderToStaticMarkup(
    createElement(
      AppRouterContext.Provider,
      { value: router },
      createElement(
        PathnameContext.Provider,
        { value: "/" },
        createElement(Providers, null, child),
      ),
    ),
  );
}

/** The words a reader gets, without the tags. */
export const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

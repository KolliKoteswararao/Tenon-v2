"use client";

import Lenis from "lenis";
import { MotionConfig } from "motion/react";
import { usePathname, useRouter } from "next/navigation";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Toaster } from "sonner";
import type { Connection } from "@/lib/github";
import type { ScenarioId } from "@/lib/types";
import { CommandPalette } from "./command-palette";
import { ConnectGitHub } from "./connect-github";

export type HeroTab = "repo" | "config";
export type Theme = "light" | "dark";

interface App {
  theme: Theme;
  toggleTheme: () => void;
  heroTab: HeroTab;
  setHeroTab: (tab: HeroTab) => void;
  /** A scenario someone asked to watch; `nonce` makes repeat requests count. */
  request: { id: ScenarioId; nonce: number } | null;
  runScenario: (id: ScenarioId) => void;
  pasteConfig: () => void;
  openPalette: () => void;
  openConnect: () => void;
  account: Connection["account"] | null;
  /** The GitHub connection, shared by the dialog and the connectors page. */
  connection: Connection | null;
  setConnection: (connection: Connection | null) => void;
}

const Context = createContext<App | null>(null);

export function useApp(): App {
  const app = useContext(Context);
  if (!app) throw new Error("useApp must be used inside <Providers>");
  return app;
}

export function Providers({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [theme, setTheme] = useState<Theme>("light");
  const [heroTab, setHeroTab] = useState<HeroTab>("repo");
  const [request, setRequest] = useState<App["request"]>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [connectOpen, setConnectOpen] = useState(false);
  const [connection, setConnection] = useState<Connection | null>(null);
  const lenis = useRef<Lenis | null>(null);

  useEffect(() => {
    setTheme(document.documentElement.dataset.theme === "dark" ? "dark" : "light");
  }, []);

  useEffect(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const instance = new Lenis({ autoRaf: true, anchors: { offset: -64 } });
    lenis.current = instance;
    return () => {
      instance.destroy();
      lenis.current = null;
    };
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() === "k" && (event.metaKey || event.ctrlKey)) {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);

  const toggleTheme = useCallback(() => {
    const next: Theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("tenon-theme", next);
    } catch {
      // Storage can be unavailable; the choice then lasts for this page.
    }
    setTheme(next);
  }, []);

  const goTo = useCallback(
    (id: string) => {
      if (pathname !== "/") {
        router.push(`/#${id}`);
        return;
      }
      const target = document.getElementById(id);
      if (!target) return;
      if (lenis.current) lenis.current.scrollTo(target, { offset: -64 });
      else target.scrollIntoView();
    },
    [pathname, router],
  );

  const app = useMemo<App>(
    () => ({
      theme,
      toggleTheme,
      heroTab,
      setHeroTab,
      request,
      runScenario: (id) => {
        setRequest((previous) => ({ id, nonce: (previous?.nonce ?? 0) + 1 }));
        goTo("how-it-works");
      },
      pasteConfig: () => {
        setHeroTab("config");
        goTo("scan");
      },
      openPalette: () => setPaletteOpen(true),
      openConnect: () => setConnectOpen(true),
      account: connection?.account ?? null,
      connection,
      setConnection,
    }),
    [theme, toggleTheme, heroTab, request, goTo, connection],
  );

  return (
    <Context.Provider value={app}>
      <MotionConfig reducedMotion="user">
        {children}
        <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
        <ConnectGitHub open={connectOpen} onClose={() => setConnectOpen(false)} />
        <Toaster
          theme={theme}
          position="bottom-right"
          toastOptions={{
            style: {
              background: "var(--surface)",
              border: "1px solid var(--line-strong)",
              color: "var(--ink)",
              borderRadius: 6,
              fontFamily: "var(--font-sans)",
            },
          }}
        />
      </MotionConfig>
    </Context.Provider>
  );
}

"use client";

import { FolderGit2, Menu, Moon, Sun, X } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { LINKS } from "@/lib/nav";
import { useApp } from "./providers";

const square =
  "grid size-8 place-items-center rounded border border-line hover:border-line-strong hover:bg-surface";

export function TopBar() {
  const { toggleTheme, openPalette, openConnect, account } = useApp();
  const pathname = usePathname();
  const [menu, setMenu] = useState(false);
  useEffect(() => setMenu(false), [pathname]);

  return (
    <header className="sticky top-0 z-40 border-b border-line bg-paper/95">
      <div className="mx-auto flex h-14 max-w-7xl items-center gap-3 px-4 sm:px-6">
        <Link href="/" className="flex items-center gap-2">
          {/* A tenon seated in its mortise. */}
          <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true">
            <path
              d="M1 1h18v6h-6v6h6v6H1v-6h6V7H1z"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
            />
          </svg>
          <span className="font-serif text-2xl leading-none">Tenon</span>
        </Link>
        <nav aria-label="Main" className="ml-4 hidden items-center gap-5 text-sm lg:flex">
          {LINKS.map((link) => (
            <Link key={link.href} href={link.href} className="text-muted hover:text-ink">
              {link.label}
            </Link>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-2">
          <button
            type="button"
            onClick={openPalette}
            className="hidden h-8 items-center gap-2 rounded border border-line px-2.5 font-mono text-xs text-muted hover:border-line-strong hover:text-ink sm:flex"
            aria-label="Open command palette"
          >
            ⌘K
          </button>
          <button type="button" onClick={toggleTheme} className={square} aria-label="Switch theme">
            <Sun size={15} strokeWidth={1.5} className="hidden in-data-[theme=dark]:block" />
            <Moon size={15} strokeWidth={1.5} className="in-data-[theme=dark]:hidden" />
          </button>
          <button
            type="button"
            onClick={openConnect}
            className="flex h-8 items-center gap-2 rounded border border-line-strong px-3 text-sm whitespace-nowrap hover:border-ink hover:bg-surface"
          >
            {account ? (
              <>
                <Image
                  src={account.avatar_url}
                  alt=""
                  width={18}
                  height={18}
                  className="rounded-full"
                />
                <span className="max-w-24 truncate">{account.login}</span>
              </>
            ) : (
              <>
                <FolderGit2 size={15} strokeWidth={1.5} />
                <span>
                  List<span className="hidden sm:inline"> my</span> repos
                </span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => setMenu((open) => !open)}
            className={`${square} lg:hidden`}
            aria-expanded={menu}
            aria-label="Menu"
          >
            {menu ? <X size={15} /> : <Menu size={15} />}
          </button>
        </div>
      </div>
      {/* Over the page, not in it: in the flow, closing the menu after a section
          link was measured left the scroll past the section by the menu's height. */}
      {menu && (
        <nav
          aria-label="Mobile"
          className="absolute inset-x-0 top-full border-y border-line bg-paper px-4 py-2 lg:hidden"
        >
          {LINKS.map((link) => (
            <Link
              key={link.href}
              href={link.href}
              onClick={() => setMenu(false)}
              className="block py-2.5 text-sm"
            >
              {link.label}
            </Link>
          ))}
        </nav>
      )}
    </header>
  );
}

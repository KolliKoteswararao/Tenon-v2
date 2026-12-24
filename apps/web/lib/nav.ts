/** Where the source lives, and what `cargo install --git` builds from. */
export const REPO = "https://github.com/KolliKoteswararao/Tenon-v2";
/** The same, as Docker needs it: without `.git` it reads a URL as a download. */
export const REPO_GIT = `${REPO}.git`;

/** The site's pages and sections, as the top bar and ⌘K list them. */
export const LINKS = [
  { href: "/#how-it-works", label: "How It Works" },
  { href: "/#undo", label: "Undo" },
  { href: "/connect", label: "Connectors" },
  { href: "/directory", label: "Directory" },
  { href: "/trust", label: "Trust Center" },
  { href: "/dashboard", label: "Dashboard" },
  { href: REPO, label: "GitHub" },
];

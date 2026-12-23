import type { Metadata } from "next";
import { Geist, Instrument_Serif, JetBrains_Mono } from "next/font/google";
import { Providers } from "@/components/providers";
import { TopBar } from "@/components/top-bar";
import "./globals.css";

const geist = Geist({ subsets: ["latin"], variable: "--font-geist" });
const instrument = Instrument_Serif({
  subsets: ["latin"],
  weight: "400",
  variable: "--font-instrument",
});
const jetbrains = JetBrains_Mono({ subsets: ["latin"], variable: "--font-jetbrains" });

export const metadata: Metadata = {
  title: "Tenon: the trust layer for MCP and AI agents",
  description:
    "Deterministic scanning, a client proxy and a server shield for Model Context Protocol traffic.",
};

// Applies the stored theme before first paint so the page never flashes.
const themeScript = `try{var t=localStorage.getItem("tenon-theme")||(matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.dataset.theme=t}catch(e){}`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      suppressHydrationWarning
      className={`${geist.variable} ${instrument.variable} ${jetbrains.variable}`}
    >
      <body>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
        <Providers>
          <TopBar />
          <main>{children}</main>
          <footer className="border-t border-line">
            <p className="mx-auto max-w-7xl px-4 py-8 text-sm text-muted sm:px-6">
              Tenon decides with fixed rules, signatures and parsers. No model sits in the security
              path.
            </p>
          </footer>
        </Providers>
      </body>
    </html>
  );
}

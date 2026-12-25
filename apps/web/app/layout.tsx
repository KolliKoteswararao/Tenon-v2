import type { Metadata } from "next";
import { Geist, Instrument_Serif, JetBrains_Mono } from "next/font/google";
import { Analytics } from "@vercel/analytics/next";
import { SiteFooter } from "@/components/footer";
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

// The preview image and icon are files beside this one. Pages inherit these
// tags and fill the preview's title in from their own.
export const metadata: Metadata = {
  metadataBase: new URL("https://tenon-v2.vercel.app"),
  title: "Tenon: security scanner and undo for MCP agent tools",
  description:
    "Scan a public MCP server free in your browser. Then run a local proxy that copies files before MCP tools change them, so you can undo. Open source.",
  openGraph: { type: "website", siteName: "Tenon" },
  twitter: { card: "summary_large_image" },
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
          <SiteFooter />
        </Providers>
        <Analytics />
      </body>
    </html>
  );
}

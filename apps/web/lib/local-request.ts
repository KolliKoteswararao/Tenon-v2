// Guards the routes that act on this machine: they answer only a page that was
// itself loaded from a loopback address. `Host` defeats DNS rebinding and the
// fetch metadata defeats other sites.

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

export function isLocalRequest(headers: Headers): boolean {
  const host = headers.get("host");
  if (!host || !LOOPBACK.has(host.replace(/:\d+$/, ""))) return false;
  const origin = headers.get("origin");
  if (origin && origin !== `http://${host}` && origin !== `https://${host}`) return false;
  const site = headers.get("sec-fetch-site");
  return !site || site === "same-origin" || site === "none";
}

import dns from "node:dns/promises";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return -1;
  }
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

function parseIpv6Hextets(raw: string): number[] | null {
  let working = raw;
  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:169.254.169.254) into two hex hextets
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1) {
    const tail = working.slice(lastColon + 1);
    if (tail.includes(".")) {
      if (!net.isIPv4(tail)) return null;
      const v4 = ipv4ToInt(tail);
      if (v4 < 0) return null;
      const hi = (v4 >>> 16).toString(16);
      const lo = (v4 & 0xffff).toString(16);
      working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
    }
  }

  const dblIdx = working.indexOf("::");
  let parts: string[];
  if (dblIdx !== -1) {
    if (working.indexOf("::", dblIdx + 1) !== -1) return null;
    const left = working.slice(0, dblIdx).split(":").filter(Boolean);
    const right = working.slice(dblIdx + 2).split(":").filter(Boolean);
    const fill = 8 - left.length - right.length;
    if (fill < 0) return null;
    parts = [...left, ...Array<string>(fill).fill("0"), ...right];
  } else {
    parts = working.split(":");
  }

  if (parts.length !== 8) return null;
  const hextets: number[] = [];
  for (const part of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    hextets.push(Number.parseInt(part, 16));
  }
  return hextets;
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, "").split("%")[0]!.toLowerCase();

  if (net.isIPv4(clean)) {
    const n = ipv4ToInt(clean);
    if (n < 0) return true;
    // 0.0.0.0/8 (current network)
    if ((n & 0xff000000) >>> 0 === 0x00000000) return true;
    // 10.0.0.0/8 (RFC 1918)
    if ((n & 0xff000000) >>> 0 === 0x0a000000) return true;
    // 100.64.0.0/10 (CGNAT / Shared Address Space)
    if ((n & 0xffc00000) >>> 0 === 0x64400000) return true;
    // 127.0.0.0/8 (Loopback)
    if ((n & 0xff000000) >>> 0 === 0x7f000000) return true;
    // 169.254.0.0/16 (Link-local & Cloud Metadata 169.254.169.254)
    if ((n & 0xffff0000) >>> 0 === 0xa9fe0000) return true;
    // 172.16.0.0/12 (RFC 1918)
    if ((n & 0xfff00000) >>> 0 === 0xac100000) return true;
    // 192.168.0.0/16 (RFC 1918)
    if ((n & 0xffff0000) >>> 0 === 0xc0a80000) return true;
    // 224.0.0.0/4 (Multicast & Reserved >= 224.0.0.0)
    if ((n & 0xe0000000) >>> 0 === 0xe0000000) return true;
    return false;
  }

  if (net.isIPv6(clean)) {
    const h = parseIpv6Hextets(clean);
    if (!h) return true;
    const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [
      number,
      number,
      number,
      number,
      number,
      number,
      number,
      number,
    ];

    // Unspecified :: or Loopback ::1 or deprecated IPv4-compatible ::/96
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
      return true;
    }
    // IPv4-mapped IPv6 ::ffff:0:0/96 (handles both compressed and expanded/hex forms)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
      return isPrivateOrReservedIp(hextetsToIpv4(h6, h7));
    }
    // Discard-only 100::/64
    if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true;
    // NAT64 well-known 64:ff9b::/96
    if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
      return true;
    }
    // NAT64 local-use 64:ff9b:1::/48
    if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) return true;
    // Teredo 2001:0000::/32
    if (h0 === 0x2001 && h1 === 0x0000) return true;
    // Documentation 2001:db8::/32
    if (h0 === 0x2001 && h1 === 0x0db8) return true;
    // 6to4 2002::/16
    if (h0 === 0x2002) return true;
    // Unique local fc00::/7
    if ((h0 & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((h0 & 0xffc0) === 0xfe80) return true;
    // Multicast ff00::/8
    if ((h0 & 0xff00) === 0xff00) return true;
    return false;
  }

  return true;
}

export interface UpstreamUrlValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  reason?: string;
}

/**
 * Synchronous structural SSRF check on upstream MCP server URLs.
 * Enforces https://, rejects embedded credentials, blocks internal hostnames
 * and literal private/loopback/link-local/metadata IP addresses.
 */
export function validateUpstreamUrlSyntax(rawUrl: string): UpstreamUrlValidationResult {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "Invalid URL syntax" };
  }

  if (parsed.protocol !== "https:") {
    return { valid: false, reason: "External upstream MCP URLs must use https://" };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: "Embedded credentials in upstream URL are forbidden" };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { valid: false, reason: "Upstream URL missing hostname" };
  }

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return { valid: false, reason: "Internal or metadata hostnames are forbidden" };
  }

  const unbracketed = host.replace(/^\[|\]$/g, "");
  if (net.isIP(unbracketed) !== 0) {
    if (isPrivateOrReservedIp(unbracketed)) {
      return { valid: false, reason: "Private, loopback, or metadata IP addresses are forbidden" };
    }
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

/**
 * Async DNS-resolving SSRF guard to invoke right before connecting to an
 * external upstream MCP server (blocks DNS rebinding to private/metadata IPs).
 */
export async function assertSafeUpstreamUrl(
  rawUrl: string,
  lookupFn: (hostname: string) => Promise<Array<{ address: string }>> = (h) =>
    dns.lookup(h, { all: true }),
): Promise<string> {
  const syntax = validateUpstreamUrlSyntax(rawUrl);
  if (!syntax.valid || !syntax.normalizedUrl) {
    throw new Error(syntax.reason ?? "Unsafe upstream URL");
  }

  const parsed = new URL(syntax.normalizedUrl);
  const host = parsed.hostname.replace(/^\[|\]$/g, "");

  if (net.isIP(host) === 0) {
    const records = await lookupFn(host);
    if (records.length === 0) {
      throw new Error("Upstream hostname did not resolve to any IP address");
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        throw new Error(
          "Upstream hostname resolved to a blocked private or metadata IP address",
        );
      }
    }
  }

  return syntax.normalizedUrl;
}

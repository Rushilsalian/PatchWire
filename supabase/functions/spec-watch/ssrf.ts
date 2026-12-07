export interface SsrfFetchOptions {
  readonly maxBytes: number;
  readonly timeoutMs: number;
  readonly maxRedirects?: number | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly fetchImpl?: typeof fetch | undefined;
  readonly resolveHostIps?: ((hostname: string) => Promise<readonly string[]>) | undefined;
}

const DEFAULT_MAX_REDIRECTS = 3;

function parseIpv4Octets(ip: string): readonly [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) {
      return null;
    }
    nums.push(n);
  }
  if (nums.length !== 4) {
    return null;
  }
  return [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0, nums[3] ?? 0];
}

function isBlockedIpv4(octets: readonly [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // multicast / reserved
  return false;
}

/**
 * Returns true if an IPv4 or IPv6 literal belongs to loopback, private, link-local,
 * carrier-grade NAT, multicast, or unspecified address ranges.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const stripped = rawIp.trim().replace(/^\[|\]$/g, "").split("%")[0]?.toLowerCase() ?? "";
  if (!stripped) {
    return true;
  }

  const ipv4 = parseIpv4Octets(stripped);
  if (ipv4) {
    return isBlockedIpv4(ipv4);
  }

  if (stripped === "::" || stripped === "::1") {
    return true;
  }

  if (stripped.startsWith("::ffff:")) {
    const mapped = stripped.slice("::ffff:".length);
    const mappedV4 = parseIpv4Octets(mapped);
    if (mappedV4) {
      return isBlockedIpv4(mappedV4);
    }
    return true;
  }

  const firstHextet = stripped.split(":")[0] ?? "";
  if (/^[0-9a-f]{1,4}$/.test(firstHextet)) {
    const val = Number.parseInt(firstHextet, 16);
    if ((val & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((val & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((val & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  }

  return false;
}

function looksLikeIpLiteral(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, "");
  return parseIpv4Octets(clean) !== null || clean.includes(":");
}

/**
 * Validates that a vendor URL uses HTTPS on port 443, contains no credentials,
 * does not target internal hostnames or private IPs, and optionally matches an allowlist.
 */
export function assertSafeVendorUrl(
  rawUrl: string,
  options?: { readonly allowedHosts?: readonly string[] | undefined }
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid vendor URL: ${rawUrl}`);
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`Unsafe URL protocol "${parsed.protocol}"; HTTPS required`);
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("Credentials in vendor URL are not allowed");
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error(`Unsafe URL port "${parsed.port}"; only port 443 is permitted`);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === "" ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname.endsWith(".arpa")
  ) {
    throw new Error(`Blocked internal hostname: ${hostname}`);
  }

  if (looksLikeIpLiteral(hostname)) {
    throw new Error(`Direct IP literals are not allowed in vendor URLs: ${hostname}`);
  }

  if (options?.allowedHosts && options.allowedHosts.length > 0) {
    const normalizedAllowlist = options.allowedHosts.map((h) => h.toLowerCase());
    if (!normalizedAllowlist.includes(hostname)) {
      throw new Error(`Hostname "${hostname}" is not in allowed vendor hosts`);
    }
  }

  return parsed;
}

async function assertResolvedIpsSafe(
  hostname: string,
  resolveHostIps?: (hostname: string) => Promise<readonly string[]>
): Promise<void> {
  if (!resolveHostIps) {
    return;
  }
  const ips = await resolveHostIps(hostname);
  if (ips.length === 0) {
    throw new Error(`DNS resolution returned no addresses for ${hostname}`);
  }
  for (const ip of ips) {
    if (isPrivateOrReservedIp(ip)) {
      throw new Error(`Blocked SSRF target IP ${ip} resolved for ${hostname}`);
    }
  }
}

export interface SafeFetchResult {
  readonly status: number;
  readonly headers: Headers;
  readonly body: Uint8Array;
  readonly finalUrl: string;
}

/**
 * Fetches an untrusted vendor URL with SSRF checks on initial and redirected hops,
 * abort timeout, and hard response-byte limit.
 */
export async function safeFetchWithLimits(
  rawUrl: string,
  init: RequestInit,
  options: SsrfFetchOptions
): Promise<SafeFetchResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;

  let currentUrl = assertSafeVendorUrl(rawUrl, { allowedHosts: options.allowedHosts });
  await assertResolvedIpsSafe(currentUrl.hostname, options.resolveHostIps);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Vendor fetch timeout")), options.timeoutMs);

  try {
    let redirects = 0;
    while (true) {
      const response = await fetchImpl(currentUrl.toString(), {
        method: init.method ?? "GET",
        headers: init.headers,
        redirect: "manual",
        signal: controller.signal
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) {
          throw new Error(`Redirect response ${response.status} missing Location header`);
        }
        redirects += 1;
        if (redirects > maxRedirects) {
          throw new Error(`Exceeded maximum redirect count (${maxRedirects})`);
        }
        const resolved = new URL(location, currentUrl);
        currentUrl = assertSafeVendorUrl(resolved.toString(), {
          allowedHosts: options.allowedHosts
        });
        await assertResolvedIpsSafe(currentUrl.hostname, options.resolveHostIps);
        continue;
      }

      if (response.status === 304) {
        return {
          status: 304,
          headers: response.headers,
          body: new Uint8Array(0),
          finalUrl: currentUrl.toString()
        };
      }

      const contentLengthRaw = response.headers.get("content-length");
      if (contentLengthRaw !== null && /^\d+$/.test(contentLengthRaw.trim())) {
        const declared = Number.parseInt(contentLengthRaw.trim(), 10);
        if (declared > options.maxBytes) {
          throw new Error(
            `Response Content-Length ${declared} exceeds maxBytes (${options.maxBytes})`
          );
        }
      }

      if (!response.body) {
        return {
          status: response.status,
          headers: response.headers,
          body: new Uint8Array(0),
          finalUrl: currentUrl.toString()
        };
      }

      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > options.maxBytes) {
            await reader.cancel("Response body exceeded maxBytes").catch(() => undefined);
            throw new Error(`Response body exceeded maxBytes (${options.maxBytes})`);
          }
          chunks.push(value);
        }
      }

      const combined = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }

      return {
        status: response.status,
        headers: response.headers,
        body: combined,
        finalUrl: currentUrl.toString()
      };
    }
  } finally {
    clearTimeout(timer);
  }
}

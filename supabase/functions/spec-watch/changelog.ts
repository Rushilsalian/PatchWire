import type { ChangeKind, SpecChangeDetail } from "../../../packages/shared/src/index.js";

export interface ParsedChangelogEntry {
  readonly entryId: string;
  readonly kind: ChangeKind;
  readonly title: string;
  readonly detail: SpecChangeDetail;
}

const MAX_CHANGELOG_CHARS = 1_500_000;
const DEFAULT_MAX_ENTRIES = 25;

function stripTags(raw: string): string {
  const decoded = raw
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
  return decoded
    .replace(/<[^>]{0,400}>/g, " ")
    .replace(/[<>]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function extractTag(block: string, tagName: string): string | null {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, "i");
  const match = re.exec(block);
  if (!match?.[1]) {
    return null;
  }
  const cleaned = stripTags(match[1]);
  return cleaned.length > 0 ? cleaned : null;
}

function sanitizeSafeChangelogUrl(candidate: string | null, fallbackUrl: string): string {
  const safeFallback = (() => {
    try {
      const parsedFallback = new URL(fallbackUrl);
      return parsedFallback.protocol === "https:" ? parsedFallback.toString() : "https://stripe.com/docs/changelog";
    } catch {
      return "https://stripe.com/docs/changelog";
    }
  })();

  if (!candidate) {
    return safeFallback;
  }

  const trimmed = candidate.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    return safeFallback;
  }

  try {
    const resolved = new URL(trimmed, safeFallback);
    if (resolved.protocol !== "https:") {
      return safeFallback;
    }
    if (resolved.username !== "" || resolved.password !== "") {
      return safeFallback;
    }
    return resolved.toString();
  } catch {
    return safeFallback;
  }
}

function extractAtomLink(block: string): string | null {
  const hrefMatch = /<link[^>]*\bhref=["']([^"']+)["'][^>]*>/i.exec(block);
  if (hrefMatch?.[1]) {
    return hrefMatch[1].trim();
  }
  return extractTag(block, "link");
}

function classifyEntryText(text: string): { readonly kind: ChangeKind; readonly confidence: number } {
  const lower = text.toLowerCase();
  if (
    /\b(breaking|breaking change|removed|remove|discontinued|no longer supported|incompatible|dropped)\b/.test(
      lower
    )
  ) {
    return { kind: "breaking", confidence: 0.72 };
  }
  if (/\b(deprecat(?:e|ed|ing|ion)|sunset|legacy|end of life|eol)\b/.test(lower)) {
    return { kind: "deprecation", confidence: 0.68 };
  }
  return { kind: "additive", confidence: 0.6 };
}

function buildStableEntryId(rawId: string, title: string): string {
  const base = (rawId || title).toLowerCase().replace(/[^a-z0-9._-]+/g, "-").slice(0, 80);
  return base || "entry";
}

/**
 * Best-effort parser extracting changelog entries from Atom/RSS feeds or HTML/Markdown pages.
 * Untrusted text is stripped of HTML/encoded tags and all links are constrained to HTTPS URLs.
 */
export function parseChangelogEntries(
  rawBody: string,
  changelogUrl: string,
  options?: { readonly maxEntries?: number | undefined }
): readonly ParsedChangelogEntry[] {
  const maxEntries = options?.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const bounded = rawBody.slice(0, MAX_CHANGELOG_CHARS);
  const results: ParsedChangelogEntry[] = [];
  const seenIds = new Set<string>();

  const xmlMatches = [...bounded.matchAll(/<(entry|item)(?:\s[^>]*)?>([\s\S]{1,40000}?)<\/\1>/gi)];
  for (const match of xmlMatches) {
    if (results.length >= maxEntries) {
      break;
    }
    const block = match[2] ?? "";
    const title = extractTag(block, "title");
    if (!title) {
      continue;
    }
    const idRaw = extractTag(block, "id") ?? extractTag(block, "guid") ?? title;
    const link = sanitizeSafeChangelogUrl(extractAtomLink(block), changelogUrl);
    const publishedAt =
      extractTag(block, "updated") ??
      extractTag(block, "published") ??
      extractTag(block, "pubDate") ??
      undefined;
    const summaryText =
      extractTag(block, "summary") ??
      extractTag(block, "description") ??
      extractTag(block, "content") ??
      title;

    const entryId = buildStableEntryId(idRaw, title);
    if (seenIds.has(entryId)) {
      continue;
    }
    seenIds.add(entryId);

    const { kind, confidence } = classifyEntryText(`${title} ${summaryText}`);
    const truncatedSummary = `${title}${summaryText !== title ? ` — ${summaryText}` : ""}`.slice(
      0,
      400
    );

    results.push({
      entryId,
      kind,
      title,
      detail: {
        source: "changelog",
        reason: "changelog_entry",
        summary: truncatedSummary,
        confidence,
        changelogUrl: link,
        entryId,
        ...(publishedAt !== undefined ? { publishedAt } : {})
      }
    });
  }

  if (results.length > 0) {
    return results;
  }

  const safeFallbackUrl = sanitizeSafeChangelogUrl(null, changelogUrl);
  const headingMatches = [
    ...bounded.matchAll(/<h([23])(?:\s[^>]*)?>([\s\S]{1,500}?)<\/h\1>([\s\S]{0,1200})/gi)
  ];
  for (const match of headingMatches) {
    if (results.length >= maxEntries) {
      break;
    }
    const title = stripTags(match[2] ?? "");
    if (title.length < 4) {
      continue;
    }
    const trailing = stripTags(match[3] ?? "").slice(0, 300);
    const entryId = buildStableEntryId("", title);
    if (seenIds.has(entryId)) {
      continue;
    }
    seenIds.add(entryId);

    const { kind, confidence } = classifyEntryText(`${title} ${trailing}`);
    results.push({
      entryId,
      kind,
      title,
      detail: {
        source: "changelog",
        reason: "changelog_entry",
        summary: `${title}${trailing ? ` — ${trailing}` : ""}`.slice(0, 400),
        confidence,
        changelogUrl: safeFallbackUrl,
        entryId
      }
    });
  }

  return results;
}

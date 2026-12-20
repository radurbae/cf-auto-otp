import { htmlToPlainText, stripHtmlNoise } from "./rules/generic.js";

interface ParsedUrl {
  protocol: string;
  hostname: string;
  pathname: string;
  search: string;
  hash: string;
}

declare const URL: new (input: string) => ParsedUrl;

const HREF_URL_PATTERN = /href\s*=\s*["'](https:\/\/[^"'\s<>]+)["']/gi;
const PLAIN_URL_PATTERN = /https:\/\/[^\s"'<>)\]]+/gi;

const BLOCKED_HOSTS = [
  "twitter.com",
  "x.com",
  "facebook.com",
  "instagram.com",
  "linkedin.com",
  "youtube.com",
  "tiktok.com",
  "discord.gg",
  "t.me",
  "pinterest.com",
  "reddit.com",
] as const;

const ASSET_EXTENSIONS = [
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".svg",
  ".webp",
  ".ico",
  ".css",
  ".js",
  ".woff",
  ".woff2",
  ".ttf",
  ".pdf",
] as const;

const GLOBAL_DISCARD_SUBSTRINGS = [
  "unsubscribe",
  "optout",
  "opt-out",
] as const;

const HOST_PATH_DISCARD_SUBSTRINGS = [
  "unsubscribe",
  "optout",
  "opt-out",
  "manage-preferences",
  "email-preferences",
  "notification-settings",
  "view-in-browser",
  "/privacy",
  "/terms",
  "/legal",
  "/help",
  "/support",
  "/contact",
  "/about",
  "/careers",
  "/pixel",
  "/wf/open",
  "/track/open",
  "/open.gif",
] as const;

const PRIORITY_SUBSTRINGS = [
  "verify",
  "confirm",
  "activate",
  "auth",
  "magic",
  "token",
  "login",
  "reset",
  "validate",
] as const;

function normalizeCandidate(raw: string): string | null {
  const cleaned = raw
    .replace(/&amp;/gi, "&")
    .replace(/&#38;/g, "&")
    .replace(/&#x26;/gi, "&")
    .replace(/[.,;:!?)]+$/, "");

  let parsed: ParsedUrl;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") return null;
  if (
    (parsed.pathname === "/" || parsed.pathname === "") &&
    !parsed.search &&
    !parsed.hash
  ) {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname.toLowerCase();

  if (BLOCKED_HOSTS.some((d) => host === d || host.endsWith(`.${d}`))) {
    return null;
  }

  if (ASSET_EXTENSIONS.some((ext) => path.endsWith(ext))) {
    return null;
  }

  const lower = cleaned.toLowerCase();
  if (GLOBAL_DISCARD_SUBSTRINGS.some((token) => lower.includes(token))) {
    return null;
  }

  const hostAndPath = `${host}${path}`;
  if (
    HOST_PATH_DISCARD_SUBSTRINGS.some((token) => hostAndPath.includes(token))
  ) {
    return null;
  }

  return cleaned;
}

function collectMatches(
  source: string,
  pattern: RegExp,
  groupIndex: number,
  seen: Set<string>,
): void {
  pattern.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(source)) !== null) {
    const normalized = normalizeCandidate(match[groupIndex]);
    if (normalized !== null) {
      seen.add(normalized);
    }
  }
}

export function extractVerificationLinks(input: {
  text?: string;
  html?: string;
}): string[] {
  const seen = new Set<string>();
  const cleanHtml = input.html ? stripHtmlNoise(input.html) : undefined;

  if (cleanHtml) {
    collectMatches(cleanHtml, HREF_URL_PATTERN, 1, seen);
  }
  if (input.text) {
    collectMatches(input.text, PLAIN_URL_PATTERN, 0, seen);
  }
  if (cleanHtml) {
    collectMatches(htmlToPlainText(cleanHtml), PLAIN_URL_PATTERN, 0, seen);
  }

  const priority: string[] = [];
  const rest: string[] = [];

  for (const url of seen) {
    const lower = url.toLowerCase();
    if (PRIORITY_SUBSTRINGS.some((token) => lower.includes(token))) {
      priority.push(url);
    } else {
      rest.push(url);
    }
  }

  return [...priority, ...rest];
}

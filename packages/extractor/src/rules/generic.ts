const KEYWORD_PATTERN =
  /\b(?:one[- ]time password|one[- ]time passcode|kata sandi sekali pakai|kode otp|security code|kode rahasia|kode verifikasi|verification code|otp|verification|verifikasi|passcode|kode|code|pin|token)\b/gi;
const NUMERIC_PATTERN = /\b(\d{4,8})\b/g;
const GROUPED_NUMERIC_PATTERN =
  /(?<![A-Za-z0-9_/-]|[A-Za-z0-9]\.|[0-9]:)(\d{3}(?:[ \t]*-[ \t]*|[ \t]{1,4})\d{3}|\d{4}(?:[ \t]*-[ \t]*|[ \t]{1,4})\d{4})(?![A-Za-z0-9_/-]|[.:][A-Za-z0-9])/g;
const SPLIT_DIGIT_PATTERN =
  /(?<![A-Za-z0-9_/-]|[A-Za-z0-9]\.|[0-9]:)(\d(?:[ \t]{1,4}\d){3,7})(?![A-Za-z0-9_/-]|[.:][A-Za-z0-9])/g;
const ALNUM_PATTERN = /\b([A-Z0-9]{2,4}-[A-Z0-9]{2,4}|[A-Z0-9]{4,8})\b/g;

const DENYLIST_PREFIXES = new Set([
  "INV",
  "ORD",
  "TRX",
  "TXN",
  "REF",
  "DOC",
  "REC",
  "BIL",
  "PAY",
  "SKU",
]);

const DENYLIST_SET = new Set([
  "UTF8",
  "SHA1",
  "SHA256",
  "SHA384",
  "SHA512",
  "BASE64",
  "HTML5",
  "CSS3",
  "HTTP2",
  "HTTP3",
  "IPV4",
  "IPV6",
  "OAUTH2",
  "TLS12",
  "TLS13",
  "AES128",
  "AES256",
  "RSA2048",
  "H264",
  "MP4A",
  "24X7",
]);

function stripTagBlock(input: string, tagName: string): string {
  const openNeedle = `<${tagName}`;
  const closeNeedle = `</${tagName}>`;
  const lower = input.toLowerCase();
  let result = "";
  let pos = 0;

  while (pos < input.length) {
    const start = lower.indexOf(openNeedle, pos);
    if (start === -1) {
      result += input.slice(pos);
      break;
    }
    const nextChar = lower[start + openNeedle.length];
    if (
      nextChar !== ">" &&
      nextChar !== " " &&
      nextChar !== "\t" &&
      nextChar !== "\n" &&
      nextChar !== "\r" &&
      nextChar !== "/"
    ) {
      result += input.slice(pos, start + openNeedle.length);
      pos = start + openNeedle.length;
      continue;
    }
    result += input.slice(pos, start);
    const openEnd = lower.indexOf(">", start + openNeedle.length);
    if (openEnd === -1) break;
    const closeStart = lower.indexOf(closeNeedle, openEnd + 1);
    if (closeStart === -1) break;
    pos = closeStart + closeNeedle.length;
  }

  return result;
}

export function stripHtmlComments(html: string): string {
  const first = html.indexOf("<!--");
  if (first === -1) return html;

  let result = "";
  let pos = 0;

  while (pos < html.length) {
    const start = pos === 0 ? first : html.indexOf("<!--", pos);
    if (start === -1) {
      result += html.slice(pos);
      break;
    }
    result += html.slice(pos, start);
    const close = html.indexOf("-->", start + 4);
    if (close === -1) {
      break;
    }
    pos = close + 3;
  }

  return result;
}

export function stripHtmlNoise(html: string): string {
  const noComments = stripHtmlComments(html);
  const noStyles = stripTagBlock(noComments, "style");
  return stripTagBlock(noStyles, "script");
}

export function htmlToPlainText(html: string): string {
  return stripHtmlNoise(html)
    .replace(/<\/td>\s*<td\b/gi, "</td><td")
    .replace(/<(?:\/(?:p|div|tr|li|h[1-6])|br\s*\/?)>/gi, "\n")
    .replace(/<[^>]{0,2000}>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/g, "'")
    .replace(/[ \t]{2,}/g, " ");
}

function sanitizeText(text: string): string {
  return text
    .replace(/https?:\/\/[^\s"'<>]+/gi, " ")
    .replace(/#[A-Za-z0-9][A-Za-z0-9_-]{1,24}\b/g, " ")
    .replace(
      /\b(?:INV|ORD|TRX|TXN|REF|DOC|REC|BIL|PAY|SKU)[-_#: ]+\d[\dA-Z-]*/gi,
      " ",
    )
    .replace(
      /\b(?:kode\s*pos|postal\s*code|zip(?:\s*code)?)\s*[:#-]?\s*\d{4,6}\b/gi,
      " ",
    )
    .replace(
      /\b(?:promo\s*code|discount\s*code|kode\s*promo|kode\s*voucher|voucher\s*code|area\s*code|country\s*code|error\s*code|status\s*code)(?:\s*[:#-]\s*[A-Za-z0-9_-]{3,16}|\s+\d{3,8})\b/gi,
      " ",
    )
    .replace(
      /\b(?:kode\s*pos|postal\s*code|zip\s*code|promo\s*code|discount\s*code|kode\s*promo|kode\s*voucher|voucher\s*code|area\s*code|country\s*code|error\s*code|status\s*code|dress\s*code|source\s*code)\b/gi,
      " ",
    )
    .replace(/(?:\b\d{1,5}(?:px|pt|em|rem)\b|\b\d{1,5}%)/gi, " ")
    .replace(/(?:\b(?:Rp\.?|IDR|USD|EUR|GBP)|[$€£])\s*\d[\d.,]*/gi, " ")
    .replace(/\b\d[\d.,]*\s*(?:ribu|juta|IDR|rupiah)\b/gi, " ")
    .replace(/\b(?:\d{4}[\s-]){3}\d{4}\b|\b\d{4}[\s-]\d{6}[\s-]\d{5}\b/g, " ")
    .replace(
      /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,5}\b/g,
      " ",
    )
    .replace(/(?:\+\d{1,3}[\s.-]?)?\(\d{2,4}\)[\s.-]*\d{6,8}\b/g, " ")
    .replace(/\b08\d{2}[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b/g, " ")
    .replace(/\b\d{1,2}:\d{2}(?::\d{2})?\b/g, " ");
}

interface Span {
  start: number;
  end: number;
}

interface ScoredCandidate {
  otpCode: string;
  otpConfidence: number;
  matchedRule: string;
  score: number;
}

function findKeywordSpans(text: string): Span[] {
  const spans: Span[] = [];
  KEYWORD_PATTERN.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = KEYWORD_PATTERN.exec(text)) !== null) {
    spans.push({ start: match.index, end: match.index + match[0].length });
  }
  return spans;
}

function minKeywordDistance(
  start: number,
  end: number,
  spans: readonly Span[],
): number | null {
  let best: number | null = null;
  for (const kw of spans) {
    let dist: number | null = null;
    if (kw.end <= start && start - kw.end <= 100) {
      dist = start - kw.end;
    } else if (end <= kw.start && kw.start - end <= 60) {
      dist = kw.start - end;
    }
    if (dist !== null && (best === null || dist < best)) {
      best = dist;
    }
  }
  return best;
}

function isFourDigitYear(value: string): boolean {
  if (value.length !== 4) return false;
  const year = Number(value);
  return year >= 1990 && year <= 2039;
}

export function extractGenericOtp(
  subject: string,
  plainText: string,
): { otpCode: string; otpConfidence: number; matchedRule: string } | null {
  const sanitizedSubject = sanitizeText(subject);
  const sanitizedBody = sanitizeText(plainText);
  const combined = `${sanitizedSubject}\n${sanitizedBody}`;
  const keywordSpans = findKeywordSpans(combined);
  const hasSubjectKeyword = keywordSpans.some(
    (kw) => kw.end <= sanitizedSubject.length,
  );

  if (keywordSpans.length === 0) return null;

  const state: { best: ScoredCandidate | null } = { best: null };

  const evaluate = (
    raw: string,
    start: number,
    end: number,
    kind: "numeric" | "alphanumeric",
    requireDirectKeyword = false,
  ): void => {
    let dist = minKeywordDistance(start, end, keywordSpans);
    if (dist === null) {
      if (requireDirectKeyword || !hasSubjectKeyword) return;
      const inSubject = end <= sanitizedSubject.length;
      const lineStart = combined.lastIndexOf("\n", start - 1) + 1;
      const nextNl = combined.indexOf("\n", end);
      const lineEnd = nextNl === -1 ? combined.length : nextNl;
      const isStandaloneBodyLine =
        start > sanitizedSubject.length &&
        combined.slice(lineStart, lineEnd).trim() === raw;
      if (!inSubject && !isStandaloneBodyLine) return;
      dist = 100;
    }

    const typeBonus =
      kind === "numeric" ? (raw.length === 6 ? 15 : 10) : 0;
    const score = typeBonus - dist;
    if (state.best !== null && score <= state.best.score) return;

    state.best =
      kind === "numeric"
        ? {
            otpCode: raw,
            otpConfidence: raw.length === 6 ? 0.95 : 0.9,
            matchedRule: `generic-${raw.length}digit`,
            score,
          }
        : {
            otpCode: raw,
            otpConfidence: 0.85,
            matchedRule: "generic-alphanumeric",
            score,
          };
  };

  const separatedSpans: Span[] = [];
  let match: RegExpExecArray | null;

  GROUPED_NUMERIC_PATTERN.lastIndex = 0;
  while ((match = GROUPED_NUMERIC_PATTERN.exec(combined)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    const before = combined.slice(Math.max(0, start - 9), start);
    const after = combined.slice(end, end + 9);
    if (
      /\d{3,4}(?:[ \t]*-[ \t]*|[ \t]{1,4})$/.test(before) ||
      /^(?:[ \t]*-[ \t]*|[ \t]{1,4})\d{3,4}\b/.test(after)
    ) {
      continue;
    }
    const normalized = match[1].replace(/[ \t-]/g, "");
    if (
      normalized.length === 8 &&
      isFourDigitYear(normalized.slice(0, 4)) &&
      isFourDigitYear(normalized.slice(4))
    ) {
      continue;
    }
    if (minKeywordDistance(start, end, keywordSpans) === null) continue;
    separatedSpans.push({ start, end });
    evaluate(normalized, start, end, "numeric", true);
  }

  SPLIT_DIGIT_PATTERN.lastIndex = 0;
  while ((match = SPLIT_DIGIT_PATTERN.exec(combined)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    const before = combined.slice(Math.max(0, start - 6), start);
    const after = combined.slice(end, end + 6);
    if (
      /(?:^|[^A-Za-z0-9])\d[ \t]{1,4}$/.test(before) ||
      /^[ \t]{1,4}\d(?![A-Za-z0-9])/.test(after)
    ) {
      continue;
    }
    const normalized = match[1].replace(/[ \t-]/g, "");
    if (isFourDigitYear(normalized)) continue;
    if (minKeywordDistance(start, end, keywordSpans) === null) continue;
    separatedSpans.push({ start, end });
    evaluate(normalized, start, end, "numeric", true);
  }

  NUMERIC_PATTERN.lastIndex = 0;
  while ((match = NUMERIC_PATTERN.exec(combined)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (
      combined[start - 1] === "-" &&
      /[A-Za-z0-9]/.test(combined[start - 2] ?? "")
    ) {
      continue;
    }
    if (
      combined[end] === "-" &&
      /[A-Za-z0-9]/.test(combined[end + 1] ?? "")
    ) {
      continue;
    }
    if (separatedSpans.some((sp) => start < sp.end && end > sp.start)) {
      continue;
    }
    const code = match[1];
    if (isFourDigitYear(code)) continue;
    evaluate(code, start, end, "numeric");
  }

  ALNUM_PATTERN.lastIndex = 0;
  while ((match = ALNUM_PATTERN.exec(combined)) !== null) {
    const code = match[1];
    const compact = code.replace(/-/g, "");
    if (compact.length < 4 || compact.length > 8) continue;
    if (!/[A-Z]/.test(compact) || !/[0-9]/.test(compact)) continue;
    if (DENYLIST_SET.has(compact)) continue;
    if (code.includes("-")) {
      const [left, right] = code.split("-");
      if (DENYLIST_PREFIXES.has(left)) continue;
      if (/^[A-Z]+$/.test(left) && isFourDigitYear(right)) continue;
    }
    evaluate(code, match.index, match.index + match[0].length, "alphanumeric");
  }

  if (state.best === null) return null;
  return {
    otpCode: state.best.otpCode,
    otpConfidence: state.best.otpConfidence,
    matchedRule: state.best.matchedRule,
  };
}

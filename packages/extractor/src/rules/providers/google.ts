import type { ProviderRule } from "../../types.js";
import { matchCodeInSources, matchesDomain } from "./domain.js";

const G_CODE_PATTERN = /\bG-(\d{6})\b/;
const VERIFY_CODE_PATTERN =
  /(?:verification code|kode verifikasi)(?:\s*(?:is|anda|adalah))?[\s:]+(\d{6})\b/i;
const KEYWORD_PATTERN = /(?:verification code|kode verifikasi)/i;
const STANDALONE_PATTERN = /^\s*(\d{6})\s*$/m;

export const googleRule: ProviderRule = {
  name: "provider:google",
  matches: (from) => matchesDomain(from, ["google.com"]),
  extract: ({ subject, plainText }) => {
    const direct = matchCodeInSources(
      [G_CODE_PATTERN, VERIFY_CODE_PATTERN],
      subject,
      plainText,
    );
    if (direct) return direct;
    if (KEYWORD_PATTERN.test(subject) || KEYWORD_PATTERN.test(plainText)) {
      return matchCodeInSources([STANDALONE_PATTERN], plainText);
    }
    return null;
  },
};

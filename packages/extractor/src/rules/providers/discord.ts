import type { ProviderRule } from "../../types.js";
import { matchCodeInSources, matchesDomain } from "./domain.js";

const CODE_PATTERN =
  /(?:verification|login|security)?\s*(?:code|kode)(?:\s*(?:is|anda|adalah))?[\s:]+(\d{6})\b/i;
const PREFIX_CODE_PATTERN = /\b(\d{6})\s+(?:is\s+your|adalah)\b/i;
const KEYWORD_PATTERN = /\b(?:verification|login|security|code|kode)\b/i;
const STANDALONE_PATTERN = /^\s*(\d{6})\s*$/m;

export const discordRule: ProviderRule = {
  name: "provider:discord",
  matches: (from) => matchesDomain(from, ["discord.com", "discordapp.com"]),
  extract: ({ subject, plainText }) => {
    const direct = matchCodeInSources(
      [CODE_PATTERN, PREFIX_CODE_PATTERN],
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

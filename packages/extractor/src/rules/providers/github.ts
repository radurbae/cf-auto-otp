import type { ProviderRule } from "../../types.js";
import { matchCodeInSources, matchesDomain } from "./domain.js";

const CODE_PATTERN =
  /(?:verification|launch|authentication|device)?\s*code(?:\s*is)?[\s:]+(\d{6,8})\b/i;
const STANDALONE_PATTERN = /^\s*(\d{6,8})\s*$/m;

export const githubRule: ProviderRule = {
  name: "provider:github",
  matches: (from, subject) =>
    matchesDomain(from, ["github.com"]) ||
    subject.toLowerCase().includes("[github]"),
  extract: ({ subject, plainText }) =>
    matchCodeInSources([CODE_PATTERN], subject, plainText) ??
    matchCodeInSources([STANDALONE_PATTERN], plainText),
};

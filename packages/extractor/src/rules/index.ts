import type { ProviderRule } from "../types.js";
import { discordRule } from "./providers/discord.js";
import { githubRule } from "./providers/github.js";
import { googleRule } from "./providers/google.js";

export const providerRules: readonly ProviderRule[] = [
  githubRule,
  googleRule,
  discordRule,
];

export { extractGenericOtp, htmlToPlainText } from "./generic.js";

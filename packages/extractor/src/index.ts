export * from "./types.js";
export * from "./link-parser.js";
export * from "./rules/index.js";

import { extractVerificationLinks } from "./link-parser.js";
import {
  extractGenericOtp,
  htmlToPlainText,
  providerRules,
} from "./rules/index.js";
import type { ExtractionInput, ExtractionResult } from "./types.js";

export function extractOtpAndLinks(input: ExtractionInput): ExtractionResult {
  const textPart = input.text?.trim() ?? "";
  const htmlPart = input.html ? htmlToPlainText(input.html).trim() : "";
  const plainText =
    textPart && htmlPart ? `${textPart}\n${htmlPart}` : textPart || htmlPart;

  const verificationLinks = extractVerificationLinks({
    text: input.text,
    html: input.html,
  });

  for (const rule of providerRules) {
    if (rule.matches(input.from, input.subject)) {
      const otpCode = rule.extract({
        from: input.from,
        subject: input.subject,
        plainText,
      });
      if (otpCode !== null) {
        return {
          otpCode,
          otpConfidence: 1.0,
          matchedRule: rule.name,
          verificationLinks,
        };
      }
    }
  }

  const generic = extractGenericOtp(input.subject, plainText);
  if (generic !== null) {
    return {
      ...generic,
      verificationLinks,
    };
  }

  return {
    otpCode: null,
    otpConfidence: 0,
    matchedRule: null,
    verificationLinks,
  };
}

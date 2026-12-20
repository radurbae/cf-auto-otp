export interface ExtractionInput {
  from: string;
  subject: string;
  text?: string;
  html?: string;
}

export interface ExtractionResult {
  otpCode: string | null;
  otpConfidence: number;
  matchedRule: string | null;
  verificationLinks: string[];
}

export interface ProviderContext {
  from: string;
  subject: string;
  plainText: string;
}

export interface ProviderRule {
  name: string;
  matches: (from: string, subject: string) => boolean;
  extract: (ctx: ProviderContext) => string | null;
}

export interface Env {
  DB: D1Database;
  API_KEY: string;
  WEBHOOK_DEFAULT_SECRET?: string;
  ALLOWED_DOMAINS?: string;
  ALLOWED_RECIPIENT_REGEX?: string;
  DEFAULT_TTL_SECONDS?: string;
  REDACT_BODY?: string;
  ALLOW_HTTP_WEBHOOKS?: string;
}

export interface MessageRecord {
  id: string;
  domain: string;
  recipient: string;
  sender: string;
  subject: string;
  otp_code: string | null;
  otp_confidence: number;
  verification_links: string[];
  text_preview: string | null;
  matched_rule: string | null;
  consumed_at: number | null;
  created_at: number;
  expires_at: number;
}

export interface WebhookRecord {
  id: string;
  domain_pattern: string;
  recipient_prefix: string;
  target_url: string;
  secret: string;
  active: boolean;
  created_at: number;
}

export type PublicWebhookRecord = Omit<WebhookRecord, "secret">;

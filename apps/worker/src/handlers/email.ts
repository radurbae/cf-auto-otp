import PostalMime from "postal-mime";
import { extractOtpAndLinks, htmlToPlainText } from "@cf-auto-otp/extractor";
import type { Env } from "../env.js";
import { dispatchWebhooks } from "../services/dispatcher.js";
import { insertMessage } from "../services/storage.js";

export const MAX_RAW_EMAIL_BYTES = 2 * 1024 * 1024; // 2 MiB

function isAllowedDomain(
  domain: string,
  allowedDomainsEnv: string | undefined,
): boolean {
  const raw = allowedDomainsEnv?.trim() ?? "";
  if (raw === "") {
    return true;
  }

  const allowed = raw
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);

  return allowed.length === 0 || allowed.includes(domain);
}

function isAllowedRecipient(
  recipient: string,
  regexEnv: string | undefined,
): boolean {
  const raw = regexEnv?.trim() ?? "";
  if (raw === "") {
    return true;
  }

  try {
    return new RegExp(raw, "i").test(recipient);
  } catch {
    return false;
  }
}

export async function handleEmail(
  message: ForwardableEmailMessage,
  env: Env,
  ctx: ExecutionContext,
): Promise<void> {
  const recipient = message.to.trim().toLowerCase();
  const envelopeSender = message.from.trim().toLowerCase();

  const atIndex = recipient.lastIndexOf("@");
  if (atIndex === -1 || atIndex === recipient.length - 1) {
    return;
  }
  const domain = recipient.slice(atIndex + 1);

  if (!isAllowedDomain(domain, env.ALLOWED_DOMAINS)) {
    return;
  }

  if (!isAllowedRecipient(recipient, env.ALLOWED_RECIPIENT_REGEX)) {
    return;
  }

  if (message.rawSize > MAX_RAW_EMAIL_BYTES) {
    return;
  }

  const parsed = await PostalMime.parse(message.raw);
  parsed.attachments.length = 0;

  const headerFrom =
    parsed.from?.address?.trim().toLowerCase() || envelopeSender;
  const subject = parsed.subject ?? "";

  const extraction = extractOtpAndLinks({
    from: headerFrom,
    subject,
    text: parsed.text,
    html: parsed.html,
  });

  let textPreview: string | null = null;
  if (env.REDACT_BODY !== "true") {
    const rawText =
      parsed.text?.trim() ||
      (parsed.html ? htmlToPlainText(parsed.html).trim() : "");
    const compacted = rawText.replace(/\s+/g, " ").trim();
    if (compacted !== "") {
      textPreview = compacted.slice(0, 500);
    }
  }

  const createdAt = Math.floor(Date.now() / 1000);
  const parsedTtl = Number.parseInt(env.DEFAULT_TTL_SECONDS ?? "", 10);
  const ttlSeconds =
    Number.isFinite(parsedTtl) && parsedTtl > 0 ? parsedTtl : 900;
  const expiresAt = createdAt + ttlSeconds;

  const record = await insertMessage(env.DB, {
    domain,
    recipient,
    sender: headerFrom,
    subject,
    otp_code: extraction.otpCode,
    otp_confidence: extraction.otpConfidence,
    verification_links: extraction.verificationLinks,
    text_preview: textPreview,
    matched_rule: extraction.matchedRule,
    created_at: createdAt,
    expires_at: expiresAt,
  });

  ctx.waitUntil(dispatchWebhooks(env, record));
}

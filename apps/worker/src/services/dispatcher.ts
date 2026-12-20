import { ulid } from "ulid";
import type { Env, MessageRecord, WebhookRecord } from "../env.js";
import {
  findMatchingActiveWebhooks,
  insertWebhookDelivery,
} from "./storage.js";

const encoder = new TextEncoder();

export const MAX_WEBHOOKS_PER_MESSAGE = 10;
export const MAX_WEBHOOK_CONCURRENCY = 5;

export interface WebhookPayload {
  event: "otp.received";
  event_id: string;
  timestamp: number;
  data: {
    message_id: string;
    domain: string;
    to: string;
    from: string;
    subject: string;
    otp_code: string | null;
    otp_confidence: number;
    matched_rule: string | null;
    verification_links: string[];
  };
}

export async function computeWebhookSignature(
  secret: string,
  timestamp: number,
  rawBody: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`${timestamp}.${rawBody}`),
  );
  const hex = Array.from(new Uint8Array(sig), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  return `sha256=${hex}`;
}

async function sendAttempt(
  db: D1Database,
  webhook: WebhookRecord,
  messageId: string,
  rawBody: string,
  headers: Record<string, string>,
  attempt: number,
  fetchFn: typeof fetch,
): Promise<number | null> {
  let statusCode: number | null = null;
  let error: string | null = null;

  try {
    const res = await fetchFn(webhook.target_url, {
      method: "POST",
      headers,
      body: rawBody,
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    statusCode = res.status;
    const ok = res.ok;
    await res.body?.cancel().catch(() => {});

    if (statusCode >= 300 && statusCode < 400) {
      error = `Redirect not allowed: HTTP ${statusCode}`;
    } else if (!ok) {
      error = `HTTP ${statusCode}`;
    }
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
  }

  try {
    await insertWebhookDelivery(db, {
      webhook_id: webhook.id,
      message_id: messageId,
      status_code: statusCode,
      attempt,
      error,
    });
  } catch {
    // Ignore if webhook was concurrently deleted (FK constraint)
  }

  return statusCode;
}

async function deliverToWebhook(
  db: D1Database,
  webhook: WebhookRecord,
  message: MessageRecord,
  retryDelayMs: number,
  fetchFn: typeof fetch,
): Promise<void> {
  const eventId = `evt_${ulid()}`;
  const timestamp = Math.floor(Date.now() / 1000);
  const payload: WebhookPayload = {
    event: "otp.received",
    event_id: eventId,
    timestamp,
    data: {
      message_id: message.id,
      domain: message.domain,
      to: message.recipient,
      from: message.sender,
      subject: message.subject,
      otp_code: message.otp_code,
      otp_confidence: message.otp_confidence,
      matched_rule: message.matched_rule,
      verification_links: message.verification_links,
    },
  };
  const rawBody = JSON.stringify(payload);
  const signature = await computeWebhookSignature(
    webhook.secret,
    timestamp,
    rawBody,
  );
  const headers = {
    "Content-Type": "application/json",
    "X-OTP-Event-Id": eventId,
    "X-OTP-Timestamp": String(timestamp),
    "X-OTP-Signature": signature,
  };

  const firstStatus = await sendAttempt(
    db,
    webhook,
    message.id,
    rawBody,
    headers,
    1,
    fetchFn,
  );

  if (firstStatus === null || firstStatus >= 500) {
    await new Promise<void>((resolve) => setTimeout(resolve, retryDelayMs));
    await sendAttempt(db, webhook, message.id, rawBody, headers, 2, fetchFn);
  }
}

export async function dispatchWebhooks(
  env: Env,
  message: MessageRecord,
  opts?: { retryDelayMs?: number; fetchFn?: typeof fetch },
): Promise<void> {
  const retryDelayMs = opts?.retryDelayMs ?? 1000;
  const fetchFn = opts?.fetchFn ?? fetch;

  const webhooks = await findMatchingActiveWebhooks(
    env.DB,
    message.domain,
    message.recipient,
  );
  const targets = webhooks.slice(0, MAX_WEBHOOKS_PER_MESSAGE);
  if (targets.length === 0) {
    return;
  }

  let nextIndex = 0;
  const workerCount = Math.min(MAX_WEBHOOK_CONCURRENCY, targets.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (nextIndex < targets.length) {
      const currentIndex = nextIndex++;
      const webhook = targets[currentIndex];
      if (!webhook) {
        break;
      }
      try {
        await deliverToWebhook(
          env.DB,
          webhook,
          message,
          retryDelayMs,
          fetchFn,
        );
      } catch {
        // Isolate per-webhook failures so remaining targets still execute
      }
    }
  });

  await Promise.all(workers);
}

import { ulid } from "ulid";
import type {
  MessageRecord,
  PublicWebhookRecord,
  WebhookRecord,
} from "../env.js";

interface MessageRow {
  id: string;
  domain: string;
  recipient: string;
  sender: string;
  subject: string;
  otp_code: string | null;
  otp_confidence: number | null;
  verification_links: string;
  text_preview: string | null;
  matched_rule: string | null;
  consumed_at: number | null;
  created_at: number;
  expires_at: number;
}

interface WebhookRow {
  id: string;
  domain_pattern: string;
  recipient_prefix: string;
  target_url: string;
  secret: string;
  active: number;
  created_at: number;
}

interface PublicWebhookRow {
  id: string;
  domain_pattern: string;
  recipient_prefix: string;
  target_url: string;
  active: number;
  created_at: number;
}

function parseVerificationLinks(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

function mapMessageRow(row: MessageRow): MessageRecord {
  return {
    id: row.id,
    domain: row.domain,
    recipient: row.recipient,
    sender: row.sender,
    subject: row.subject,
    otp_code: row.otp_code,
    otp_confidence: row.otp_confidence ?? 0,
    verification_links: parseVerificationLinks(row.verification_links),
    text_preview: row.text_preview,
    matched_rule: row.matched_rule,
    consumed_at: row.consumed_at,
    created_at: row.created_at,
    expires_at: row.expires_at,
  };
}

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, "\\$&");
}

export async function checkDatabaseHealth(db: D1Database): Promise<boolean> {
  const row = await db.prepare("SELECT 1 AS ok").first<{ ok: number }>();
  return row !== null;
}

export async function insertMessage(
  db: D1Database,
  input: {
    domain: string;
    recipient: string;
    sender: string;
    subject: string;
    otp_code: string | null;
    otp_confidence: number;
    verification_links: string[];
    text_preview: string | null;
    matched_rule: string | null;
    created_at: number;
    expires_at: number;
  },
): Promise<MessageRecord> {
  const id = `msg_${ulid()}`;
  const serializedLinks = JSON.stringify(input.verification_links);

  await db
    .prepare(
      `INSERT INTO messages (
        id, domain, recipient, sender, subject, otp_code, otp_confidence,
        verification_links, text_preview, matched_rule, consumed_at, created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
    )
    .bind(
      id,
      input.domain,
      input.recipient,
      input.sender,
      input.subject,
      input.otp_code,
      input.otp_confidence,
      serializedLinks,
      input.text_preview,
      input.matched_rule,
      input.created_at,
      input.expires_at,
    )
    .run();

  return {
    id,
    domain: input.domain,
    recipient: input.recipient,
    sender: input.sender,
    subject: input.subject,
    otp_code: input.otp_code,
    otp_confidence: input.otp_confidence,
    verification_links: [...input.verification_links],
    text_preview: input.text_preview,
    matched_rule: input.matched_rule,
    consumed_at: null,
    created_at: input.created_at,
    expires_at: input.expires_at,
  };
}

export async function findLatestOtp(
  db: D1Database,
  opts: {
    to: string;
    from?: string;
    since?: number;
    consume?: boolean;
    now?: number;
  },
): Promise<MessageRecord | null> {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const recipient = opts.to.trim().toLowerCase();

  const conditions = [
    "recipient = ?",
    "expires_at > ?",
    "(otp_code IS NOT NULL OR verification_links != '[]')",
  ];
  const params: unknown[] = [recipient, now];

  const fromFilter = opts.from?.trim().toLowerCase();
  if (fromFilter) {
    conditions.push("LOWER(sender) LIKE ? ESCAPE '\\'");
    params.push(`%${escapeLikePattern(fromFilter)}%`);
  }

  if (opts.since !== undefined) {
    conditions.push("created_at >= ?");
    params.push(opts.since);
  }

  if (opts.consume) {
    conditions.push("consumed_at IS NULL");
  }

  if (!opts.consume) {
    const selectSql = `SELECT * FROM messages WHERE ${conditions.join(" AND ")} ORDER BY created_at DESC, id DESC LIMIT 1`;
    const row = await db
      .prepare(selectSql)
      .bind(...params)
      .first<MessageRow>();
    return row ? mapMessageRow(row) : null;
  }

  const atomicConsumeSql = `UPDATE messages SET consumed_at = ? WHERE id = (SELECT id FROM messages WHERE ${conditions.join(" AND ")} ORDER BY created_at DESC, id DESC LIMIT 1) AND consumed_at IS NULL RETURNING *`;
  const row = await db
    .prepare(atomicConsumeSql)
    .bind(now, ...params)
    .first<MessageRow>();
  return row ? mapMessageRow(row) : null;
}

export async function listMessages(
  db: D1Database,
  opts: { to?: string; limit?: number; now?: number },
): Promise<MessageRecord[]> {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const rawLimit =
    opts.limit !== undefined && Number.isFinite(opts.limit)
      ? Math.trunc(opts.limit)
      : 20;
  const limit = Math.min(Math.max(rawLimit, 1), 100);
  const recipient = opts.to?.trim().toLowerCase();

  const statement = recipient
    ? db
        .prepare(
          "SELECT * FROM messages WHERE recipient = ? AND expires_at > ? ORDER BY created_at DESC, id DESC LIMIT ?",
        )
        .bind(recipient, now, limit)
    : db
        .prepare(
          "SELECT * FROM messages WHERE expires_at > ? ORDER BY created_at DESC, id DESC LIMIT ?",
        )
        .bind(now, limit);

  const result = await statement.all<MessageRow>();
  return result.results.map(mapMessageRow);
}

export async function createWebhook(
  db: D1Database,
  input: {
    domain_pattern?: string;
    recipient_prefix?: string;
    target_url: string;
    secret: string;
    active?: boolean;
    created_at?: number;
  },
): Promise<WebhookRecord> {
  const id = `whk_${ulid()}`;
  const domainPattern = (input.domain_pattern ?? "*").trim().toLowerCase();
  const recipientPrefix = (input.recipient_prefix ?? "*").trim().toLowerCase();
  const active = input.active !== false;
  const activeInt = active ? 1 : 0;
  const createdAt = input.created_at ?? Math.floor(Date.now() / 1000);

  await db
    .prepare(
      `INSERT INTO webhooks (
        id, domain_pattern, recipient_prefix, target_url, secret, active, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      domainPattern,
      recipientPrefix,
      input.target_url,
      input.secret,
      activeInt,
      createdAt,
    )
    .run();

  return {
    id,
    domain_pattern: domainPattern,
    recipient_prefix: recipientPrefix,
    target_url: input.target_url,
    secret: input.secret,
    active,
    created_at: createdAt,
  };
}

export async function listWebhooks(
  db: D1Database,
): Promise<PublicWebhookRecord[]> {
  const result = await db
    .prepare(
      "SELECT id, domain_pattern, recipient_prefix, target_url, active, created_at FROM webhooks ORDER BY created_at DESC, id DESC",
    )
    .all<PublicWebhookRow>();

  return result.results.map((row) => ({
    id: row.id,
    domain_pattern: row.domain_pattern,
    recipient_prefix: row.recipient_prefix,
    target_url: row.target_url,
    active: Boolean(row.active),
    created_at: row.created_at,
  }));
}

export async function deleteWebhook(
  db: D1Database,
  id: string,
): Promise<boolean> {
  const result = await db
    .prepare("DELETE FROM webhooks WHERE id = ?")
    .bind(id)
    .run();
  return (result.meta?.changes ?? 0) > 0;
}

export async function findMatchingActiveWebhooks(
  db: D1Database,
  domain: string,
  recipient: string,
  limit = 10,
): Promise<WebhookRecord[]> {
  const result = await db
    .prepare(
      "SELECT * FROM webhooks WHERE active = 1 AND (domain_pattern = '*' OR LOWER(domain_pattern) = ?) ORDER BY created_at ASC, id ASC",
    )
    .bind(domain.toLowerCase())
    .all<WebhookRow>();

  const normalizedRecipient = recipient.toLowerCase();

  return result.results
    .filter(
      (row) =>
        row.recipient_prefix === "*" ||
        normalizedRecipient.startsWith(row.recipient_prefix.toLowerCase()),
    )
    .slice(0, Math.max(1, limit))
    .map((row) => ({
      id: row.id,
      domain_pattern: row.domain_pattern,
      recipient_prefix: row.recipient_prefix,
      target_url: row.target_url,
      secret: row.secret,
      active: Boolean(row.active),
      created_at: row.created_at,
    }));
}

export async function insertWebhookDelivery(
  db: D1Database,
  input: {
    webhook_id: string;
    message_id: string;
    status_code: number | null;
    attempt: number;
    error: string | null;
    created_at?: number;
  },
): Promise<void> {
  const id = `dlv_${ulid()}`;
  const createdAt = input.created_at ?? Math.floor(Date.now() / 1000);

  await db
    .prepare(
      `INSERT INTO webhook_deliveries (
        id, webhook_id, message_id, status_code, attempt, error, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      input.webhook_id,
      input.message_id,
      input.status_code,
      input.attempt,
      input.error,
      createdAt,
    )
    .run();
}

export async function cleanupExpired(
  db: D1Database,
  now?: number,
): Promise<{ deletedMessages: number; deletedDeliveries: number }> {
  const current = now ?? Math.floor(Date.now() / 1000);
  const sevenDaysAgo = current - 7 * 86400;

  const res1 = await db
    .prepare("DELETE FROM messages WHERE expires_at <= ?")
    .bind(current)
    .run();
  const res2 = await db
    .prepare("DELETE FROM webhook_deliveries WHERE created_at <= ?")
    .bind(sevenDaysAgo)
    .run();

  return {
    deletedMessages: res1.meta?.changes ?? 0,
    deletedDeliveries: res2.meta?.changes ?? 0,
  };
}

export interface MockMessageRow {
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

export interface MockWebhookRow {
  id: string;
  domain_pattern: string;
  recipient_prefix: string;
  target_url: string;
  secret: string;
  active: number;
  created_at: number;
}

export interface MockDeliveryRow {
  id: string;
  webhook_id: string;
  message_id: string;
  status_code: number | null;
  attempt: number;
  error: string | null;
  created_at: number;
}

function makeMeta(changes = 0): D1Meta & Record<string, unknown> {
  return {
    duration: 0.1,
    size_after: 0,
    rows_read: 0,
    rows_written: changes,
    last_row_id: 0,
    changed_db: changes > 0,
    changes,
  };
}

function matchLike(value: string, pattern: string): boolean {
  let regexStr = "^";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "\\" && i + 1 < pattern.length) {
      const next = pattern[++i]!;
      regexStr += next.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    } else if (ch === "%") {
      regexStr += ".*";
    } else if (ch === "_") {
      regexStr += ".";
    } else {
      regexStr += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }
  }
  regexStr += "$";
  return new RegExp(regexStr).test(value);
}

class MockPreparedStatement implements D1PreparedStatement {
  constructor(
    private readonly db: MockD1Database,
    private readonly sql: string,
    private readonly params: unknown[] = [],
  ) {}

  bind(...values: unknown[]): D1PreparedStatement {
    return new MockPreparedStatement(this.db, this.sql, values);
  }

  first<T = unknown>(colName: string): Promise<T | null>;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  async first<T = Record<string, unknown>>(
    colName?: string,
  ): Promise<T | null> {
    const result = await this.all<Record<string, unknown>>();
    const row = result.results[0];
    if (!row) {
      return null;
    }
    if (colName !== undefined) {
      return (row[colName] as T | undefined) ?? null;
    }
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const { rows, changes } = this.db.execute(this.sql, this.params);
    return {
      success: true,
      results: rows as T[],
      meta: makeMeta(changes),
    };
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const { changes } = this.db.execute(this.sql, this.params);
    return {
      success: true,
      results: [] as T[],
      meta: makeMeta(changes),
    };
  }

  raw<T = unknown[]>(options: {
    columnNames: true;
  }): Promise<[string[], ...T[]]>;
  raw<T = unknown[]>(options?: { columnNames?: false }): Promise<T[]>;
  async raw<T = unknown[]>(options?: {
    columnNames?: boolean;
  }): Promise<T[] | [string[], ...T[]]> {
    const { rows } = this.db.execute(this.sql, this.params);
    const values = rows.map((row) => Object.values(row) as T);
    if (options?.columnNames) {
      const cols = rows[0] ? Object.keys(rows[0]) : [];
      return [cols, ...values];
    }
    return values;
  }
}

export class MockD1Database implements D1Database {
  messages: MockMessageRow[] = [];
  webhooks: MockWebhookRow[] = [];
  deliveries: MockDeliveryRow[] = [];
  healthy = true;

  prepare(query: string): D1PreparedStatement {
    return new MockPreparedStatement(this, query);
  }

  async batch<T = unknown>(
    statements: D1PreparedStatement[],
  ): Promise<D1Result<T>[]> {
    const results: D1Result<T>[] = [];
    for (const stmt of statements) {
      results.push(await stmt.all<T>());
    }
    return results;
  }

  async exec(_query: string): Promise<D1ExecResult> {
    return { count: 0, duration: 0 };
  }

  withSession(): D1DatabaseSession {
    return {
      prepare: (query: string) => this.prepare(query),
      batch: <T = unknown>(statements: D1PreparedStatement[]) =>
        this.batch<T>(statements),
      getBookmark: () => null,
    };
  }

  async dump(): Promise<ArrayBuffer> {
    return new ArrayBuffer(0);
  }

  private selectMessageRefs(
    clauseSql: string,
    params: unknown[],
  ): { rows: MockMessageRow[]; nextParamIdx: number } {
    let idx = 0;
    let rows = [...this.messages];

    if (clauseSql.includes("recipient = ?")) {
      const recipient = String(params[idx++]);
      rows = rows.filter((r) => r.recipient === recipient);
    }
    if (clauseSql.includes("expires_at > ?")) {
      const now = Number(params[idx++]);
      rows = rows.filter((r) => r.expires_at > now);
    }
    if (
      clauseSql.includes(
        "(otp_code IS NOT NULL OR verification_links != '[]')",
      )
    ) {
      rows = rows.filter(
        (r) => r.otp_code !== null || r.verification_links !== "[]",
      );
    }
    if (clauseSql.includes("LOWER(sender) LIKE ?")) {
      const pattern = String(params[idx++]);
      rows = rows.filter((r) => matchLike(r.sender.toLowerCase(), pattern));
    }
    if (clauseSql.includes("created_at >= ?")) {
      const since = Number(params[idx++]);
      rows = rows.filter((r) => r.created_at >= since);
    }
    if (clauseSql.includes("consumed_at IS NULL")) {
      rows = rows.filter((r) => r.consumed_at === null);
    }

    rows.sort(
      (a, b) =>
        b.created_at - a.created_at ||
        (b.id < a.id ? -1 : b.id > a.id ? 1 : 0),
    );

    return { rows, nextParamIdx: idx };
  }

  execute(
    rawSql: string,
    params: unknown[],
  ): { rows: Record<string, unknown>[]; changes: number } {
    const sql = rawSql.replace(/\s+/g, " ").trim();

    if (sql === "SELECT 1 AS ok") {
      return {
        rows: this.healthy ? [{ ok: 1 }] : [],
        changes: 0,
      };
    }

    if (sql.startsWith("INSERT INTO messages")) {
      const row: MockMessageRow = {
        id: String(params[0]),
        domain: String(params[1]),
        recipient: String(params[2]),
        sender: String(params[3]),
        subject: String(params[4]),
        otp_code: params[5] === null ? null : String(params[5]),
        otp_confidence:
          params[6] === null ? null : Number(params[6]),
        verification_links: String(params[7]),
        text_preview: params[8] === null ? null : String(params[8]),
        matched_rule: params[9] === null ? null : String(params[9]),
        consumed_at: null,
        created_at: Number(params[10]),
        expires_at: Number(params[11]),
      };
      this.messages.push(row);
      return { rows: [], changes: 1 };
    }

    if (sql.startsWith("SELECT * FROM messages")) {
      const { rows: matched, nextParamIdx } = this.selectMessageRefs(
        sql,
        params,
      );
      let idx = nextParamIdx;
      let rows = matched;

      if (/\bLIMIT 1\b/.test(sql)) {
        rows = rows.slice(0, 1);
      } else if (sql.includes("LIMIT ?")) {
        const limit = Number(params[idx++]);
        rows = rows.slice(0, limit);
      }

      return {
        rows: rows.map((r) => ({ ...r })),
        changes: 0,
      };
    }

    if (
      sql.startsWith(
        "UPDATE messages SET consumed_at = ? WHERE id = (SELECT id FROM messages WHERE ",
      ) &&
      sql.endsWith(") AND consumed_at IS NULL RETURNING *")
    ) {
      const consumedAt = Number(params[0]);
      const subQueryStart = sql.indexOf("(SELECT id FROM messages WHERE ");
      const subQueryEnd = sql.lastIndexOf(
        ") AND consumed_at IS NULL RETURNING *",
      );
      const subSql = sql.slice(subQueryStart + 1, subQueryEnd);
      const { rows } = this.selectMessageRefs(subSql, params.slice(1));
      const target = rows[0];
      if (!target) {
        return { rows: [], changes: 0 };
      }
      target.consumed_at = consumedAt;
      return { rows: [{ ...target }], changes: 1 };
    }

    if (
      sql ===
      "UPDATE messages SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL"
    ) {
      const consumedAt = Number(params[0]);
      const id = String(params[1]);
      const target = this.messages.find(
        (r) => r.id === id && r.consumed_at === null,
      );
      if (!target) {
        return { rows: [], changes: 0 };
      }
      target.consumed_at = consumedAt;
      return { rows: [], changes: 1 };
    }

    if (sql === "DELETE FROM messages WHERE expires_at <= ?") {
      const cutoff = Number(params[0]);
      const before = this.messages.length;
      this.messages = this.messages.filter((r) => r.expires_at > cutoff);
      return { rows: [], changes: before - this.messages.length };
    }

    if (sql.startsWith("INSERT INTO webhooks")) {
      const row: MockWebhookRow = {
        id: String(params[0]),
        domain_pattern: String(params[1]),
        recipient_prefix: String(params[2]),
        target_url: String(params[3]),
        secret: String(params[4]),
        active: Number(params[5]),
        created_at: Number(params[6]),
      };
      this.webhooks.push(row);
      return { rows: [], changes: 1 };
    }

    if (
      sql.startsWith(
        "SELECT id, domain_pattern, recipient_prefix, target_url, active, created_at FROM webhooks",
      )
    ) {
      const rows = [...this.webhooks]
        .sort(
          (a, b) =>
            b.created_at - a.created_at ||
            (b.id < a.id ? -1 : b.id > a.id ? 1 : 0),
        )
        .map((w) => ({
          id: w.id,
          domain_pattern: w.domain_pattern,
          recipient_prefix: w.recipient_prefix,
          target_url: w.target_url,
          active: w.active,
          created_at: w.created_at,
        }));
      return { rows, changes: 0 };
    }

    if (sql.startsWith("SELECT * FROM webhooks WHERE active = 1")) {
      const domain = String(params[0]).toLowerCase();
      const rows = this.webhooks
        .filter(
          (w) =>
            w.active === 1 &&
            (w.domain_pattern === "*" ||
              w.domain_pattern.toLowerCase() === domain),
        )
        .sort(
          (a, b) =>
            a.created_at - b.created_at ||
            (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
        )
        .map((w) => ({ ...w }));
      return { rows, changes: 0 };
    }

    if (sql === "DELETE FROM webhooks WHERE id = ?") {
      const id = String(params[0]);
      const before = this.webhooks.length;
      this.webhooks = this.webhooks.filter((w) => w.id !== id);
      return { rows: [], changes: before - this.webhooks.length };
    }

    if (sql.startsWith("INSERT INTO webhook_deliveries")) {
      const row: MockDeliveryRow = {
        id: String(params[0]),
        webhook_id: String(params[1]),
        message_id: String(params[2]),
        status_code: params[3] === null ? null : Number(params[3]),
        attempt: Number(params[4]),
        error: params[5] === null ? null : String(params[5]),
        created_at: Number(params[6]),
      };
      this.deliveries.push(row);
      return { rows: [], changes: 1 };
    }

    if (sql === "DELETE FROM webhook_deliveries WHERE created_at <= ?") {
      const cutoff = Number(params[0]);
      const before = this.deliveries.length;
      this.deliveries = this.deliveries.filter((d) => d.created_at > cutoff);
      return { rows: [], changes: before - this.deliveries.length };
    }

    throw new Error(`Unsupported mock SQL: ${sql}`);
  }
}

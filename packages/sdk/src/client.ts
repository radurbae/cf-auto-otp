export interface AutoOtpClientOptions {
  baseUrl: string;
  apiKey: string;
  fetch?: typeof fetch;
}

export interface OtpMessageRecord {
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

export interface GenerateAliasOptions {
  domain?: string;
  prefix?: string;
  length?: number;
}

export interface GeneratedAlias {
  email: string;
  domain: string;
  issued_at: number;
}

export interface GetLatestOtpOptions {
  to: string;
  from?: string;
  since?: number;
  consume?: boolean;
}

export interface WaitForOtpOptions {
  to: string;
  from?: string;
  since?: number;
  timeoutMs?: number;
  consume?: boolean;
}

export interface WebhookSubscription {
  id: string;
  domain_pattern: string;
  recipient_prefix: string;
  target_url: string;
  active: boolean;
  created_at: number;
  secret?: string;
}

export interface CreateWebhookInput {
  target_url: string;
  domain_pattern?: string;
  recipient_prefix?: string;
  secret?: string;
  active?: boolean;
}

const MAX_SERVER_WAIT_SECONDS = 25;

export class AutoOtpApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "AutoOtpApiError";
    this.status = status;
    this.code = code;
  }
}

export class AutoOtpClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: AutoOtpClientOptions) {
    const baseUrl = options.baseUrl?.trim().replace(/\/+$/, "");
    if (!baseUrl) {
      throw new Error("baseUrl must be a non-empty string");
    }
    if (!options.apiKey || !options.apiKey.trim()) {
      throw new Error("apiKey must be a non-empty string");
    }

    this.baseUrl = baseUrl;
    this.apiKey = options.apiKey;
    this.fetchFn =
      options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  }

  private buildUrl(
    path: string,
    query?: Record<string, string | number | boolean | undefined>,
  ): string {
    const url = new URL(`${this.baseUrl}${path}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined) {
          url.searchParams.set(key, String(value));
        }
      }
    }
    return url.toString();
  }

  private async request(
    path: string,
    init: RequestInit & {
      authenticated?: boolean;
      query?: Record<string, string | number | boolean | undefined>;
    } = {},
  ): Promise<Response> {
    const { authenticated = true, query, headers: extraHeaders, ...rest } =
      init;
    const headers = new Headers(extraHeaders);

    if (authenticated) {
      headers.set("Authorization", `Bearer ${this.apiKey}`);
    }
    if (rest.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    return this.fetchFn(this.buildUrl(path, query), {
      ...rest,
      headers,
    });
  }

  private async throwApiError(res: Response): Promise<never> {
    let code = "HTTP_ERROR";
    let message = res.statusText || `Request failed with status ${res.status}`;

    try {
      const text = await res.text();
      if (text) {
        const parsed = JSON.parse(text) as {
          error?: unknown;
          message?: unknown;
        };
        if (typeof parsed.error === "string" && parsed.error) {
          code = parsed.error;
        }
        if (typeof parsed.message === "string" && parsed.message) {
          message = parsed.message;
        }
      }
    } catch {
      // Fall back to HTTP status text when response body is not JSON.
    }

    throw new AutoOtpApiError(res.status, code, message);
  }

  private async parseJson<T>(res: Response): Promise<T> {
    if (!res.ok) {
      await this.throwApiError(res);
    }
    return (await res.json()) as T;
  }

  async health(): Promise<{ status: string; timestamp: number }> {
    const res = await this.request("/v1/health", {
      method: "GET",
      authenticated: false,
    });
    return this.parseJson<{ status: string; timestamp: number }>(res);
  }

  async generateAlias(opts?: GenerateAliasOptions): Promise<GeneratedAlias> {
    const res = await this.request("/v1/aliases/generate", {
      method: "POST",
      body: JSON.stringify(opts ?? {}),
    });
    return this.parseJson<GeneratedAlias>(res);
  }

  async getLatestOtp(
    opts: GetLatestOtpOptions,
  ): Promise<OtpMessageRecord | null> {
    const res = await this.request("/v1/otp/latest", {
      method: "GET",
      query: {
        to: opts.to,
        from: opts.from,
        since: opts.since,
        consume: opts.consume,
      },
    });

    if (res.status === 404) {
      return null;
    }

    const body = await this.parseJson<{ data: OtpMessageRecord }>(res);
    return body.data;
  }

  async waitForOtp(opts: WaitForOtpOptions): Promise<OtpMessageRecord | null> {
    const totalTimeoutMs = Math.max(1000, opts.timeoutMs ?? 20_000);
    const consume = opts.consume ?? true;
    let budgetRemainingMs = totalTimeoutMs;

    while (budgetRemainingMs > 0) {
      const chunkSeconds = Math.min(
        MAX_SERVER_WAIT_SECONDS,
        Math.max(1, Math.ceil(budgetRemainingMs / 1000)),
      );
      const startedAt = Date.now();

      const res = await this.request("/v1/otp/wait", {
        method: "GET",
        query: {
          to: opts.to,
          from: opts.from,
          since: opts.since,
          timeout: chunkSeconds,
          consume: consume ? "true" : "false",
        },
      });

      if (res.status === 200) {
        const body = (await res.json()) as { data: OtpMessageRecord };
        return body.data;
      }

      if (res.status === 204) {
        const elapsed = Date.now() - startedAt;
        budgetRemainingMs -= Math.max(elapsed, chunkSeconds * 1000);
        continue;
      }

      await this.throwApiError(res);
    }

    return null;
  }

  async listMessages(opts?: {
    to?: string;
    limit?: number;
  }): Promise<OtpMessageRecord[]> {
    const res = await this.request("/v1/messages", {
      method: "GET",
      query: {
        to: opts?.to,
        limit: opts?.limit,
      },
    });
    const body = await this.parseJson<{ data: OtpMessageRecord[] }>(res);
    return body.data;
  }

  async listWebhooks(): Promise<WebhookSubscription[]> {
    const res = await this.request("/v1/webhooks", { method: "GET" });
    const body = await this.parseJson<{ data: WebhookSubscription[] }>(res);
    return body.data;
  }

  async createWebhook(
    input: CreateWebhookInput,
  ): Promise<WebhookSubscription & { secret: string }> {
    const res = await this.request("/v1/webhooks", {
      method: "POST",
      body: JSON.stringify(input),
    });
    const body = await this.parseJson<{
      data: WebhookSubscription & { secret: string };
    }>(res);
    return body.data;
  }

  async deleteWebhook(
    id: string,
  ): Promise<{ id: string; deleted: boolean }> {
    const res = await this.request(`/v1/webhooks/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    const body = await this.parseJson<{
      data: { id: string; deleted: boolean };
    }>(res);
    return body.data;
  }
}

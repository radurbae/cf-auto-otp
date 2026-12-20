export interface VerifyWebhookOptions {
  rawBody: string;
  timestamp: string | number;
  signature: string;
  secret: string;
  toleranceSeconds?: number;
  nowSeconds?: number;
}

const encoder = new TextEncoder();

export async function verifyWebhookSignature(
  options: VerifyWebhookOptions,
): Promise<boolean> {
  const toleranceSeconds = options.toleranceSeconds ?? 300;
  const ts =
    typeof options.timestamp === "number"
      ? options.timestamp
      : Number(options.timestamp);

  if (!Number.isInteger(ts) || ts <= 0 || !options.secret) {
    return false;
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (
    !Number.isFinite(toleranceSeconds) ||
    toleranceSeconds < 0 ||
    !Number.isFinite(now)
  ) {
    return false;
  }
  if (Math.abs(now - ts) > toleranceSeconds) {
    return false;
  }

  const match = /^sha256=([0-9a-f]{64})$/i.exec(options.signature);
  if (!match) {
    return false;
  }

  const hex = match[1]!;
  const sigBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    sigBytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(options.secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );

  return crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    encoder.encode(`${ts}.${options.rawBody}`),
  );
}

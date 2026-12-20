# Contributing to cf-auto-otp

Thank you for contributing! New **provider rules** and **anonymized email fixtures** are especially welcome.

## Development Setup

Requires Node.js 22+ and pnpm 10+.

```bash
pnpm install
pnpm typecheck
pnpm test
```

Run one package's tests with `pnpm --filter @cf-auto-otp/extractor test`.

## Adding a Provider Rule

Provider rules run before the generic extractor and return confidence `1.0`. Add one only when the generic engine misses or misreads a provider's emails; otherwise, a regression test is enough.

### 1. Create the rule

Add `packages/extractor/src/rules/providers/acme.ts`:

```ts
import type { ProviderRule } from "../../types.js";
import { matchCodeInSources, matchesDomain } from "./domain.js";

const CODE_PATTERN = /\bAcme code(?:\s+is)?[\s:]+(\d{6})\b/i;

export const acmeRule: ProviderRule = {
  name: "provider:acme",
  matches: (from) => matchesDomain(from, ["acme.example"]),
  extract: ({ subject, plainText }) =>
    matchCodeInSources([CODE_PATTERN], subject, plainText),
};
```

- Match the sender with `matchesDomain()`, which handles subdomains and rejects lookalikes such as `acme.example.evil.test`. Do not use `from.includes(...)`.
- Put the code in capture group 1, and anchor it to nearby wording. Do not match any bare 6-digit number.
- Return `null` when unsure, so the generic extractor can try.
- Do not use the `g` or `y` regex flags (they keep state between calls) or nested quantifiers (email bodies are untrusted input).

### 2. Register it

Import the rule in `packages/extractor/src/rules/index.ts` and add it to `providerRules`. The first rule that returns a code wins.

### 3. Add a fixture

Add an **anonymized** email to `packages/extractor/tests/fixtures/sample-emails.ts`, following the rules below:

```ts
export const ACME_OTP_EMAIL: ExtractionInput = {
  from: "Acme <no-reply@acme.example>",
  subject: "Sign in to Acme",
  text: "Your Acme code is 482910. It expires in 10 minutes.",
};
```

### 4. Add tests

In `packages/extractor/tests/extractor.test.ts`, cover at least:

- the expected `otpCode` and `matchedRule`;
- an email from the same provider that contains numbers but no OTP (such as a receipt), expecting `otpCode` to be `null`;
- any HTML layout or language variant the rule is meant to support.

## Anonymizing Email Fixtures (Required)

Git history is permanent, so anonymize **before your first commit**, not just before opening the pull request. Pull requests containing real data will be closed.

- [ ] **OTP codes:** replace with made-up digits of the same length, even if expired.
- [ ] **Links:** replace every token, signature, user ID, and tracking parameter. Keep only the URL shape, for example `https://app.example.com/verify?token=tok_123456`.
- [ ] **Email addresses:** use `user@example.com`. Only the provider's public sender address may stay, when the rule needs it.
- [ ] **Personal data:** remove names, phone numbers, postal addresses, IP addresses, locations, device names, and order or account numbers.
- [ ] **Headers:** include only `from` and `subject`. Do not commit raw `.eml` files, `Received`, `Message-ID`, or DKIM headers.
- [ ] **Encoded content:** check base64, quoted-printable, hidden preheader text, HTML comments, and tracking pixels for the same data.

## Project Rules

- `packages/extractor` has zero runtime dependencies and uses no `node:*` or Cloudflare-specific APIs.
- `apps/worker` must run without `nodejs_compat`.
- Never commit API keys, secrets, or a real `database_id`. Use the gitignored `apps/worker/wrangler.local.toml` and `.dev.vars`.

## Before Opening a Pull Request

```bash
pnpm typecheck
pnpm test
pnpm build
(cd apps/worker && npx wrangler deploy --dry-run)
```

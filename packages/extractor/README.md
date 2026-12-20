# @cf-auto-otp/extractor

Zero-dependency TypeScript OTP code and verification-link extraction engine for Node.js, Bun, Deno, and Cloudflare Workers.

## Installation

```bash
npm install @cf-auto-otp/extractor
```

## Usage

```ts
import { extractOtpAndLinks } from "@cf-auto-otp/extractor";

const result = extractOtpAndLinks({
  from: "no-reply@example.com",
  subject: "Your verification code",
  html: "<p>Use this code: <strong>482-910</strong></p>",
});

console.log(result);
// {
//   otpCode: "482910",
//   otpConfidence: 0.95,
//   matchedRule: "generic-6digit",
//   verificationLinks: []
// }
```

## Features

- English & Indonesian OTP keyword support (`verification code`, `one-time password`, `kode verifikasi`, `kode OTP`, `kata sandi sekali pakai`)
- Linear HTML comment/style/script stripping (including Outlook `<!--[if mso]>` blocks)
- Keyword-anchored split-digit (`<td>`/`<span>`) and separated (`482-910`, `482 910`) OTP reconstruction
- False-positive filtering for years, hex colors, currencies, phone numbers, postal/ZIP codes, promo codes, and invoice IDs
- Verification link prioritization and social/tracking/asset URL filtering

## License

[MIT](./LICENSE)

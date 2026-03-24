# Security Hardening Notes

This document summarizes the security-focused changes that were added during the recent hardening pass.

## Route changes

- `POST /account/verify`
  - Replaced the previous state-changing `GET /account/verify` route.
  - Sending a verification email now requires a CSRF-protected form post.

- `GET /account/verify/:token`
  - Now validates the actual URL token against the stored verification token.
  - Clears the one-time token fields after successful verification.

- `POST /account/unlink/:provider`
  - Replaced the previous state-changing `GET /account/unlink/:provider` route.
  - Account unlink actions now require a CSRF-protected form post.

- `GET /api/stripe`, `POST /api/stripe`
- `GET /api/twilio`, `POST /api/twilio`
  - These routes now require authentication.
  - The POST routes also use the stricter route limiter.

## SSRF and command execution hardening

- `GET /api/link-preview`
  - Only allows `http` and `https` URLs.
  - Rejects URLs with embedded credentials.
  - Rejects localhost, private IP space, and hostnames that resolve to private or special-use addresses.
  - Disables automatic redirects.
  - Applies a request timeout and response-size cap.

- `GET /api/diagnostics`
  - Replaced shell `exec(...)` usage with `execFile(...)`.
  - Validates `port` as a numeric value in the range `1-65535`.
  - Prevents shell metacharacters from being interpreted as commands.

## Enumeration and privacy hardening

- Local email/password login now returns the same failure message for:
  - unknown email addresses
  - provider-only accounts without a local password
  - incorrect passwords

- `GET /account/search`
  - Still requires authentication.
  - Now uses the stricter route limiter.
  - Validates and normalizes the email query.
  - Returns only `{ found: true|false }` instead of user profile data.

## Path handling and object merge hardening

- `GET /api/exports`
  - Replaced the prefix-based path containment check.
  - Now uses `path.relative(...)` so sibling directories like `../exports_backup/...` are rejected.

- `POST /account/preferences`
  - Preference merges now ignore dangerous object keys such as `__proto__`, `prototype`, and `constructor`.
  - This prevents prototype-pollution style payloads from altering global object behavior.

## SMTP TLS hardening

- Transactional email delivery now fails closed on invalid SMTP certificate chains.
- The previous insecure retry path with `rejectUnauthorized = false` has been removed.
- If SMTP certificate validation fails, the app now logs the issue and returns the configured user-facing error instead of downgrading TLS protection.

## Request log redaction

- Request logging now redacts token-bearing account URLs before they are written to logs.
- The following path patterns are masked:
  - `/reset/:token`
  - `/login/verify/:token`
  - `/account/verify/:token`
- Sensitive query parameters such as `token`, `code`, and `apiKey` are also redacted.

## AI abuse controls

Dedicated rate limiters were added for public AI POST endpoints:

- `RATE_LIMIT_AI`
  - Default: `20` requests per hour
  - Applies to:
    - `POST /ai/openai-moderation`
    - `POST /ai/llm-classifier`
    - `POST /ai/ai-agent/chat`

- `RATE_LIMIT_AI_HEAVY`
  - Default: `5` requests per hour
  - Applies to:
    - `POST /ai/rag/ingest`
    - `POST /ai/rag/ask`

Adjust these environment variables if your deployment needs different limits.

## Regression tests added

The hardening changes are covered by tests in:

- `test/app.test.js`
- `test/user.security.test.js`
- `test/api.security.test.js`
- `test/passport.test.js`

These tests cover:

- route hardening for auth-protected and POST-only endpoints
- email verification token validation
- SSRF rejection paths
- command injection rejection paths
- generic login failure behavior
- AI route rate limiting

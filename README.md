# Persvault 0.3.0 — account recovery release

This release adds account recovery so family members can get back in without
the owner resetting anything by hand. It remains a private staging release.
No hosting deployment or DNS change is part of this delivery.

## What changed

- **Wrapped vault key (key_version 2).** New accounts get a random vault key.
  The password-derived key now wraps (encrypts) that vault key instead of
  being the vault key, and a second wrapped copy is made under a recovery
  key. Changing or resetting a password only re-wraps the same vault key —
  records and document images are never re-encrypted.
- **Recovery key.** Shown once at sign-up (copy/download, confirmation
  required). Forgot password = email + recovery key + new password; records
  stay intact. Existing (v1) accounts are prompted at unlock to set one up;
  the upgrade wraps their existing vault key in place, records and PIN
  unchanged.
- **Forgot PIN by email code.** A 6-digit code (15-minute expiry, hashed at
  rest, attempt-limited) is emailed via Resend; resetting also requires the
  account password, so email possession alone cannot reset a PIN.
- **Change password / change PIN while signed in**, and **email
  verification** by emailed code. A successful PIN reset also marks the
  email verified.
- Migration `drizzle/0002_recovery_keys.sql` is additive only: new nullable
  columns on `users` (existing rows default to key_version 1) and a new
  `reset_codes` table. Released migrations 0000/0001 are byte-identical.

## Recovery rules, plainly

- Forgot password: you need your **recovery key**. There is no email-only
  password reset, by design.
- Forgot PIN: you need your **password** plus a code sent to your email.
  This only works once the owner has configured email sending (below).
- Lose **both** password and recovery key: the encrypted records cannot be
  recovered by anyone, including the owner. Keep the recovery key somewhere
  safe and private; anyone holding it, plus your email, can reset your
  password.

## Email configuration (owner, required for PIN reset / verification)

PIN reset and email verification send through Resend and stay unavailable
(with a clear in-app message) until both values are set on the Worker:

```sh
npx wrangler secret put RESEND_API_KEY --config dist/server/wrangler.selfhost.json
```

and a `MAIL_FROM` variable (e.g. `Persvault <vault@yourdomain.com>`) set in
the Cloudflare dashboard under the Worker's Settings → Variables, or in the
generated Wrangler config. The sending domain must be verified in Resend
(SPF/DKIM DNS records) or mail will not deliver. Never commit the API key.

## Start locally

Requires Node.js >=22.13.0; verified runtime: Node.js 24.19.0.

```
npm ci --ignore-scripts
npm test
npx tsc --noEmit
```

Build the standalone Cloudflare Worker with `FOLIO_SELF_HOST=1` in the
environment and `npm run build`. See CLOUDFlARE-DEPLOYMENT.md for resource
configuration. Do not apply remote migrations or deploy until separately
authorized. Existing DB and FILES identities must be retained. When
deploying this release, apply migration 0002 to D1 **before** the new Worker
serves traffic.

## Limitations

This still does not implement admin approval, independent-factor MFA, total
account storage quotas or signed native installers. The PIN remains a
knowledge factor, not MFA. Registration remains open to anyone who can reach
the hostname, so keep the access allowlist (e.g. Cloudflare Access) in front
and add each family member's email to it before inviting them.

Backup content is limited to 32 MB (including base64 image encoding);
accepted backup files are limited to 64 MB. The browser holds decrypted
content in memory during the operation. Closing or locking the vault cancels
further work where possible. Failed network cleanup can leave encrypted
orphan files. Do not delete storage objects without checking references.

Read BACKUP-RESTORE.md and VERIFICATION-REPORT.md before use. Human-readable
CSV, Excel and PDF exports are separate and contain plaintext.

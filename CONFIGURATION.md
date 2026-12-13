**0.2.0 update:** Encrypted backup and additive import are now implemented; see BACKUP-RESTORE.md and VERIFICATION-REPORT.md. Statements below about the older release lacking backup import are superseded. Account password/PIN recovery is still absent. No deployment is authorized by this document.

# Persvault configuration reference

## Values you supply

Edit `deployment.settings.json` with a plain-text editor. Keep valid JSON: quoted keys/strings, commas between fields, no comments or trailing commas.

| Key | Meaning | Where to obtain it |
| --- | --- | --- |
| workerName | Unique application name, e.g. persvault-crm | Choose it; retain it on future updates |
| databaseName | Exact D1 database name | Cloudflare dashboard, Workers & Pages / D1 |
| databaseId | Real D1 UUID, NOT an account ID | Your database's overview or creation output |
| documentBucketName | Exact private R2 bucket name, e.g. persvault-documents | R2 dashboard or bucket creation output |
| customDomain | Hostname only, e.g. vault.yourdomain.com; no https or slash | A domain you control; empty string uses workers.dev |
| accountId | Optional Cloudflare account ID, web package only | Account overview; helps select the correct account |
| nativeAppUrl | Actual HTTPS web deployment URL, source package only | Successful deployment output |
| nativeIdentifier | Unique reverse-domain native identifier, source only | Choose from a domain you control |
| nativeAppName | Native display name, source only | Persvault |

The source package retains historical default resource names such as folio-crm for compatibility. They are examples, not required branding. For an existing deployment keep the REAL existing names and database ID. Renaming or creating resources does not move stored data.

Example WEB settings (replace the database ID before running configure):

```json
{
  "workerName": "persvault-crm",
  "databaseName": "persvault-crm-db",
  "databaseId": "REPLACE_WITH_YOUR_D1_DATABASE_ID",
  "documentBucketName": "persvault-documents",
  "customDomain": "",
  "accountId": ""
}
```

For the SOURCE package, keep its nativeAppUrl/nativeIdentifier/nativeAppName fields. Its existing hosting helper does not read accountId; select the correct account during Wrangler login or set CLOUDFLARE_ACCOUNT_ID in the deployment shell if your login can access multiple accounts.

## Bindings and generated files

| Binding or file | Purpose |
| --- | --- |
| DB | Required D1 binding: account identities, authentication verifiers, encrypted vault, sessions, attempt counters |
| FILES | Required private R2 binding: encrypted contact/document images |
| drizzle/*.sql | Ordered schema migrations; do not edit released migrations or manually rerun them |
| dist/server/wrangler.deploy.json | Generated WEB-package deployment configuration |
| dist/server/wrangler.selfhost.json | Generated SOURCE-package deployment configuration |
| dist/client | Public browser assets; not a working standalone CRM |
| dist/server/index.js | Cloudflare Worker entrypoint; not a Node/VPS server |

Generate configuration again after changing settings. Inspect the generated D1 ID, bucket name and hostname before any command containing --remote. Do not deploy the raw build's `wrangler.json`: it contains local placeholder bindings. Use only the generated deploy/selfhost configuration documented above.

## Authentication and secrets

- `npx wrangler login` authorizes deployment with your Cloudflare account. This is separate from users' Persvault logins.
- CLI/CI authentication may use CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID. Store tokens in your local secret manager or CI secret store, never in these packages or settings JSON. Use narrowly scoped permissions for the required Worker, D1, R2 and domain operations.
- Account recovery (0.3.0): forgot password uses the user's recovery key and
  needs no email service. Forgot PIN and email verification send 6-digit
  codes through Resend and require two Worker values, neither of which is
  ever committed to the repo:
  - `RESEND_API_KEY` — a Worker **secret**:
    `npx wrangler secret put RESEND_API_KEY --config dist/server/wrangler.selfhost.json`
  - `MAIL_FROM` — a Worker **variable**, e.g.
    `Persvault <vault@yourdomain.com>`, set in the Cloudflare dashboard
    (Worker → Settings → Variables) or the generated Wrangler config.
  The sending domain must be verified in Resend (SPF/DKIM DNS records) or
  codes will not deliver. Until both values exist, PIN reset and email
  verification return a clear "not configured yet" message and everything
  else works as before. No Twilio/SMS, OAuth or OpenAI key is required.
- The source build helper sets FOLIO_SELF_HOST=1 to omit the Sites integration. Preserve the legacy variable name. The prebuilt web package already has that mode applied.
- FOLIO_SETTINGS_FILE is an optional SOURCE helper override for the settings-file path. The WEB helper accepts `--settings /absolute/path/to/settings.json`.
- `.openai/hosting.json` in SOURCE identifies the original Sites project and logical bindings. It is not a Cloudflare API credential. Do not change its project ID to deploy independently; use hosting:prepare instead.

## Access and storage

The independently hosted app does NOT inherit GPT Sites' owner-only access gate. Anyone who can reach it can attempt registration. Protect the application hostname with an access allowlist before storing real credentials, and ensure alternative workers.dev/preview URLs cannot bypass that restriction. Do not make the R2 bucket public, attach a public R2 domain, or enable r2.dev access. No direct browser-to-R2 CORS setup is required: encrypted uploads go through the authenticated Worker.

A D1 backup alone cannot restore image files. Keep the D1 account IDs and matching R2 object keys together. Deleting/recreating accounts changes IDs and breaks that association. Password/PIN reset by manual database editing is NOT a supported recovery procedure — use the recovery key (password) or emailed code (PIN) flows added in 0.3.0.

## Limits currently implemented

- Vault payload: approximately 1.8 million base64 characters; category/entry/profile icons occupy that payload.
- Icons are resized to a maximum dimension of 256 pixels.
- Document/contact images: PNG, JPEG or WebP, up to 5 MB and 32 megapixels, 20 images per entry in the interface.
- No total per-user R2 quota. The interface's image-count/type checks are not server-enforced content validation of the encrypted files.
- Client idle lock: two minutes. Server session maximum: eight hours. Failed/offline logout cannot guarantee immediate server revocation.
- Password: interface minimum 12 characters; PIN: interface requires 8-12 digits. Server receives derived proofs, not plaintext secrets.
- Recovery (0.3.0): recovery key resets a forgotten password; emailed code + password resets a forgotten PIN. No admin approval, audit dashboard, biometric or SMS MFA. Email ownership is verified by code once Resend is configured; phone ownership is not verified.


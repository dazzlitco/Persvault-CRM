# Requirements status — 0.3.0

This is an incremental development release, not completion of the supplied master specification.

| Area | Status | Evidence / remaining work |
| --- | --- | --- |
| Existing vault and encryption compatibility | Preserved | Fixed legacy decryption fixture, derivation proof and unchanged migration hashes |
| Encrypted backup and import | Implemented with limits | Saved records/templates/images; previewed additive restore; independent backup passphrase; 32 MB content cap; profile included but not applied |
| Ten category templates and custom fields | Existing / partial | Original templates retained; richer typed fields, stable template field/section IDs and explicit template migration previews remain |
| Nested categories and ordering | Existing / partial | Original sidebar nesting and order controls retained; comprehensive drag/keyboard and dirty-navigation review remains |
| Exports and search | Existing / partial | CSV/Excel/PDF and search retained; broad format fidelity and accessibility coverage remain |
| Private encrypted image storage | Existing / partial | Ownership-scoped endpoints and encrypted bytes retained; account quota, reference ledger and audited cleanup remain |
| Login and PIN | Existing / partial | Password and PIN are knowledge factors; no independent MFA. Email verification by code added in 0.3.0 (needs Resend configured) |
| Admin approval and account lifecycle | Missing | No admin/owner portal, approval, suspension or audit workflow |
| Password/PIN recovery | Implemented with limits (0.3.0) | Forgot password needs the recovery key (no email-only reset, by design); forgot PIN needs password + emailed code and Resend configured; lose password + recovery key = records unrecoverable. Legacy v1 accounts must complete the in-app recovery setup prompt |
| PWA | Existing / partial | Public-only cache tests; no secure offline-vault capability |
| Native packaging | Source only | Original Tauri source; no signed or device-tested installers |
| Deployment configuration | External configuration required | DB/FILES identities, hosting account, private access policy; no deployment performed |
| Public release security gates | Unmet | Independent review, account lifecycle, real MFA and quotas still required; recovery implemented in 0.3.0 |

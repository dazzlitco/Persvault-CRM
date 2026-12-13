**0.3.0 update:** Account recovery is now implemented — recovery key for
forgotten passwords, PIN reset by emailed code, change password/PIN while
signed in, and email verification. See README.md. Statements below about
recovery being absent are superseded. Email sending (Resend) must be
configured by the owner before PIN reset / verification can deliver codes.
No deployment is authorized by this document.

## 0.3.0 — account recovery

- Wrapped vault keys (key_version 2): random vault key wrapped by the
  password-derived key and by a recovery-key-derived key. Password change
  and reset re-wrap only; vault cipher and document images untouched.
- Recovery key shown once at sign-up with copy/download and a saved
  confirmation. Legacy v1 accounts get a setup prompt at unlock (banner
  until done); upgrade wraps the existing vault key in place.
- Forgot password flow (email + recovery key + new password), forgot PIN
  flow (email code + password + new PIN), change password/PIN in profile
  security settings, email verification by code.
- Additive migration 0002 (wrapped-key/recovery columns, email_verified_at,
  reset_codes table). Reset codes are 6 digits, 15-minute expiry, hashed at
  rest, 5-attempt limit, single use; requesting a code never reveals whether
  an account exists.
- Lose both password and recovery key and the records are unrecoverable —
  there is deliberately no email-only password reset.

**0.2.0 update:** Encrypted backup and additive import are now implemented; see BACKUP-RESTORE.md and VERIFICATION-REPORT.md. Statements below about the older release lacking backup import are superseded. Account password/PIN recovery is still absent. No deployment is authorized by this document.

# Persvault update - September 19, 2026

## September 22 Contacts

- Follow-up: context-specific entry titles, field examples, section/category/subcategory names, search prompts and sign-in/profile placeholders. Custom fields use their current names; example values are hints only and are never stored. Empty views identify the active category instead of referring to every record as an account.

- Added Contacts with Personal, Family, Relatives, Class fellows, Colleagues and Others subcategories.
- Editable Name, Address, Phone, WhatsApp, Email, ID Card and Photo fields, with Facebook, Instagram, LinkedIn, X and other URLs grouped under Social Handles.
- Encrypted photo/ID-card image uploads reuse the existing preview, hide/show, removal and original download controls. Image limits and export restrictions remain unchanged.
- A one-time upgrade preserves saved entries and existing custom categories; deleted Documents categories are not restored. Contacts and its fields/subcategories support existing customization, search and export controls.

## September 19 update

- Replaced the website logo with the supplied new WebP. Blue action buttons, cyan accents, violet record selection and neutral surfaces match the brand.
- Sidebar subcategories start collapsed and have separate accessible expand/collapse arrows. Horizontal subcategory tabs remain available.
- Documents includes Identity documents and Other documents, custom subcategories, editable fields and encrypted image attachments in private R2 storage.
- Images support preview, hide/show, removal and original download. Upload limits are 5 MB, 32 megapixels and 20 images per entry. Exports contain attachment metadata, not image binaries.
- Separate server-verified 8-12 digit PIN required after the password. Existing users enroll after password verification; legacy sessions are invalidated. This is not independent-factor MFA. No biometric/SMS or PIN recovery is included.
- Two-minute inactivity lock clears private UI and drafts, including after device sleep. Manual lock is available; late image callbacks cannot reopen cleared content.
- Production build, TypeScript and 18 automated tests passed. Local API checks covered PIN gating/throttling, encrypted image round trip, account isolation, origin rejection, deletion, logout and stale-save conflicts.
- Updated independent-hosting configuration for a private R2 document bucket. Personal Cloudflare deployment remains separate and has not been performed.
- Focused verification, not a comprehensive security audit. Keep the review site owner-private. Back up D1 and R2 together; interrupted uploads can leave encrypted orphan objects. Native image-upload/device checks remain outstanding.

## September 17 refinement

- Entry editor asks before discarding changes and requests a browser warning when leaving with an open draft.
- Entry fields are disabled during saving so edits cannot be silently omitted from an in-flight save.
- Section rename updates use the current draft; logout clears remaining dialog state.
- Malformed JSON and non-object API bodies return validation errors instead of server errors; registration rejects undersized encrypted payloads.
- Includes the pending nested sidebar subcategory layout and updated deployment documentation.
- TypeScript, production build and 14 automated tests passed. Local API checks passed for registration, phone login, encryption, account isolation, cross-origin rejection, stale writes and logout revocation.
- This was a focused debugging pass, not a comprehensive security audit or browser/device interaction certification.

## September 11 customizations

- My Websites has repeatable Integrated Apps & Platforms sections with editable section titles, Login Email, Login Password, and per-section add/remove fields.
- Business Emails has an Add Buzz Email action; each email section can be renamed or removed before saving.
- Platforms & apps has a default Platform/App-1 subcategory and an Add subcategory action. Subcategory names, icons, ordering and deletion use Customize categories. Each subcategory has its own entries and reusable field template.
- Platforms/Apps Links is a new category with Platform/App name, URL and Use case; entry icons and custom fields use the existing editor.
- Parent category searches and exports include child records. Export category names retain the parent/subcategory path.
- Version 3 migration preserves saved entries and custom templates, and does not restore My Websites if previously deleted.
- Verification: 12 automated tests, TypeScript checking and production build passed. Browser interaction testing was not performed.

## September 10 baseline

## Included

- Global search with separate category and entry results; category-specific filtering. Matching includes titles, platforms, field names, sections and stored values, inside the unlocked vault.
- My Websites with Admin Area, five Buzz Email sets, Plugins Activated and Domain & Hosting Platform. Additional plugin sets can be added.
- Editable section names, add/remove fields and sections, and an option to use an entry's fields as the category's template for future entries.
- Uploaded logos and preset icons for entries and categories. Uploaded images are reduced to at most 256 pixels and encrypted with the vault.
- Category deletion with explicit confirmation of the affected records; entry deletion and field removal remain available.
- One-time migration for existing vaults, preserving records and category customizations. Deleted new categories are not re-added after saving.
- Section labels preserved in CSV, Excel and PDF exports.
- Installable web-app manifest, real platform icons and a public offline screen. Sensitive API responses and account pages are not cached by the service worker.
- Independent Cloudflare Workers/D1 build and deployment scripts, one settings file, a step-by-step guide and Tauri native client source.

## Verification

- TypeScript checking and production web build.
- Automated search, migration, deletion, export-group and encryption tests.
- Local API integration checks: registration, email/phone sign-in, user isolation, stale-write protection, cross-origin protection, sign-out and encrypted data recovery.
- Real CSV, Excel and PDF generation; Excel account numbers retain leading zeros.
- Service-worker tests covering API/write non-interception, offline navigation, and manifest icon files/dimensions.
- Independent-hosting build and Cloudflare deployment dry run, with no remote account changes.
- Tauri CLI inspected the native configuration and generated Windows, macOS, Android and iOS icon assets.

## Remaining release checks

No signed native installers or store packages are included. Rust/Cargo were absent on this computer; native compilation, device testing, signing and store submission require the relevant build machines and developer accounts. Native clipboard, image upload and export behavior need target-device testing. HarmonyOS NEXT requires a separate native port. The deployment guide explains the supported Android-based Huawei route.

Browser interaction/screenshot testing, actual device installation, and hosted WebMCP invocation were not performed as part of this update. Automated web/data checks are not a substitute for those release checks.

The existing site remains private. No custom domain, paid hosting account, store account or signing credential was configured on the user's behalf. The source archive excludes user records, test databases, dependencies, credentials and generated deployment bundles.


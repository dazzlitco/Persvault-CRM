# Encrypted backup and restore

1. Unlock the vault and save or cancel any entry edits.
2. Select **Encrypted backup** in the workspace top bar.
3. Enter and confirm a separate passphrase of at least 12 characters.
4. Choose **Download encrypted backup**. A `.persvault` file contains saved records, category templates, profile metadata and all referenced image bytes, encrypted together. Failure to fetch or decrypt an image fails the whole backup; no incomplete download is reported as successful.
5. Keep the passphrase separately and retain more than one backup copy.

To restore, unlock the destination vault, enter the backup passphrase and open the `.persvault` file. Review the counts and choose **Confirm: add these records**. Existing records and profile remain intact. Imported records and categories receive fresh internal IDs while labels, field values, ordering and parent relationships are retained. Images are encrypted for the destination vault. Repeating the import adds duplicate copies.

The profile is included in the backup but does not overwrite the destination profile. Login identities, PINs, session tokens and server authentication verifiers are not backed up. This feature is not password/PIN recovery. No server or administrator can retrieve a forgotten backup passphrase.

Limits: 32 MB serialized content; 64 MB input file; existing per-image and encrypted vault limits still apply. Large collections need operator-managed coordinated D1 and private R2 backups. Browser memory consumption may be several times the file size. Keep this release in private staging pending broader device and security testing.

Before uploads, malformed payloads and excessive destination vault size are rejected. A failed upload triggers best-effort cleanup of newly assigned keys. An uncertain save response never triggers deletion of potentially referenced images. Reopen the vault and check before retrying; unresolved uploads may require operator review. No existing document is deliberately deleted by additive restore.

Operational disaster recovery still requires matching D1 and R2 backups. Do not reset database password/PIN verifier columns to recover encrypted data. No schema migration is introduced by this release.

Account recovery is separate from backups (0.3.0): a forgotten password is
reset with the account recovery key, and a forgotten PIN with an emailed
code plus the password. A backup passphrase still only unlocks that backup
file, and a recovery key does not decrypt a `.persvault` backup.

import { encode, decode } from './model.ts';

// Wrapped-vault-key recovery (key_version 2).
//
// Legacy accounts (v1) encrypt the vault and document images directly with
// the AES key derived from the password (see keys() in model.ts). New and
// upgraded accounts (v2) use a random 32-byte vault key; the password-derived
// key becomes a key-encryption key (KEK) that wraps the vault key, and a
// second wrapped copy is made under a recovery-key-derived KEK. Changing or
// resetting the password only re-wraps the same vault key, so the vault
// cipher and every document image stay untouched.

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function randomVaultKeyBytes(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export async function importVaultKey(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error('Vault key must be 32 bytes.');
  return crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, [
    'encrypt',
    'decrypt',
  ]);
}

export async function wrapVaultKey(
  raw: Uint8Array,
  kek: CryptoKey,
): Promise<{ iv: string; cipher: string }> {
  if (raw.length !== 32) throw new Error('Vault key must be 32 bytes.');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kek, raw as BufferSource),
  );
  return { iv: encode(iv), cipher: encode(cipher) };
}

export async function unwrapVaultKey(
  wrapped: { iv: string; cipher: string },
  kek: CryptoKey,
): Promise<Uint8Array> {
  const iv = decode(wrapped.iv);
  const cipher = decode(wrapped.cipher);
  if (iv.length !== 12 || cipher.length !== 48)
    throw new Error('Wrapped vault key is malformed.');
  const raw = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, kek, cipher),
  );
  if (raw.length !== 32) throw new Error('Wrapped vault key is malformed.');
  return raw;
}

// The raw bytes of the legacy (v1) vault key for a password+salt pair:
// PBKDF2-SHA-256, 600k iterations, first 32 of the 512 derived bits —
// exactly the key keys() imports. Lets a v1 account wrap its existing vault
// key during upgrade without re-encrypting the vault or any images.
export async function legacyRawVaultKeyBytes(
  password: string,
  salt: string,
): Promise<Uint8Array> {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt: decode(salt) },
      material,
      512,
    ),
  );
  return bits.slice(0, 32);
}

// Recovery key: 20 random bytes (160 bits) as 32 Crockford base32 characters,
// displayed grouped in 4s with a PV- prefix, e.g. PV-AB12-CD34-...
export function generateRecoveryKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(value >>> bits) & 31];
    }
  }
  const groups = out.match(/.{4}/g) || [];
  return 'PV-' + groups.join('-');
}

// Accepts the displayed form or a hand-typed variant: any case, spaces or
// dashes anywhere, optional PV- prefix, and the usual look-alike letters
// (O for 0, I/L for 1). Returns the canonical 32-character form used for key
// derivation, or null if the input cannot be a recovery key.
export function normalizeRecoveryKey(input: string): string | null {
  if (typeof input !== 'string') return null;
  let text = input.trim().toUpperCase();
  if (text.startsWith('PV-') || text.startsWith('PV ')) text = text.slice(3);
  text = text.replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return /^[0-9A-HJKMNP-TV-Z]{32}$/.test(text) ? text : null;
}

export function isValidRecoveryKey(input: string): boolean {
  return normalizeRecoveryKey(input) !== null;
}

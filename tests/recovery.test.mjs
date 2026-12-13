import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { keys, encode, seal, unseal, emptyVault } from '../app/model.ts';
import {
  randomVaultKeyBytes,
  importVaultKey,
  wrapVaultKey,
  unwrapVaultKey,
  legacyRawVaultKeyBytes,
  generateRecoveryKey,
  normalizeRecoveryKey,
  isValidRecoveryKey,
} from '../app/recovery.ts';
import {
  generateResetCode,
  hashResetCode,
  isResetCodeFormat,
  isResetCodeUsable,
  RESET_CODE_TTL_MS,
} from '../app/reset-codes.ts';

const salt = () => encode(crypto.getRandomValues(new Uint8Array(16)));

test('wrap/unwrap round-trip, wrong KEK fails', async () => {
  const raw = randomVaultKeyBytes();
  const kek = (await keys('correct horse battery staple', salt())).key;
  const wrong = (await keys('wrong horse battery staple', salt())).key;
  const wrapped = await wrapVaultKey(raw, kek);
  assert.equal(wrapped.iv.length, 16);
  assert.equal(wrapped.cipher.length, 64);
  assert.deepEqual(await unwrapVaultKey(wrapped, kek), raw);
  await assert.rejects(() => unwrapVaultKey(wrapped, wrong));
  await assert.rejects(() => wrapVaultKey(new Uint8Array(16), kek));
});

test('recovery key format and normalization', () => {
  const display = generateRecoveryKey();
  assert.match(display, /^PV(-[0-9A-HJKMNP-TV-Z]{4}){8}$/);
  const normalized = normalizeRecoveryKey(display);
  assert.equal(normalized.length, 32);
  assert.equal(normalizeRecoveryKey(normalized.toLowerCase()), normalized);
  assert.equal(normalizeRecoveryKey(display.replaceAll('-', ' ')), normalized);
  assert.equal(normalizeRecoveryKey('  ' + display + '  '), normalized);
  // Look-alike letters typed by hand: O for 0, I/L for 1.
  const withZerosAndOnes = 'PV-' + '01'.repeat(16);
  assert.equal(normalizeRecoveryKey(withZerosAndOnes), '01'.repeat(16));
  assert.equal(normalizeRecoveryKey('PV-' + 'OI'.repeat(16)), '01'.repeat(16));
  assert.equal(normalizeRecoveryKey('PV-' + 'OL'.repeat(16)), '01'.repeat(16));
  assert.ok(isValidRecoveryKey(display));
  for (const bad of ['', 'PV-1234', 'not a key', 'PV-' + 'U'.repeat(32), 'A'.repeat(31), 'A'.repeat(33), null, 42])
    assert.equal(normalizeRecoveryKey(bad), null, String(bad));
  assert.notEqual(generateRecoveryKey(), generateRecoveryKey());
});

test('legacy raw vault key bytes decrypt data sealed with keys().key', async () => {
  const password = 'legacy-password-123';
  const s = encode(new Uint8Array(16).fill(9));
  const derived = await keys(password, s);
  const vault = emptyVault('Legacy');
  const sealed = await seal(vault, derived.key);
  const raw = await legacyRawVaultKeyBytes(password, s);
  assert.equal(raw.length, 32);
  assert.deepEqual(await unseal(sealed, await importVaultKey(raw)), vault);
  // And wrapping that raw key (the v1 -> v2 upgrade) preserves access.
  const kek = (await keys(password, salt())).key;
  const unwrapped = await unwrapVaultKey(await wrapVaultKey(raw, kek), kek);
  assert.deepEqual(await unseal(sealed, await importVaultKey(unwrapped)), vault);
});

test('v2 flow: recovery unwrap, password reset re-wrap, vault intact', async () => {
  const vault = emptyVault('Family');
  vault.entries = [{ id: 'e1', category: 'email', title: 'Keep me', fields: [], updated: '' }];
  const raw = randomVaultKeyBytes();
  const vaultKey = await importVaultKey(raw);
  const sealed = await seal(vault, vaultKey);

  const passwordSalt = salt();
  const passwordKek = (await keys('first-password-123', passwordSalt)).key;
  const wrappedForPassword = await wrapVaultKey(raw, passwordKek);

  const recoveryDisplay = generateRecoveryKey();
  const recoverySalt = salt();
  const recoveryDerived = await keys(normalizeRecoveryKey(recoveryDisplay), recoverySalt);
  const wrappedForRecovery = await wrapVaultKey(raw, recoveryDerived.key);

  // Forgot password: recovery key unwraps the same vault key.
  const recoveredRaw = await unwrapVaultKey(
    wrappedForRecovery,
    (await keys(normalizeRecoveryKey(recoveryDisplay.toLowerCase()), recoverySalt)).key,
  );
  assert.deepEqual(recoveredRaw, raw);
  assert.deepEqual(await unseal(sealed, await importVaultKey(recoveredRaw)), vault);

  // Reset: re-wrap under the new password; old password no longer unwraps
  // the new copy, new password does, vault cipher never changed.
  const newSalt = salt();
  const newKek = (await keys('second-password-456', newSalt)).key;
  const rewrapped = await wrapVaultKey(recoveredRaw, newKek);
  assert.deepEqual(await unwrapVaultKey(rewrapped, newKek), raw);
  await assert.rejects(() => unwrapVaultKey(rewrapped, passwordKek));
  assert.deepEqual(
    await unseal(sealed, await importVaultKey(await unwrapVaultKey(wrappedForPassword, passwordKek))),
    vault,
  );
});

test('reset code generation, hashing and usability window', async () => {
  for (let i = 0; i < 50; i++) assert.match(generateResetCode(), /^\d{6}$/);
  assert.ok(isResetCodeFormat('012345'));
  for (const bad of ['12345', '1234567', 'abcdef', '', null, 123456])
    assert.equal(isResetCodeFormat(bad), false);
  const hash = await hashResetCode('123456', 'user-1', 'pin');
  assert.match(hash, /^[0-9a-f]{64}$/);
  assert.equal(hash, await hashResetCode('123456', 'user-1', 'pin'));
  assert.notEqual(hash, await hashResetCode('123456', 'user-2', 'pin'));
  assert.notEqual(hash, await hashResetCode('123456', 'user-1', 'verify'));
  assert.notEqual(hash, await hashResetCode('654321', 'user-1', 'pin'));
  const now = 1_000_000;
  const row = { expires: now + RESET_CODE_TTL_MS, attempts: 0, used_at: null };
  assert.ok(isResetCodeUsable(row, now));
  assert.equal(isResetCodeUsable(row, now + RESET_CODE_TTL_MS), false);
  assert.equal(isResetCodeUsable({ ...row, used_at: now }, now), false);
  assert.equal(isResetCodeUsable({ ...row, attempts: 5 }, now), false);
  assert.ok(isResetCodeUsable({ ...row, attempts: 4 }, now));
});

test('recovery migration is additive and journalled', () => {
  const sql = readFileSync(new URL('../drizzle/0002_recovery_keys.sql', import.meta.url), 'utf8');
  for (const fragment of [
    'CREATE TABLE `reset_codes`',
    'CREATE INDEX `reset_codes_user_purpose_idx`',
    'ADD `key_version` integer DEFAULT 1 NOT NULL',
    'ADD `wrapped_key_iv` text',
    'ADD `wrapped_key` text',
    'ADD `recovery_salt` text',
    'ADD `recovery_verifier` text',
    'ADD `recovery_wrapped_key_iv` text',
    'ADD `recovery_wrapped_key` text',
    'ADD `email_verified_at` integer',
  ]) assert.ok(sql.includes(fragment), fragment);
  assert.doesNotMatch(sql, /DROP\s+TABLE|DELETE\s+FROM|UPDATE\s+`users`\s+SET/i);
  const journal = JSON.parse(
    readFileSync(new URL('../drizzle/meta/_journal.json', import.meta.url), 'utf8'),
  );
  assert.deepEqual(
    journal.entries.map((e) => e.tag),
    ['0000_true_ares', '0001_blushing_lady_bullseye', '0002_recovery_keys'],
  );
  assert.ok(existsSync(new URL('../drizzle/meta/0002_snapshot.json', import.meta.url)));
});

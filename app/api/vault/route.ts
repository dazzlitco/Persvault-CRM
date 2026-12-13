import { database } from '@/db/raw';
import { parseRequestObject } from '../../request-validation';
import { emailConfigured, sendEmail } from '../../email';
import {
  generateResetCode,
  hashResetCode,
  isResetCodeFormat,
  isResetCodeUsable,
  RESET_CODE_TTL_MS,
  type ResetPurpose,
} from '../../reset-codes';
export const dynamic = 'force-dynamic';
const response = (
  value: unknown,
  status = 200,
  headers: Record<string, string> = {},
) =>
  Response.json(value, {
    status,
    headers: {
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...headers,
    },
  });
async function hash(value: string) {
  return [
    ...new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)),
    ),
  ]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}
const phone = (value: string) => value.replace(/[\s()-]/g, '');
const identity = (value: string) =>
  value.includes('@') ? value.trim().toLowerCase() : phone(value.trim());
const base64 = (value: unknown, length?: number): value is string =>
  typeof value === 'string' &&
  (!length || value.length === length) &&
  /^[A-Za-z0-9+/]+={0,2}$/.test(value);
// A wrapped vault key is a 32-byte key + 16-byte GCM tag = 48 bytes,
// base64 length 64; its IV is 12 bytes, base64 length 16.
const wrappedValid = (iv: unknown, cipher: unknown) =>
  base64(iv, 16) && base64(cipher, 64);
const fakeSalt = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
function cookie(req: Request, value: string, maxAge: number) {
  return `folio_session=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${new URL(req.url).protocol === 'https:' ? '; Secure' : ''}`;
}
function token(req: Request) {
  return (
    req.headers
      .get('cookie')
      ?.split(';')
      .map((c) => c.trim())
      .find((c) => c.startsWith('folio_session='))
      ?.slice(14) || ''
  );
}
export async function userFor(req: Request) {
  const t = token(req);
  if (!t) return null;
  return database()
    .prepare(
      'SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token=? AND sessions.expires>? AND sessions.second_verified=1',
    )
    .bind(await hash(t), Date.now())
    .first<any>();
}
async function limit(key: string, max: number) {
  const now = Date.now();
  const result = await database()
    .prepare(
      'INSERT INTO attempts (key,count,expires) VALUES (?,1,?) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires<? THEN 1 ELSE count+1 END, expires=CASE WHEN expires<? THEN excluded.expires ELSE expires END RETURNING count',
    )
    .bind(await hash(key), now + 900000, now, now)
    .first<{ count: number }>();
  return !!result && result.count <= max;
}
function sessionPayload(user: any) {
  const v2 = (user.key_version || 1) === 2;
  return {
    iv: user.iv,
    cipher: user.cipher,
    revision: user.revision,
    keyVersion: v2 ? 2 : 1,
    wrappedKeyIv: v2 ? user.wrapped_key_iv : null,
    wrappedKey: v2 ? user.wrapped_key : null,
    emailVerified: Boolean(user.email_verified_at),
    emailConfigured: emailConfigured(),
  };
}
async function session(req: Request, user: any) {
  const t = crypto.randomUUID() + crypto.randomUUID();
  await database()
    .prepare('INSERT INTO sessions (token,user_id,expires,second_verified) VALUES (?,?,?,1)')
    .bind(await hash(t), user.id, Date.now() + 28800000)
    .run();
  return response(sessionPayload(user), 200, {
    'Set-Cookie': cookie(req, t, 28800),
  });
}
async function deleteOtherSessions(req: Request, userId: string) {
  await database()
    .prepare('DELETE FROM sessions WHERE user_id=? AND token<>?')
    .bind(userId, await hash(token(req)))
    .run();
}
async function issueCode(user: any, purpose: ResetPurpose) {
  const now = Date.now();
  const code = generateResetCode();
  await database()
    .prepare(
      'UPDATE reset_codes SET used_at=? WHERE user_id=? AND purpose=? AND used_at IS NULL',
    )
    .bind(now, user.id, purpose)
    .run();
  await database()
    .prepare(
      'INSERT INTO reset_codes (id,user_id,purpose,code_hash,expires,attempts,used_at,created_at) VALUES (?,?,?,?,?,0,NULL,?)',
    )
    .bind(
      crypto.randomUUID(),
      user.id,
      purpose,
      await hashResetCode(code, user.id, purpose),
      now + RESET_CODE_TTL_MS,
      now,
    )
    .run();
  const subject =
    purpose === 'pin'
      ? 'Your Persvault PIN reset code'
      : 'Verify your Persvault email';
  const action =
    purpose === 'pin' ? 'reset your Persvault security PIN' : 'verify your Persvault email address';
  await sendEmail({
    to: user.email,
    subject,
    text: `Your Persvault code is ${code}. Use it within 15 minutes to ${action}. If you did not request this, ignore this email — your vault stays locked.`,
  });
}
async function verifyCode(user: any, purpose: ResetPurpose, code: unknown) {
  if (!isResetCodeFormat(code)) return false;
  const row = await database()
    .prepare(
      'SELECT * FROM reset_codes WHERE user_id=? AND purpose=? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1',
    )
    .bind(user.id, purpose)
    .first<any>();
  if (!row || !isResetCodeUsable(row, Date.now())) return false;
  if ((await hashResetCode(code, user.id, purpose)) !== row.code_hash) {
    await database()
      .prepare('UPDATE reset_codes SET attempts=attempts+1 WHERE id=?')
      .bind(row.id)
      .run();
    return false;
  }
  await database()
    .prepare('UPDATE reset_codes SET used_at=? WHERE id=?')
    .bind(Date.now(), row.id)
    .run();
  return true;
}
export async function GET(req: Request) {
  try {
    const u = await userFor(req);
    return u
      ? response(sessionPayload(u))
      : response({ error: 'Please sign in again.' }, 401);
  } catch {
    return response({ error: 'Storage is temporarily unavailable.' }, 503);
  }
}
export async function POST(req: Request) {
  try {
    const url = new URL(req.url);
    if (req.headers.get('origin') !== url.origin)
      return response({ error: 'Request origin is not allowed.' }, 403);
    if (!req.headers.get('content-type')?.startsWith('application/json'))
      return response({ error: 'Invalid request.' }, 415);
    if (Number(req.headers.get('content-length') || 0) > 1900000)
      return response({ error: 'Your vault has reached its size limit.' }, 413);
    const raw = await req.text();
    if (raw.length > 1900000)
      return response({ error: 'Your vault has reached its size limit.' }, 413);
    const b = parseRequestObject(raw),
      action = url.searchParams.get('action');
    if (!b) return response({ error: 'Expected a valid JSON object.' }, 400);
    if (action === 'logout') {
      await database()
        .prepare('DELETE FROM sessions WHERE token=?')
        .bind(await hash(token(req)))
        .run();
      return response({ ok: true }, 200, { 'Set-Cookie': cookie(req, '', 0) });
    }
    if (action === 'save') {
      const u = await userFor(req);
      if (!u)
        return response(
          { error: 'Your session expired. Sign in again before saving.' },
          401,
        );
      if (
        !base64(b.iv, 16) ||
        !base64(b.cipher) ||
        b.cipher.length < 24 ||
        b.cipher.length > 1800000 ||
        !Number.isInteger(b.revision)
      )
        return response(
          { error: 'Invalid vault data or vault too large.' },
          400,
        );
      const saved = await database()
        .prepare(
          'UPDATE users SET iv=?,cipher=?,revision=revision+1 WHERE id=? AND revision=? RETURNING revision',
        )
        .bind(b.iv, b.cipher, u.id, b.revision)
        .first();
      return saved
        ? response(saved)
        : response(
            {
              error:
                'This vault changed in another tab. Copy unsaved changes, then sign in again.',
            },
            409,
          );
    }
    // Authenticated account-management actions (session + password proof).
    if (
      action === 'upgrade-keys' ||
      action === 'change-password' ||
      action === 'change-pin' ||
      action === 'verify-email-request' ||
      action === 'verify-email'
    ) {
      const u = await userFor(req);
      if (!u)
        return response({ error: 'Please sign in again.' }, 401);
      if (!(await limit('account:' + action + ':' + u.id, 10)))
        return response(
          { error: 'Too many attempts. Please try again in 15 minutes.' },
          429,
        );
      if (action === 'verify-email-request') {
        if (u.email_verified_at)
          return response({ ok: true, emailVerified: true });
        if (!emailConfigured())
          return response(
            { error: 'Email verification is not configured yet. Contact the vault owner.' },
            503,
          );
        await issueCode(u, 'verify');
        return response({ ok: true });
      }
      if (action === 'verify-email') {
        if (u.email_verified_at)
          return response({ ok: true, emailVerified: true });
        if (!(await verifyCode(u, 'verify', b.code)))
          return response(
            { error: 'That code is incorrect or has expired. Request a new code.' },
            401,
          );
        await database()
          .prepare('UPDATE users SET email_verified_at=? WHERE id=?')
          .bind(Date.now(), u.id)
          .run();
        return response({ ok: true, emailVerified: true });
      }
      const currentProof =
        action === 'change-password' ? b.currentProof : b.proof;
      if (!base64(currentProof, 44) || (await hash(currentProof)) !== u.verifier)
        return response({ error: 'Your current password is incorrect.' }, 401);
      if (action === 'change-pin') {
        if (!base64(b.newPinSalt, 24) || !base64(b.newPinProof, 44))
          return response({ error: 'Enter a valid new PIN.' }, 400);
        await database()
          .prepare('UPDATE users SET pin_salt=?,pin_verifier=? WHERE id=?')
          .bind(b.newPinSalt, await hash(b.newPinProof), u.id)
          .run();
        await deleteOtherSessions(req, u.id);
        return response({ ok: true });
      }
      if (action === 'change-password') {
        if ((u.key_version || 1) !== 2)
          return response(
            { error: 'Set up your recovery key first, then change your password.' },
            409,
          );
        if (
          !base64(b.newSalt, 24) ||
          !base64(b.newProof, 44) ||
          !wrappedValid(b.wrappedKeyIv, b.wrappedKey)
        )
          return response({ error: 'Invalid account details.' }, 400);
        await database()
          .prepare(
            'UPDATE users SET salt=?,verifier=?,wrapped_key_iv=?,wrapped_key=? WHERE id=? AND key_version=2',
          )
          .bind(b.newSalt, await hash(b.newProof), b.wrappedKeyIv, b.wrappedKey, u.id)
          .run();
        await deleteOtherSessions(req, u.id);
        return response({ ok: true });
      }
      // upgrade-keys: legacy v1 account wraps its existing vault key and
      // adds a recovery-key copy. Vault cipher and images are untouched.
      if ((u.key_version || 1) !== 1)
        return response(
          { error: 'Recovery is already set up for this account.' },
          409,
        );
      if (
        !base64(b.newSalt, 24) ||
        !base64(b.newProof, 44) ||
        !wrappedValid(b.wrappedKeyIv, b.wrappedKey) ||
        !base64(b.recoverySalt, 24) ||
        !base64(b.recoveryProof, 44) ||
        !wrappedValid(b.recoveryWrappedKeyIv, b.recoveryWrappedKey)
      )
        return response({ error: 'Invalid account details.' }, 400);
      const upgraded = await database()
        .prepare(
          'UPDATE users SET salt=?,verifier=?,key_version=2,wrapped_key_iv=?,wrapped_key=?,recovery_salt=?,recovery_verifier=?,recovery_wrapped_key_iv=?,recovery_wrapped_key=? WHERE id=? AND key_version=1 RETURNING id',
        )
        .bind(
          b.newSalt,
          await hash(b.newProof),
          b.wrappedKeyIv,
          b.wrappedKey,
          b.recoverySalt,
          await hash(b.recoveryProof),
          b.recoveryWrappedKeyIv,
          b.recoveryWrappedKey,
          u.id,
        )
        .first();
      if (!upgraded)
        return response(
          { error: 'Recovery is already set up for this account.' },
          409,
        );
      await deleteOtherSessions(req, u.id);
      return response({ ok: true, keyVersion: 2 });
    }
    if (
      ![
        'salt',
        'login',
        'register',
        'recovery-salt',
        'recovery-begin',
        'recovery-reset',
        'pin-reset-request',
        'pin-reset',
      ].includes(action || '') ||
      typeof b.identity !== 'string' ||
      b.identity.length > 254
    )
      return response({ error: 'Invalid request.' }, 400);
    const id = identity(b.identity),
      ip = req.headers.get('cf-connecting-ip') || 'local';
    if (!(await limit('ip:' + ip, 100)) || !(await limit('identity:' + id, 25)))
      return response(
        { error: 'Too many attempts. Please try again in 15 minutes.' },
        429,
      );
    const u = await database()
      .prepare('SELECT * FROM users WHERE email=? OR phone=?')
      .bind(id, id)
      .first<any>();
    if (action === 'salt') {
      // Unknown identities get a fresh fake salt and keyVersion 1, mirroring
      // the existing anti-enumeration behaviour of this action.
      return response({
        salt: u?.salt || fakeSalt(),
        keyVersion: u ? u.key_version || 1 : 1,
      });
    }
    if (action === 'recovery-salt') {
      const v2 = u && (u.key_version || 1) === 2 && u.recovery_salt;
      return response({
        recoverySalt: v2 ? u.recovery_salt : fakeSalt(),
        keyVersion: v2 ? 2 : 1,
      });
    }
    if (action === 'recovery-begin' || action === 'recovery-reset') {
      if (
        !(await limit('recovery:' + id, 5)) ||
        !(await limit('recovery-ip:' + ip, 20))
      )
        return response(
          { error: 'Too many attempts. Please try again in 15 minutes.' },
          429,
        );
      const generic = () =>
        response(
          { error: 'Email or recovery key is incorrect.' },
          401,
        );
      if (
        !u ||
        (u.key_version || 1) !== 2 ||
        !u.recovery_verifier ||
        !base64(b.recoveryProof, 44) ||
        (await hash(b.recoveryProof)) !== u.recovery_verifier
      )
        return generic();
      if (action === 'recovery-begin')
        return response({
          recoveryWrappedKeyIv: u.recovery_wrapped_key_iv,
          recoveryWrappedKey: u.recovery_wrapped_key,
        });
      if (
        !base64(b.newSalt, 24) ||
        !base64(b.newProof, 44) ||
        !wrappedValid(b.wrappedKeyIv, b.wrappedKey)
      )
        return response({ error: 'Invalid account details.' }, 400);
      await database()
        .prepare(
          'UPDATE users SET salt=?,verifier=?,wrapped_key_iv=?,wrapped_key=? WHERE id=? AND key_version=2',
        )
        .bind(b.newSalt, await hash(b.newProof), b.wrappedKeyIv, b.wrappedKey, u.id)
        .run();
      await database()
        .prepare('DELETE FROM sessions WHERE user_id=?')
        .bind(u.id)
        .run();
      await database()
        .prepare('DELETE FROM attempts WHERE key=?')
        .bind(await hash('pin:' + u.id))
        .run();
      return response({ ok: true });
    }
    if (action === 'pin-reset-request') {
      if (!emailConfigured())
        return response(
          { error: 'Email reset is not configured yet. Contact the vault owner.' },
          503,
        );
      if (
        !(await limit('pin-reset-request:' + id, 3)) ||
        !(await limit('pin-reset-request-ip:' + ip, 10))
      )
        return response(
          { error: 'Too many attempts. Please try again in 15 minutes.' },
          429,
        );
      // Generic response either way: never reveal whether the account exists.
      if (u) await issueCode(u, 'pin');
      return response({ ok: true });
    }
    if (action === 'pin-reset') {
      const generic = () =>
        response(
          { error: 'Email, password or code is incorrect.' },
          401,
        );
      if (
        !base64(b.passwordProof, 44) ||
        !base64(b.newPinSalt, 24) ||
        !base64(b.newPinProof, 44)
      )
        return response({ error: 'Invalid account details.' }, 400);
      // Password proof is checked before the code so a wrong password does
      // not burn code attempts, and email possession alone cannot reset a PIN.
      if (!u || (await hash(b.passwordProof)) !== u.verifier) return generic();
      if (!(await verifyCode(u, 'pin', b.code))) return generic();
      await database()
        .prepare(
          'UPDATE users SET pin_salt=?,pin_verifier=?,email_verified_at=COALESCE(email_verified_at,?) WHERE id=?',
        )
        .bind(b.newPinSalt, await hash(b.newPinProof), Date.now(), u.id)
        .run();
      await database()
        .prepare('DELETE FROM sessions WHERE user_id=?')
        .bind(u.id)
        .run();
      await database()
        .prepare('DELETE FROM attempts WHERE key=?')
        .bind(await hash('pin:' + u.id))
        .run();
      return response({ ok: true });
    }
    if (!base64(b.proof, 44))
      return response({ error: 'Invalid sign-in details.' }, 400);
    if (action === 'login') {
      const verifier = await hash(b.proof);
      if (!u || verifier !== u.verifier)
        return response(
          { error: 'Email, phone or password is incorrect.' },
          401,
        );
      if (!u.pin_verifier) {
        if (b.enrollPin !== true) return response({needsPin:true, setup:true});
        if (!base64(b.pinSalt,24) || !base64(b.pinProof,44)) return response({error:'Set your security PIN first.'},400);
        const enrolled = await database().prepare('UPDATE users SET pin_salt=?,pin_verifier=? WHERE id=? AND pin_verifier IS NULL RETURNING id')
          .bind(b.pinSalt,await hash(b.pinProof),u.id).first();
        if (!enrolled) return response({error:'PIN settings changed. Start sign-in again.'},409);
        await database().prepare('DELETE FROM sessions WHERE user_id=?').bind(u.id).run();
      } else {
        if (!b.pinProof) return response({needsPin:true,setup:false,pinSalt:u.pin_salt});
        if (!(await limit('pin:'+u.id,5))) return response({error:'Too many PIN attempts. Wait 15 minutes.'},429);
        if (!base64(b.pinProof,44) || await hash(b.pinProof) !== u.pin_verifier) return response({error:'Incorrect security PIN.'},401);
        await database().prepare('DELETE FROM attempts WHERE key=?').bind(await hash('pin:'+u.id)).run();
      }
      return session(req, u);
    }
    // register. Updated clients send keyVersion 2 with wrapped vault keys;
    // legacy payloads without wrapped fields are still accepted as v1 so an
    // older cached client cannot be locked out of creating an account. Such
    // accounts get the recovery-setup prompt at first unlock.
    const v2 = b.keyVersion === 2;
    if (
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(id) ||
      !base64(b.salt, 24) ||
      !base64(b.pinSalt,24) ||
      !base64(b.pinProof,44) ||
      !base64(b.iv, 16) ||
      !base64(b.cipher) ||
      b.cipher.length < 24 ||
      b.cipher.length > 1800000 ||
      (b.keyVersion !== undefined && b.keyVersion !== 1 && !v2) ||
      (v2 &&
        (!wrappedValid(b.wrappedKeyIv, b.wrappedKey) ||
          !base64(b.recoverySalt, 24) ||
          !base64(b.recoveryProof, 44) ||
          !wrappedValid(b.recoveryWrappedKeyIv, b.recoveryWrappedKey)))
    )
      return response(
        { error: 'Enter a valid email and account details.' },
        400,
      );
    const p = typeof b.phone === 'string' ? phone(b.phone) : '';
    if (p && !/^\+[1-9]\d{6,14}$/.test(p))
      return response(
        {
          error:
            'Use an international phone number, starting with + and country code.',
        },
        400,
      );
    const created = {
      id: crypto.randomUUID(),
      iv: b.iv,
      cipher: b.cipher,
      revision: 0,
      key_version: v2 ? 2 : 1,
      wrapped_key_iv: v2 ? b.wrappedKeyIv : null,
      wrapped_key: v2 ? b.wrappedKey : null,
      email_verified_at: null,
    };
    try {
      await database()
        .prepare(
          'INSERT INTO users (id,email,phone,salt,verifier,iv,cipher,revision,pin_salt,pin_verifier,key_version,wrapped_key_iv,wrapped_key,recovery_salt,recovery_verifier,recovery_wrapped_key_iv,recovery_wrapped_key) VALUES (?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?)',
        )
        .bind(
          created.id,
          id,
          p || null,
          b.salt,
          await hash(b.proof),
          b.iv,
          b.cipher,
          b.pinSalt,
          await hash(b.pinProof as string),
          created.key_version,
          created.wrapped_key_iv,
          created.wrapped_key,
          v2 ? b.recoverySalt : null,
          v2 ? await hash(b.recoveryProof as string) : null,
          v2 ? b.recoveryWrappedKeyIv : null,
          v2 ? b.recoveryWrappedKey : null,
        )
        .run();
    } catch {
      return response(
        {
          error:
            'Unable to register with those details. Try signing in or use another email or phone.',
        },
        409,
      );
    }
    return session(req, created);
  } catch {
    return response(
      { error: 'Unable to complete this request. Please try again.' },
      500,
    );
  }
}

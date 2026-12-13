// Pure helpers for emailed 6-digit reset/verification codes.
// The server stores only hashResetCode() output, never the code itself.

export const RESET_CODE_TTL_MS = 15 * 60 * 1000;
export const RESET_CODE_MAX_ATTEMPTS = 5;

export type ResetPurpose = 'pin' | 'verify';

export function generateResetCode(): string {
  // Rejection sampling so every 000000-999999 value is equally likely.
  const limit = Math.floor(0x100000000 / 1000000) * 1000000;
  const draw = new Uint32Array(1);
  do {
    crypto.getRandomValues(draw);
  } while (draw[0] >= limit);
  return String(draw[0] % 1000000).padStart(6, '0');
}

export function isResetCodeFormat(code: unknown): code is string {
  return typeof code === 'string' && /^\d{6}$/.test(code);
}

export async function hashResetCode(
  code: string,
  userId: string,
  purpose: ResetPurpose,
): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(`persvault:${purpose}:${userId}:${code}`),
    ),
  );
  return [...digest].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function isResetCodeUsable(
  row: { expires: number; attempts: number; used_at: number | null },
  now: number,
): boolean {
  return (
    !row.used_at &&
    row.expires > now &&
    row.attempts < RESET_CODE_MAX_ATTEMPTS
  );
}

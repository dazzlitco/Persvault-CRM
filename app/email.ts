import { env } from 'cloudflare:workers';

// Server-only transactional email via the Resend API.
// Configuration (Worker secret + var, never committed to the repo):
//   RESEND_API_KEY  secret:  npx wrangler secret put RESEND_API_KEY
//   MAIL_FROM       var:     e.g. "Persvault <vault@anjamjaved.com>"
// The sending domain must be verified in Resend (SPF/DKIM DNS records).
// When either value is missing, email features report { configured: false }
// instead of throwing, so the rest of the vault keeps working.

type MailEnv = { RESEND_API_KEY?: string; MAIL_FROM?: string };

function mailEnv(): MailEnv {
  const fromBindings = env as unknown as MailEnv;
  const fromProcess =
    typeof process !== 'undefined' ? (process.env as MailEnv) : {};
  return {
    RESEND_API_KEY: fromBindings.RESEND_API_KEY || fromProcess.RESEND_API_KEY,
    MAIL_FROM: fromBindings.MAIL_FROM || fromProcess.MAIL_FROM,
  };
}

export function emailConfigured(): boolean {
  const { RESEND_API_KEY, MAIL_FROM } = mailEnv();
  return Boolean(RESEND_API_KEY && MAIL_FROM);
}

export async function sendEmail(message: {
  to: string;
  subject: string;
  text: string;
}): Promise<{ configured: boolean; ok: boolean }> {
  const { RESEND_API_KEY, MAIL_FROM } = mailEnv();
  if (!RESEND_API_KEY || !MAIL_FROM) return { configured: false, ok: false };
  try {
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: MAIL_FROM,
        to: [message.to],
        subject: message.subject,
        text: message.text,
      }),
    });
    return { configured: true, ok: response.ok };
  } catch {
    return { configured: true, ok: false };
  }
}

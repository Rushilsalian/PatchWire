export interface OtpLoginTemplateInput {
  readonly code: string;
  readonly expiresInMinutes?: number | undefined;
}

export interface RenderedEmail {
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders the transactional email for 6-digit Patchwire login OTP verification.
 */
export function renderOtpLoginEmail(input: OtpLoginTemplateInput): RenderedEmail {
  const expiresInMinutes = input.expiresInMinutes ?? 10;
  const safeCode = escapeHtml(input.code);

  const subject = "Your Patchwire sign-in code";
  const text = [
    "Use the following 6-digit code to sign in to Patchwire:",
    "",
    `  ${input.code}`,
    "",
    `This code expires in ${expiresInMinutes} minutes and can only be used once.`,
    "If you did not request this code, you can safely ignore this email."
  ].join("\n");

  const html = [
    "<!doctype html>",
    '<html lang="en">',
    '<body style="font-family: -apple-system, BlinkMacSystemFont, \'Segoe UI\', sans-serif; color: #111827; line-height: 1.5; padding: 24px;">',
    '  <div style="max-width: 480px; margin: 0 auto; border: 1px solid #e5e7eb; border-radius: 8px; padding: 24px;">',
    '    <h1 style="font-size: 18px; margin: 0 0 12px;">Sign in to Patchwire</h1>',
    '    <p style="margin: 0 0 16px;">Enter this 6-digit verification code to complete your sign-in:</p>',
    `    <div style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 28px; font-weight: 700; letter-spacing: 6px; padding: 12px 16px; background: #f3f4f6; border-radius: 6px; text-align: center; margin-bottom: 16px;">${safeCode}</div>`,
    `    <p style="margin: 0 0 8px; font-size: 14px; color: #4b5563;">This code expires in <strong>${expiresInMinutes} minutes</strong> and can only be used once.</p>`,
    '    <p style="margin: 0; font-size: 13px; color: #6b7280;">If you did not request this code, you can safely ignore this email.</p>',
    "  </div>",
    "</body>",
    "</html>"
  ].join("\n");

  return { subject, text, html };
}

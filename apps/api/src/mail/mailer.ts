import nodemailer from "nodemailer";
import type { SmtpConfig } from "../config.js";

export interface SendMailInput {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

export interface Mailer {
  sendMail(input: SendMailInput): Promise<void>;
}

/**
 * Creates a Nodemailer SMTP sender configured from API SMTP secrets.
 */
export function createNodemailerSender(smtpConfig: SmtpConfig): Mailer {
  const transporter = nodemailer.createTransport({
    host: smtpConfig.host,
    port: smtpConfig.port,
    secure: smtpConfig.port === 465,
    auth: {
      user: smtpConfig.user,
      pass: smtpConfig.pass
    }
  });

  return {
    async sendMail(input: SendMailInput): Promise<void> {
      await transporter.sendMail({
        from: smtpConfig.from,
        to: input.to,
        subject: input.subject,
        text: input.text,
        html: input.html
      });
    }
  };
}

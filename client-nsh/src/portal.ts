//! Portal settings form logic.
//! Pure data work without native extensions; the same
//! rules run in the headless tests and in every NSH target.

export const SECRET_MASK = "********";

export interface PortalSettingsView {
  mail_transport: string;
  mail_url: string;
  mail_token: string;
  mail_from: string;
  mail_origin: string;
  smtp_host: string;
  smtp_port: number;
  smtp_username: string;
  smtp_password: string;
  smtp_tls: string;
  smtp_from: string;
  updated_at?: string;
}

export interface MailDraft {
  isSmtp: boolean;
  mailUrl: string;
  mailToken: string;
  mailFrom: string;
  mailOrigin: string;
  smtpHost: string;
  smtpPort: string;
  smtpUsername: string;
  smtpPassword: string;
  smtpTls: string;
  smtpFrom: string;
}

export interface AuthProviderView {
  provider: string;
  client_id: string;
  client_secret: string;
  redirect_uri: string;
  enabled: boolean;
  extra: Record<string, unknown>;
}

export interface AuthProviderDraft {
  provider: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  enabled: boolean;
  extra: Record<string, unknown>;
}

/** A masked secret on a write means "keep what is stored"; empty clears it. */
export function secretWireValue(raw: string): string {
  return raw.trim() === SECRET_MASK ? SECRET_MASK : raw.trim();
}

/** Never render a leaked plaintext secret, even if a drifting Gateway sends one. */
export function safeSecretDisplay(raw: string): string {
  return raw ? SECRET_MASK : "";
}

export function draftFromView(view: PortalSettingsView): MailDraft {
  return {
    isSmtp: view.mail_transport === "smtp",
    mailUrl: view.mail_url ?? "",
    mailToken: safeSecretDisplay(view.mail_token ?? ""),
    mailFrom: view.mail_from ?? "",
    mailOrigin: view.mail_origin ?? "",
    smtpHost: view.smtp_host ?? "",
    smtpPort: String(view.smtp_port ?? 587),
    smtpUsername: view.smtp_username ?? "",
    smtpPassword: safeSecretDisplay(view.smtp_password ?? ""),
    smtpTls: view.smtp_tls || "starttls",
    smtpFrom: view.smtp_from ?? "",
  };
}

export function mailBody(draft: MailDraft): Omit<PortalSettingsView, "updated_at"> {
  const transport = draft.isSmtp ? "smtp" : "http";
  const tls = draft.smtpTls.trim();
  if (!["none", "starttls", "tls"].includes(tls)) {
    throw new Error("SMTP 加密方式必须是 none / starttls / tls");
  }
  const portRaw = draft.smtpPort.trim();
  const port = Number(portRaw);
  if (!/^\d+$/.test(portRaw) || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`SMTP 端口必须是 1–65535 的数字，当前为「${portRaw}」`);
  }
  const mailUrl = draft.mailUrl.trim();
  const mailFrom = draft.mailFrom.trim();
  const smtpHost = draft.smtpHost.trim();
  const smtpFrom = draft.smtpFrom.trim();
  if (transport === "http") {
    if (!mailUrl.startsWith("https://") && !mailUrl.startsWith("http://")) {
      throw new Error("HTTP 邮件 URL 必须以 http:// 或 https:// 开头");
    }
    if (!mailFrom) throw new Error("HTTP 邮件发件人不能为空");
  } else {
    if (!smtpHost) throw new Error("SMTP 服务器不能为空");
    if (!smtpFrom) throw new Error("SMTP 发件人不能为空");
  }
  return {
    mail_transport: transport,
    mail_url: mailUrl,
    mail_token: secretWireValue(draft.mailToken),
    mail_from: mailFrom,
    mail_origin: draft.mailOrigin.trim(),
    smtp_host: smtpHost,
    smtp_port: port,
    smtp_username: draft.smtpUsername.trim(),
    smtp_password: secretWireValue(draft.smtpPassword),
    smtp_tls: tls,
    smtp_from: smtpFrom,
  };
}

export function providerBody(draft: AuthProviderDraft): Record<string, unknown> {
  const provider = draft.provider.trim();
  if (!/^[a-z][a-z0-9-]{0,63}$/.test(provider)) {
    throw new Error("provider 名称只能用小写字母、数字和连字符（首字母为字母）");
  }
  const clientId = draft.clientId.trim();
  if (!clientId) throw new Error("client_id 不能为空");
  const redirectUri = draft.redirectUri.trim();
  if (!(redirectUri.startsWith("https://") || redirectUri.startsWith("http://localhost") || redirectUri.startsWith("http://127.0.0.1"))) {
    throw new Error("回调地址必须是 https://，本地测试可用 http://localhost");
  }
  return {
    client_id: clientId,
    client_secret: secretWireValue(draft.clientSecret),
    redirect_uri: redirectUri,
    enabled: draft.enabled,
    extra: draft.extra,
  };
}

export function notice(action: string, error?: string): string {
  return error
    ? `${action}失败：${error}`
    : `${action}成功：已写入 Gateway 数据库并立即生效`;
}

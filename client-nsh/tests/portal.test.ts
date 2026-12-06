import { expect, test } from "nsh/test";
import {
  draftFromView,
  mailBody,
  notice,
  providerBody,
  safeSecretDisplay,
  secretWireValue,
  type PortalSettingsView,
} from "../src/portal";

const view: PortalSettingsView = {
  mail_transport: "smtp",
  mail_url: "",
  mail_token: "********",
  mail_from: "",
  mail_origin: "https://console.example.test",
  smtp_host: "smtp.example.test",
  smtp_port: 587,
  smtp_username: "postmaster",
  smtp_password: "********",
  smtp_tls: "starttls",
  smtp_from: "no-reply@example.test",
};

test("masked secrets stay masked on write", () => {
  expect(secretWireValue("********")).toEqual("********");
  expect(secretWireValue("  ")).toEqual("");
  expect(safeSecretDisplay("leaked-plaintext")).toEqual("********");
  expect(safeSecretDisplay("")).toEqual("");
});

test("mail form validates and keeps stored secrets", () => {
  const body = mailBody(draftFromView(view));
  expect(body.mail_token).toEqual("********");
  expect(body.smtp_password).toEqual("********");
  expect(body.smtp_port).toEqual(587);
  expect(() => mailBody({ ...draftFromView(view), smtpPort: "70000" })).toThrow(/1–65535/);
  expect(() => mailBody({ ...draftFromView(view), smtpHost: "" })).toThrow(/服务器/);
});

test("http mail requires a URL and a sender", () => {
  const draft = { ...draftFromView(view), isSmtp: false, mailUrl: "ftp://x", mailFrom: "" };
  expect(() => mailBody(draft)).toThrow(/http:\/\//);
  expect(mailBody({ ...draft, mailUrl: "https://mail.example.test", mailFrom: "a@b.test" }).mail_transport).toEqual("http");
});

test("provider form validates name and callback", () => {
  const draft = { provider: "google", clientId: "id", clientSecret: "********", redirectUri: "https://example.test/cb", enabled: true, extra: {} };
  const body = providerBody(draft) as { client_secret: string; enabled: boolean };
  expect(body.client_secret).toEqual("********");
  expect(body.enabled).toEqual(true);
  expect(() => providerBody({ ...draft, provider: "Bad_Name" })).toThrow(/provider/);
  expect(() => providerBody({ ...draft, redirectUri: "http://evil.test/cb" })).toThrow(/https/);
  expect(notice("保存邮件发送")).toContain("成功");
  expect(notice("保存邮件发送", "boom")).toContain("boom");
});

# Cardinal GUI

A native macOS management and monitoring dashboard for the [Cardinal](https://github.com/openkitbox/cardinal) LLM gateway.

Cardinal GUI is the companion client for the gateway crate. The Cardinal gateway provides the HTTP API, protocol translation, routing, metering, and provider integration; this crate provides the native macOS interface for managing and monitoring it.

## Features

- **Overview** — Aggregated usage statistics, speed metrics, activity feed, and usage trends
- **Providers** — Manage provider accounts, API keys, quota display, and model whitelists
- **Routes** — Configure routing strategies (ordered/smart), availability rules, and view live request dispatch
- **Requests** — Full request ledger with filtering, token counts, timing, cost, and error details
- **Settings** — Gateway connection, local display preferences, DB-backed mail/OAuth settings, and a read-only online-payment status card

## Quick Start

### Prerequisites

- Rust stable toolchain
- A running [Cardinal](..) gateway

### Configuration

Create `~/.ox/config.toml`:

```toml
[gateway]
listen = "127.0.0.1:8787"
gateway_key = "your-admin-key"
```

For a remote gateway, set `listen` to the remote address (e.g., `gateway.example.com:8787`). This file only locates the Gateway and authenticates admin calls; it does not hold portal settings or secrets. See `config.example.toml` for the full example.

### Run

From the repository root:

```bash
cargo build --release -p gui --bin cardinal-gui
./target/release/cardinal-gui
```

### Or run in development

```bash
cargo run -p gui --bin cardinal-gui
```

## Architecture

The GUI is a pure HTTP client of the gateway. It communicates via:

- **REST API** (`GatewayHttpClient`) — all management operations
- **SSE stream** (`/api/activity`) — real-time event feed

There is no embedded gateway logic; all state lives in the gateway process.

## Settings: local TOML vs Gateway database

The settings page mixes two kinds of settings:

- The existing 「显示」 cards (timezone and 销售模式) remain local `[gui]` settings in the config file. Manual topup and balance-adjust ledger buttons also remain.
- 「邮件发送」 and 「第三方登录」 (OAuth providers) are written through the Gateway admin API into Gateway PostgreSQL, via `/api/portal/settings` and `/api/portal/providers`. They take effect immediately and are shared with other portal clients; there are no corresponding TOML keys for them in this crate.

Secrets are write-only from the GUI: the API returns `********` for a configured secret and empty for none. On save, leave `********` to keep the stored value or clear the field to remove it; `mail_token`, SMTP password, and provider `client_secret` are never shown in plaintext. OAuth BFF and state secrets (including `bff_secret`) are Cloudflare Worker bindings and never appear in GUI config. The GUI's own tests cover validation and masking only; they do not run against a live Gateway/PostgreSQL deployment.

### Online payment status card (read-only)

The card is derived from the **local** config file (`[gateway.payments.xiaodou]`): whether public fields are configured/incomplete/missing/unreadable, plus `channel`, `notify_url` and platform-key `kid`/fingerprint pairs. It is deliberately only a local public-field check: there is no Gateway admin endpoint for this status, so the GUI cannot verify the `CARDINAL_XIAODOU_PRIVATE_KEY` injected into the Gateway process, live Gateway enablement, or whether the merchant portal/app/channel is actually active. "Configured" means the local public fields parse — not that payments work. Platform PEM and all private-key material are never read, stored or rendered by the GUI; event payloads and secrets are never echoed in logs.

## License

GPL-3.0-only

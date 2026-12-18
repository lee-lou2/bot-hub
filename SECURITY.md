# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `bot-hub`, **please do not open a public GitHub issue**.

Instead, report it privately using [GitHub Security Advisories](https://github.com/lee-lou2/bot-hub/security/advisories/new) or by contacting the maintainer directly. Please include:

- A clear description of the issue and potential impact.
- Steps to reproduce or a minimal proof of concept.
- Any suggested mitigation or patch.

## Security Model Note

`bot-hub` provides **at-rest envelope encryption** (AES-256-GCM) where the server holds the KEK to decrypt messages for authenticated recipients. It is **not** end-to-end encrypted (E2EE). Always deploy behind a TLS-terminating reverse proxy and restrict direct pod/port access when `BOT_HUB_TRUST_PROXY=1` is enabled.

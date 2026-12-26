Account Access brings password import, reusable email, Android SMS and Google Authenticator setup into the native Automatic sign-in flow so Codex and Claude Code can reuse approved supported logins after session expiry. Harel SMS setup preserves the existing email connection and publishes only a status grant after a fresh automatic SMS test. Failed offline browser startup checks retry with bounded child cleanup.

Protected Mac changes retain exact predecessor updates and prior recovery histories. Build 130 is installed with the OpenTelemetry 1.45.2 fix; the next candidate also pins filelock 4.3.0. Passkeys and other owner-presence challenges remain owner-present.

Validation and remaining acceptance:

- Current controlled checks pass: 77 affected regression cases, 66 native screen groups and 87 gateway checks. The ordered password/email/SMS/authenticator selection passed 111 controlled cases. These are fixture results, not private MFA or physical-phone acceptance.
- The updated locked environment audit reports no known vulnerabilities. SMS enrollment, browser recovery and the security image builder passed independent source review. [Current evidence](https://github.com/fainir/account-access/blob/codex/production-security-authlib-20261028/qa/harel-sms-2026-12-14/acceptance.md).
- The installed build 130 public image and strict app/broker signatures match their qualified inputs. Its latest service read was reachable with browser runtime UNAVAILABLE; the recovery fix is not installed.
- Full source verification and universal build 131 attempts failed during disk exhaustion, including a test-only retry. No qualified build 131 image, notarized update or installed acceptance exists. Historical build 126 CI and Installer results do not qualify the current source.

This PR stays draft until storage headroom is restored, local CI passes, and the matching signed release is installed and read back through both agent launchers. Repository-managed Actions workflows are manually disabled; this qualification uses local CI under the $0 CI policy. One-time native Harel email enrollment, real SMS delivery and the existing authenticator transfer/sign-in are still unverified.

[Readiness ledger](https://github.com/fainir/account-access/blob/codex/production-security-authlib-20261028/READINESS.md).

# Automatic sign-in after a Mac restart

December 20, 2026. The [signed Mac installation](phone-recovery-137.md#after-restart) stayed on 137. The only change on this Mac was the separate, local [agent update](../docs/mac-agent-setup.md#update-the-commands-on-an-existing-mac).

## Installed clients

The reviewed archive contained ten public files. Both installed launchers and the managed rule matched the signed app before and after the update. The only change to each agent's instructions was its startup guidance. A second installation preserved file bytes, modes and identities.

From outside the checkout, the installed archive returned `READY` and `verified_now: false` for Codex and Claude Code. Their discovery commands reported the browser ready, recovery running and zero consecutive failures. Both offered only Betterloop for live sign-in. The broker had one launch since boot.

Codex started one live Betterloop request. Claude Code followed that ID. It completed with `authenticated_during_task: true` and `verified_now: false` in the resumed response. The service confirmed the existing session during that task. Neither a fresh password entry nor a live second factor was demonstrated.

The protected app opened directly to **Your accounts**. The **Automatic sign-in** screen showed **Import more passwords**, **Mailbox checked**, the phone and authenticator setup controls and **Owner confirmation** for passkeys. No personal enrollment was opened. Both Harel grants were absent and the existing challenges remained paused.

## Controlled sign-ins

All 488 focused cases passed in three groups. The two first-setup cases run in the first group were excluded from the last group.

- 17 cases covered [one setup](../tests/test_signin_first_run.py), [queued work and expired sessions](../tests/test_signin_restart.py), a [pending authenticator transfer](../tests/test_signin_authenticator_transfer.py), [three verification methods on one task](../tests/test_verification_journey.py) and [required device presence](../tests/test_multifactor.py). Each first-setup case performed eight fresh logins with both clients and refused a revoked permission.
- 96 cases covered the [startup wait](../tests/test_agent_readiness.py), [older instructions](../tests/test_agent_upgrade_guidance.py), [email and SMS](../tests/test_harel_agent_signin.py), session reuse and lost replies. A simulated 14-minute startup recovered. The bounded wait allowed only discovery and stopped on denial. Independent code review passed after corrections to startup order, compatibility and archive validation.
- 375 cases covered password selection and import, checked mailboxes, Gmail, Harel, phone recovery, authenticator import, browser sessions, installation and agent repair.

These tests use isolated accounts and controlled delivery. No personal email, carrier message or real authenticator challenge was consumed. A required passkey remained a local device action. The [26-stage run](phone-recovery-137.md#local-release-checks) covered the same signed runtime source. The later offline agent update received the focused checks above.

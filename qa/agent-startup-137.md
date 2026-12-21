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

## December 21 on the installed Mac

After the 03:19 restart, the [installed file check](../scripts/check_signin_upgrade.py) compared all 27,562 public entries against the pinned 137 manifest. The application link, strict application and broker signatures, and three service samples passed. The installed agent archive matched the preserved release.

All 18 cases ran with the **installed interpreter, modules and browser** on a temporary home. They passed with one warning. The [import journey](../tests/test_verification_journey.py) exercised direct requests, a worker restart and both agent commands. [Harel](../tests/test_harel_agent_signin.py) used a checked test mailbox, then a paired SMS fixture, after session expiry. [Phone recovery](../tests/test_phone_recovery.py) covered interruption and cancellation. The [authenticator transfer](../tests/test_signin_authenticator_transfer.py) retained the pending task. The [Gmail and presence checks](../tests/test_multifactor.py) verified session reuse and stopping for a required confirmation. No personal factors were used.

## SMS and authenticator after one setup

December 21, 2026. Both Mac bundles reported build 137 and the installed service returned READY. Both agents listed only Betterloop as available for routine sign-in. Neither listed Harel and Lemon Squeezy still needed attention. No private login was submitted.

The installed interpreter, service modules and browser ran in temporary homes. The [Harel SMS test](../tests/test_harel_agent_signin.py) counted exactly one new simulated delivery after session expiry with the original paired source. The [signed Android 11 test](android-upgrade-137.md#signed-android-11-test) separately verified the Messaging notification and HTTPS relay through a browser sign-in.

The [Lemon Squeezy test](../tests/test_signin_authenticator_transfer.py) used a fictional Google Authenticator export. A replacement worker finished the original paused request, then a new request after expiry completed another password and authenticator sign-in. The original permission and enrollment stayed unchanged. Revocation blocked a further attempt. Both [combined sign-ins](../tests/test_multifactor.py) completed password, email, SMS and authenticator verification in the same browser session.

A separate timed check used the [restart fixture](../tests/test_signin_restart.py) with only two status permissions. One synthetic Chrome import excluded authenticator data. One SMS enrollment and one separate Google Authenticator transfer connected the two test accounts. Codex signed in to both. The test stopped the worker and cleared the site's sessions. A different worker started 108 seconds after the first authenticator sign-in, beyond the original acceptance window. Claude Code then signed in to both. The test left the clocks and retry timers unchanged.

The provider counted four successful logins, two SMS verifications and two authenticator verifications. The four tasks had distinct IDs. Enrollment versions and permissions stayed unchanged. SMS delivery in this timed run used a synthetic Messages database. Personal Google Authenticator setup and carrier delivery remain unverified.

All 27 supporting checks passed on the installed runtime, including [near-expiry handling](../tests/test_codes.py), [incomplete authenticator exports](../tests/test_authenticator_import.py), [unrelated or ambiguous messages](../tests/test_phone_connection_test.py) and [SMS recovery](../tests/test_harel_sms_setup.py).

## Slow browser recovery

Before the change, 553 controlled cases covering import, account selection, Gmail, Harel, SMS, authenticator and recovery passed. They did not cover the delay observed on this boot. After the fix, all 80 focused checks passed, including [first setup](../tests/test_signin_first_run.py), [both clients](../tests/test_signin_companion.py), [offline browser recovery](../tests/test_browser_health.py), the new delay cases and required passkey presence.

One broker launch served the whole test. The old Codex helper waited from 03:22 to 03:37, then returned `RETRYABLE`. The service was answering and its worker was running while its browser was still unavailable. By 03:38:52 Claude Code reported `READY`, about 20 minutes after the reboot. Codex independently reported ready. No one had to intervene.

Both clients listed only Betterloop as eligible for live sign-in. Codex started one status check at 03:39. Claude Code resumed the same ID and received `COMPLETED`, `authenticated_during_task: true` and `verified_now: false`. This confirmed session reuse during that request. It did not exercise a fresh password or real second factor. No Harel status grant or linked Lemon Squeezy authenticator was available.

The [helper](../scripts/install_site_signin.py) now allows up to 25 minutes total when a running worker is waiting for its browser. Service outages retain the original 15-minute limit. An explicit shorter limit, denied request or owner challenge still stops the wait. It only reads service health. Startup speed itself is unchanged.

Five [new regression cases](../tests/test_agent_readiness.py) failed against the old helper. All 27 startup tests and independent deadline checks passed with the fix. A simulated 19½-minute startup also passed in the packaged helper for both clients. At 03:43 both clients returned `READY` through the updated installed archive and reported the same single eligible site. The installed and release copies matched. Of ten archived files, only the startup command changed. The previous copy is retained for rollback. This did not change the signed app, credentials or permissions. The next real cold start has not been timed with the new helper.

## Installed agents after the update

On December 21 at 03:48, the updated archive matched the saved delivery. All 15 public file and configuration checks passed for Codex and Claude Code. One broker launch had survived since boot. Both clients listed only Betterloop for live use.

Codex ran one live status check from outside the checkout. The saved Betterloop session was authenticated in 12.6 seconds. Claude Code resumed that same completed task and reported `verified_now: false`. It made no second sign-in. This confirmed session reuse only. The checked mailbox has no Harel grant, no physical SMS relay was available and no authenticator was linked for the paused Lemon Squeezy challenge. No private challenge or permission changed.

### One setup and eight fresh sign-ins

The [first setup test](../tests/test_signin_first_run.py) ran with the installed 137 runtime and browsers in a temporary home. The two installed readiness commands started together after the synthetic Chrome import and verification setup. The test broker kept its worker running and delayed its first offline browser check for 19 minutes 30 seconds of elapsed time. The Mac stayed up.

Both clients passed the old 15-minute limit and reported `READY` after 1,196.7 seconds. All 84 requests during the wait were reads of the account list. No sign-in began during recovery. Each client then signed in once at each of four test sites using password alone, email, SMS and authenticator. The test expired the sessions between rounds. All eight logins passed without another setup and revocation blocked further access. A required passkey confirmation still needs the device owner.

## Full local release checks

On December 21, the [local release suite](../scripts/ci-local.sh) ran from 03:49 to 04:33 on [cf93822](https://github.com/fainir/account-access/commit/cf938222c1539581f72ea626215ce9ae0162214d). All 26 stages passed and GitHub returned success for `local-ci`. Python reported 5,695 passed, five skipped and zero failed. The dependency audit covered third-party packages. The local app itself is outside that audit. No GitHub Actions ran.

Both Mac architectures passed type checking. The run covered the wheel, 70 native UI checks, 87 gateway checks, 49 desktop channel checks, 18 browser bridge checks, 26 mailbox callbacks, launch and reopen, and three source checks. The controlled native screens show [setup progress](agent-startup-137/automatic-progress.png), [verification methods](agent-startup-137/automatic-methods.png), [Harel email](agent-startup-137/harel-setup.png) and [SMS](agent-startup-137/harel-sms.png).

Two skipped cases passed separately. The [Android SDK test](../tests/test_android_release.py) used a temporary signing identity and the [manifest test](../tests/test_install_manifest.py) ran on a temporary case-sensitive volume. The other three required an archived build 76 plan, a disposable hosted Mac runner or a target volume for an inert test package. The installed browser passed its offline check. macOS Installer offered the boot volume and selected the expected component for the [real signed package](first-install-137.md#notarized-delivery). No installation transaction ran on this occupied Mac. Clean system registration, physical SMS delivery and personal MFA remain unverified.

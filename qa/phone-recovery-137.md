# SMS recovery after one-time setup

December 17, 2026. The [installed build 136](release-136.md#installed-build-136) stays in place until a new update passes the release checks.

## Reproduction and fix

All three original recovery cases failed against the earlier source. A service starting offline or with the saved port busy could request an SMS without a listener. Starting with a different address could replace the endpoint trusted by the phone.

The [listener](../account_access/phone.py) now requires the original address, port and valid certificate pin on automatic recovery. It checks again before a code window opens. A temporary failure can retry on the same task. Only explicit pairing can replace trust. [Harel setup](../account_access/harel_sms_setup.py) waits within its existing deadline, before starting the code clock or making the login request. It never resends to recover a listener.

## Controlled checks

All 162 focused tests passed in 130.72 seconds, including ten phone recovery cases. Lint and the local CI input check passed. The run covered phone pairing and delivery, source changes, Harel setup and agent sign-ins, code handling, browser diagnostics and the [first authenticator transfer](first-install-136.md#authenticator-transfer-with-a-pending-request).

[Regression tests](../tests/test_phone_recovery.py) use temporary account data, a real loopback TLS socket, a simulated Android sender and a simulated Harel provider. They verify the original certificate, HTTP 200 for delivery and HTTP 403 for a replay after consumption. They check that cancellation, an invalid listener or a transient network change cannot silently replace the pairing or send an SMS.

The Harel case completes initial email setup and SMS setup, expires the synthetic session and restarts the service offline. The same request waits without creating a code window and returns authenticated when Wi-Fi comes back. One provider request per sign-in.

## Mac candidate

Built the universal app and helper once from [the tested program](https://github.com/fainir/account-access/commit/9bce009f8f2ef4bc3821ba86e2ec5423bb31113c). The embedded wheel matched the checkout. The [publisher check](../scripts/build_signin_update_image.py) verified the signed 136 predecessor and reused the sealed 131 dependencies. The disposable image passed strict local signature checks, both architectures, browser startup, password import and all three simulated verification methods in direct, restart and launcher modes.

Ten phone recovery tests passed from the packaged runtime. The release check pins the source of those tests and refuses partial or skipped results. All 217 publisher and installer regression checks passed. The [native review](../scripts/PublisherReview.swift) passed Swift type checking. Independent review confirmed that a previous approval or a changed recovery fixture cannot authorize build 137.

The previous update and its saved baseline matched after restart. The installed build 136 public files and signatures passed again and the expected broker was running. No program was installed by these checks.

## Existing setup across versions

On December 17 two staged program copies completed a controlled upgrade rehearsal. Build 136 paired a simulated Android phone. Build 137 started offline, then reused the recorded address, port, certificate pin and source generation. The original sender delivered once. A replay was refused.

A second exercise used the [restart fixture](../tests/test_signin_restart.py) and an isolated service home. One initial password import, email and SMS setup and a separate simulated authenticator transfer supported eight fresh logins. The first four ran on 136. With the service stopped and the next four requests queued, the test changed the program to 137. The new worker finished all four original task IDs. The fixture verified unchanged grants, exactly two uses per factor and refusal after revocation. This tested program compatibility, not the system Installer.

## Recovery on December 20

The scheduled worktree cleanup removed the untracked release folder on December 19. The remote had the complete source, including the SMS fix. The previous full CI status on 95fa630 was failure after 1,937 seconds. Its detailed log was gone.

The restored checkout reproduced the 137 app inventory and wheel hashes exactly. A private copy of only the installed build 136 program files matched the entire pinned manifest of 27,562 entries. The installed app and broker passed strict signature verification. The browser was ready and background recovery was running. Neither Harel method had a grant. Lemon Squeezy still required its original challenge.

The [recovery option](../scripts/build_signin_update_image.py) uses this exact 136 image for both the predecessor and the runtime. The unchanged native binaries still come from 131. Each copy is checked against the pinned 136 digest. This option is specific to 137 and preserves the separate native approval for the app. All 223 publisher and installer checks passed, including the [source and qualification tests](../tests/test_signin_runtime_recovery.py). Independent source review passed. No initial import or grant was repeated.

## Guided SMS setup

On December 20 the full Python run on bccb696 reported 5,598 passed, five skipped and three failures. The Google Messages extension needed the full Chromium test browser. All 24 Google Messages cases passed on the matching Playwright browser in a separate test folder. The Harel cancellation check was still reading its test mailbox when the five-second test deadline elapsed. All four cancellation and authority changes passed on repeat, with no further fetch after cancellation.

The guided identity setup failure reproduced separately. The demo delivers SMS directly but the new network check was waiting for a physical phone. The corrected [demo](../account_access/demo.py) registers its in-process sender only for its own local SMS endpoint. The [broker](../account_access/codes.py) ignores this option outside test mode. The original pairing, source, delivery and revocation checks still run. The unchanged guided setup and all three failing cases passed in the 19-case rerun. Four [separation checks](../tests/test_direct_sms_transport.py) passed, including the case that forbids consulting a demo sender outside test mode. Independent source review passed. The original unsigned candidate must not be signed.

Both installed agents reported Betterloop available. Codex requested one live status check. Claude Code followed that same request to completion with authentication confirmed during the task. This proves access using the saved session, not a fresh private MFA challenge.

## Replacement candidate

The [corrected program](https://github.com/fainir/account-access/commit/7d7e3536599708bc025753e5e7a3ac06c1461825) passed 182 tests covering the SMS sender, identity login, Google Messages, Harel email and SMS, paired phone recovery, code handling, transfer and both agents. All 226 publisher and installer tests passed. The initial full run remains failed. The five skipped cases were Android SDK signing, file name collisions, a historical signed checker, a disposable Mac worker and an inert Installer volume test.

The unchanged Mac sources passed the gateway and owner checks on both architectures, the native UI, all 87 gateway checks, desktop connection, browser bridge, email callback and reopen tests. The replacement 137 app and helper are universal. The embedded wheel matched the new program. With the verified 136 runtime, the packaged browser and controlled login tests passed in direct, restart and launcher modes. All 15 packaged SMS checks passed, including the original guided setup test and four transport separation tests.

The publisher checks the same source, selected program, runtime, test count and clean revision before approval. The local command is `python -m scripts.build_signin_update_image --build 137 --reuse-baseline` with the project interpreter. Signing adds `--sign --review-window` only for a new review. First check for an existing decision or signed target. Do not use the initial unsigned copy. For the eventual 136 to 137 update, the dependency manifest is 136 and the unchanged native source is 131. A full green local CI run remains required before merging. Use the matching full Chromium and headless shell in `dist/qa-browser-137`.

## Limits

The Mac can check its own listener. This cannot confirm carrier delivery, the Android notification permission or whether the phone is online. A permanent address change or certificate expiry needs [new phone trust](../android/README.md). Live email, SMS and authenticator runs require approved, enrolled accounts. The [existing personal challenges](../READINESS.md#next-run) were left alone.

# SMS recovery after one-time setup

December 20, 2026. [Build 137 passed after restart](#after-restart). The service recovered automatically. The existing agent instructions on this Mac needed a local correction before the Accounts screen appeared.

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

## Signed update from build 136

On December 20 the local publisher approved the corrected 137 application and helper. Both Developer ID signatures passed strict checks on arm64 and x86_64 with the expected team and trusted timestamps. The [publisher revision](https://github.com/fainir/account-access/commit/3c718d3041739bbb1b6234f430853b4f38d56c94) used the recovered 136 runtime and unchanged native dependencies from 131. A second copy outside the checkout matched the full manifest. Reuse it.

The first native check refused the new plan because the updater recognized plans only through 136. The [native source](../macos/DirectRuntimeUpgradeSource.swift) now recognizes the new plan only with the exact 136 predecessor, signed 137 target and corrected program. Its separate SMS recovery directory preserves older recovery data. The [native check](../macos/Tests/DirectRuntimeUpgradeSourceChecks.swift) passed 17 changes in 12 units, 16 journal operations, both projections, nine preparation checks and eight refusals.

All 406 [release and installer regression tests](../tests/test_sms_recovery_installer.py) passed. Swift type checking and lint passed. Independent review matched the predecessor, program, target, plan and native source. The [installer decision](../scripts/PublisherReview.swift) authorizes only the new updater, package and Apple submission. The app approval cannot authorize those steps. The [installed check](../scripts/check_signin_upgrade.py) takes `--target 137` before and after installation. The default remains 136.

The three native reports matched all 29 source files. All 72 runtime checks and six guarded entry refusals passed. The builder checked all 77 packaged Python files against the reviewed source. The staged installer payload selected 151 public entries.

### Update and reversal on a private copy

On a writable APFS clone the test worker wrote Python caches. An isolated import reproduced three changed encoding caches. The installed [worker flags](../macos/WorkerBootstrap.swift) prevented new files on the same import. An initial attempt to protect the test copy by sandboxing the test runner also blocked browser startup.

The final run restricted file creation only in the cloned program directories. A negative write check confirmed the restriction. All 12 changes applied to the 136 copy matched the signed 137 image. The packaged browser, password import, email, SMS, authenticator, restart and both agent commands passed using controlled accounts. All 15 SMS cases passed. The complete manifest and signatures still matched after removing the temporary restrictions. Reversing the update restored the exact 136 manifest and signatures. Both the support directory and application link kept their original identities. These checks did not run the system Installer.

The earlier full run on bccb696 finished with 25 of 26 stages passing. Python was the only failed stage. The three failures passed on focused reruns. See [the later full run](#local-release-checks).

## Installed build 137

December 20, 2026. Apple accepted the single installer submission. The publisher and an independent reviewer checked the attached ticket, uncached Gatekeeper assessment, expected installer identity and both copies of the 6,236,352-byte package. The 131 expanded files matched. The [136 to 137 plan](../macos/direct_runtime_upgrade_plan.py) and signed arm64 helper passed. Installer selected one component and reported `RequireRestart`.

The [baseline check](../scripts/check_signin_upgrade.py) matched the installed 136 image, original support directory, application link and broker. The first authorization command stopped before a PackageKit install was recorded. The byte-identical copy in the project directory reached Installer. The package script reported `UPDATED_GUI_UNVERIFIED` at checkpoint `complete` at 15:37:50 local time. PackageKit recorded the installation in system history, ended at 15:37:51 and the Installer command exited successfully. This is a scripts-only update with no separate payload receipt.

After installation all 27,562 public entries matched the target manifest expanded from the notarized package. The support directory and application link kept their original identities. The owner app, helper and broker passed strict signature and publisher checks. The system application link reported build 137. The protected app opened and displayed one native Account Access window. The broker process stayed stable. The browser initially reported unavailable. It reached ready without intervention by 15:41:21. The service reported zero consecutive background failures.

## Live account access

Codex started one live Betterloop status task on build 137. Claude Code followed the same task to completion. The service confirmed authentication during that task. This establishes saved-session reuse only.

Both launchers listed Betterloop as the only eligible live site. Neither had a Harel email or SMS grant before or after installation. The checked mailbox remains available for first setup. Reading the existing Lemon Squeezy task returned the original pending challenge and zero completed steps. No new sign-in, code request or grant was submitted for these accounts. Namecheap stayed paused.

In a separate temporary test home, the **installed** runtime passed the offline browser check and [password import, email, SMS and authenticator sign-ins](../tests/test_verification_journey.py) directly, after worker restart and through both agent launchers. All 15 SMS recovery, setup and isolation cases passed. These checks used synthetic accounts. Physical delivery and real MFA are unverified.

## Local release checks

The first full run of the 137 installer revision (`675ad17`) completed all 26 stages. All native and packaging stages passed. The Python stage reported 5,619 passed, five skipped, one failure and one setup error. SQLite reported disk I/O on a disposable fixture. The package inspection correctly refused the checkout while installation notes were uncommitted. The eight identity checks and all 28 packaging cases passed separately. All 243 targeted checks passed together on the clean pushed checkout.

On the clean checkout at `a41341f` all 25 non-Python stages passed. Python reported 5,620 passed, five skipped and one failure. The two earlier failures cleared. The [scripted email case](../tests/test_identity_login.py) stopped at the one-second username transition with `login_identity_not_completed`, before the password or email step. All eight username-first combinations then passed unchanged. The same case passed again with all 273 focused checks covering setup, authorization, session reuse, SMS recovery, installation and packaging. The cause of the timeout was not established.

The full run on [revision 88aad89](https://github.com/fainir/account-access/commit/88aad89a893fdf2a6500bcea1e27c09ec0dcefc3) passed all 26 stages on December 20, 2026. Python reported 5,621 passes, five skips and no failures. The previously failing case passed without changing the test. GitHub returned `success` for the local check on that revision. The pull request remains a draft.

## After restart

The Mac booted at 20:14:53 local time on December 20 after the 15:37:51 installation. The [installed check](../scripts/check_signin_upgrade.py) verified a new boot, the original support directory and app link, and the full build 137 public image against the notarized update. Strict signature and publisher checks passed for the app, helper and broker. An independent check confirmed the build, identities and stable broker. No reinstall was needed.

The broker started once and never exited. The agents initially reported temporary unavailability. The worker appeared at 20:28:27 and both clients reported a ready browser, running recovery and zero consecutive failures by 20:29:06. That is about 14 minutes after boot. Requests made during that interval can fail. The service recovered without a manual restart.

Codex started one live Betterloop status check. Claude Code followed the same task and confirmed authentication during that task. This verified session reuse. Neither client had a Harel email or SMS grant. The original Lemon Squeezy task still required the same challenge. No new code, sign-in attempt for a paused site or permission was requested.

### Native account screen

Opening the protected app before the worker was ready produced a connection timeout. After the service recovered, **Try again** reached **Connect your AI tools** even though both clients worked. Both public launchers, sign-in assets and the execution rule matched. The two agent instruction files retained the previous Account Access paragraph and its separate sign-in supplement. The [installed check for agent instructions](../account_access/agent_setup.py) expects the current paragraph.

On this Mac the signed runtime's [instruction updater](../account_access/integration.py) replaced just the two exact old Account Access blocks. Both separate sign-in sections, other instructions, file modes and execution rules were unchanged. Reopening the protected app showed **Your accounts**, **Automatic sign-in** and **Verification**. The setup prompt disappeared. Both launchers still reported the same approved sites. This was a local repair. The existing update does not automatically migrate that older pair of instructions on other Macs.

All 124 focused checks passed, covering the update, automatic sessions, restart, sign-in recovery, Harel and authenticator transfer with controlled data. Keep the private baseline with the signed package. Do not repeat installation or interrupt a live account for testing.

## Limits

The Mac can check its own listener. This cannot confirm carrier delivery, the Android notification permission or whether the phone is online. A permanent address change or certificate expiry needs [new phone trust](../android/README.md). Live email, SMS and authenticator runs require approved, enrolled accounts. The [existing personal challenges](../READINESS.md#next-run) were left alone.

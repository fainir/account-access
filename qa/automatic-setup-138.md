# Automatic sign-in after one setup

December 21, 2026. These checks distinguish the new Mac candidate from the signed installation on this Mac.

## On the installed devices

The installed launcher returned READY. Its available list showed one approved live website with saved access. The installed agent started one Betterloop task and followed that same task to COMPLETED. The service confirmed authentication during the task. This proves live session reuse. It does not establish a new password or second-factor sign-in.

The Pixel 10 was running the [signed phone update](android-upgrade-137.md#physical-phone-installation). Its installed bytes matched 0.8.1 build 3. Bluetooth and Wi-Fi were on, and the phone had a direct route to the Mac. The Android notification-listener permission for Account Access remained off. Carrier SMS and a personal authenticator transfer remain unverified. No private challenge was retried.

## Setup and agent sign-in in the candidate

The [new owner and agent journeys](../tests/test_standard_site_journey.py) used a temporary service home and a local website outside the catalog. Each route used a single approved website and one Chrome-format import through the owner's HTTP review and apply endpoints. No credentials, codes or screenshots from a real account were used.

| Verification | First sign-in | Other agent reuses session | After the test site expires the session | After revocation |
| --- | --- | --- | --- | --- |
| Password | Passed | Passed | Passed | Denied |
| SMS over the paired local HTTPS endpoint | Passed | Passed | Passed | Denied |
| Google Authenticator transfer | Passed | Passed | Passed | Denied |

The service restarted between setup and use. Codex and Claude Code launchers completed nine tasks, including six fresh browser sign-ins and three reuses. The site validated two distinct SMS deliveries and two authenticator submissions. These are controlled tests. The SMS sender was simulated. Only the synthetic account's retry clock was reset for the second sign-in. The agent received sign-in status only.

Independent review found that the original test skipped the native import endpoint and that a public page could falsely signal success. The revised tests use the same endpoint as the Mac and reject the public page. A request during incomplete setup cannot leave a challenge that blocks a later authorized request. Transferring a key for a newly registered website leaves the first visit to the agent.

All 45 [website and refusal tests](../tests/test_standard_site.py) including the journeys passed. The [authenticator tests](../tests/test_authenticator_import.py) cover stale single and batch reviews. The [phone tests](../tests/test_phone_connection_test.py) cover re-pairing, cancellation and expiry. A phone QR only prepares a pairing. The Mac reports delivery only after a current matching message.

## Mac screens

All 74 [native interface checks](../macos/Tests/OwnerScreenChecks.swift) passed using controlled data. The [setup screen](automatic-setup-138/automatic-methods.png) separates the phone, authenticator and agent steps. The [authenticator guide](automatic-setup-138/authenticator-setup.png) precedes the file picker. [Add a website](automatic-setup-138/standard-signin.png) supports a limited set of script-free forms. It grants no access by itself.

## Delivery

The Mac app and helper were built from [the reviewed source](https://github.com/fainir/account-access/commit/ddc6b21392bc4ce9bb1e86eb75a06d4459df4c8a). Both executables contain arm64 and x86_64 slices. The embedded wheel matched the project and the development app passed strict local signature checks. All 84 focused release tests passed, including refusal of a previous build's approval and an incomplete agent test run.

The [publisher](../scripts/build_signin_update_image.py) checks the exact 137 dependency image and requires the packaged browser, restart, phone recovery and standard website journeys before showing a native review. It cannot approve an installer with that decision.

After the packaged browser, restart, phone and website checks passed, the publisher approved **Sign Build 138**. The signed image passed verification against the 137 dependencies. No private account data was used. The [installer checks](../tests/test_verification_setup_installer.py) accept only the exact approved plan for this predecessor and reject a signature approval for the app, a previous installer or changed files.

## Agent update and installer checks

The old startup archive recognized only builds 136 and 137. I compared it with the saved public release, verified that only the startup entry changed in the ten-file archive and replaced the recognized copy atomically. The original copy remains in the previous delivery. Both clients returned READY from the new archive before and after replacement on 137. Their installed sign-in commands found the same live website. This check starts no sign-in and changes no website approval.

133 release and launcher tests passed. Independent review confirmed the predecessor identity, target manifests, update plan and wheel. Local CI collected its tests before the last changes. It logged 5,801 passes, six skips and three timeouts. The same three Bitwarden, saved-session and mailbox tests passed individually and together on retry without a code change. Both architectures passed type checking. All 74 Mac interface checks, browser bridge, mailbox callback and launch tests passed. The gateway compile exceeded its time limit. Repeating the same command with a fresh synthetic directory passed all 91 gateway checks. The report was read back and all 91 values were true. The owner upgrade compiler ran out of temporary space. The same probe in a fresh directory passed all four result groups, including 488 tree storage checks and 324 mixed transition checks. All three failed stages of the 26-stage local run now have passing reruns for their failures. A single clean run of the entire suite at the release commit is still outstanding.

The update covers 20 program files in 12 operations. The direct native check passed eight refusal cases, nine recovery checks and two projection checks. The shared installer passed 54 source, 49 recovery and 88 transaction assertions. The runtime passed all 72 checks and refused execution outside Installer. The builder matched the native reports to the updater source and all 78 packaged Python files to the reviewed program.

## Notarized update

December 21. The [reviewed installer source](https://github.com/fainir/account-access/commit/434a0b8175846f881c5efbdb1c775b84601048a9) passed 200 focused tests. The publisher approved the update from 137 to 138. The signed installer passed the independent payload comparison. Apple accepted the submission and the ticket was stapled. I checked the delivered copy with pkgutil, stapler and Gatekeeper. All three accepted it. The 6,308,071-byte package has SHA-256 `2249ae3b8c2d8747933c9326d3c65cbe7d0b660600134a7a83f9f04c21f352e4`.

The private `release-138` delivery folder holds the package, verified agent archive, source archives, update plan and the original Mac check. The [pre-install check](../scripts/check_signin_upgrade.py) compared the public installation with the package. Build 137 and its signatures matched. The expected broker was running. Keep `baseline-137.txt` on this Mac to compare the boot session, support directory and application link after installation. Installation, carrier SMS and personal authenticator use remain unverified.

## Installation recovery

At 17:38 PackageKit recorded `component_owner_app_close_required` at the context check. The owner app was open. Installer stopped before replacing the original build. After a normal quit, the original broker was still running. The full public file, signature, service, boot and root checks matched the saved baseline byte for byte. The pre-install check now detects either public executable path without reading arguments and refuses before authorization. [Regression tests](../tests/test_automatic_setup_upgrade_check.py) cover both executable paths, a missing process listing and the broker on its own. The signed installer is unchanged.

At 17:48 Installer stopped at the predecessor checkpoint with `component_base_not_verified`. Build 137 remained installed. The public support directory inode changed between the successful 137 update and the 138 preflight. The application link retained its inode. The existing updater could read a completed v3 recovery record but could not verify a subsequent support directory replacement. The protected records remain local to the signed updater.

## Corrected installer

The [recovery rules](../docs/installation-root-revalidation.md#what-it-saves) now bind a compact fourth record to the approved 137 to 138 plan. The [native fixture](../macos/Tests/DirectRuntimeUpgradeSourceChecks.swift) verified the exact 12-operation plan and the full synthetic four-record chain. It rejected all three previous directory identities, a different disk or link, changes to prior records and an unrelated plan or source. The existing general recovery path still rejects a fourth record. Independent source review and 614 regression tests passed. The signed app, helper and Android app are unchanged.

At 18:35 Apple accepted `Account-Access-0.8.0-build-138-recovery-from-137.pkg`. The [corrected source](https://github.com/fainir/account-access/commit/89391fedfd25d4b92c8a0a42588c5243b81ac963) passed 802 checks, including the 614 above. All three native probes passed, including 72 runtime checks. The delivered file has 6,313,825 bytes and SHA-256 `e39a01b39e1e472d5a8477e1a031fe6ec6efb1c141f12e2740424de662d3f4a8`. I verified the installer signature, stapled ticket and Gatekeeper result. Preflight matched the original 137 baseline, including the boot session, both roots, public files and broker, with the owner app closed. This package reached the recovery check on the Mac.

## Rechecking the package files

At 18:41:12 on December 21, Installer reported `REFUSED` with `full_image_update_unavailable` during `preparation_payload_recheck`. This was before publication of the transition. PackageKit had no successful install record. The original 137 preflight still matched, including both root identities, all signed public files, broker and boot session. Do not retry this package. No new restart was needed.

I ran [the browser and agent tests](../scripts/build_signin_update_image.py) from the installed 137 interpreter with isolated test accounts. Password import, email, paired SMS and authenticator sign-in passed directly, after a worker restart and through the two launchers. All 15 SMS recovery, isolation and setup checks passed. The installed Codex and Claude Code launchers both returned READY. Their only available live site was Betterloop with saved access. This check started no login. The Pixel was no longer attached over USB. Personal carrier delivery and authenticator sign-in remain open.

Independent review verified 152 public entries three times in each of the staged and expanded copies. The original installer discarded the specific reason for refusal. [The new file check](../macos/source-fragments/RuntimeUpgradeInstalledAdapter.swift.inc) opens the support directory again from the pinned image, checks its identity against the directory used for staging before and after checking all files, and reports only fixed failure categories. The [native probe](../macos/Tests/DirectRuntimeUpgradeSourceChecks.swift) verified three traversals of the expanded installer, 12 operations, 20 changes and nine checks for retained preparations. The isolated fixture detected a changed file of the same size, an extra entry and a detached folder even when its replacement had identical contents. These checks do not identify the original cause or prove installation.

## Signed update with the new file check

The owner approved signing once for the revised [updater](https://github.com/fainir/account-access/commit/0d6502b7f0f92d1df6144ad7f744481fd3ba8f95). Apple accepted the submission. The delivered `Account-Access-0.8.0-build-138-verified-files-from-137.pkg` has 6,314,478 bytes and SHA-256 `fd34a3f46dc24e64ee3eff35d5399cfd0c1b0bf40b5e14534faeb599e41c87be`. The signature, stapled ticket, Gatekeeper and independent expansion passed. All 802 focused checks and the three native probes passed, including 72 runtime checks. The native verifier checked the delivered package's expanded files against 12 operations and 20 changes. The original 137 preflight still matched.

At 19:07 on December 21, after the earlier refusal, Codex requested one live Betterloop check. Claude Code followed that same task to completion with authentication confirmed during the task. It used saved access. No fresh SMS or authenticator challenge was established. At 19:24 the revised package opened in macOS Installer. At 19:24:46 macOS ran the new package script. Signing and installation approvals are complete. The active app still reported 137 at the start of the operation.

## Installed build 138

On December 21, 2026 at 19:29:42 local time, PackageKit recorded one successful installation. The helper reported `UPDATED_GUI_UNVERIFIED` at `complete`. [The public image check](../scripts/check_signin_upgrade.py) matched all 27,563 entries, both original directory and link identities, the app and broker signatures and the service path. The same check with the saved baseline confirmed a different boot session and build 138 after restart. The signed owner app finished launching with one window on screen.

The [installed runtime checks](../scripts/build_signin_update_image.py) used temporary homes. The offline browser, [password import and verification journey](../tests/test_verification_journey.py) passed directly, after a worker restart and through both agent launchers. All 15 SMS recovery and isolation checks passed. The reboot interrupted collection of the last group, so I ran that group again after restart. All 45 [setup, sign-in and refusal checks](../tests/test_standard_site_journey.py) passed, including fresh SMS and authenticator sign-ins after the test site expired its session, followed by refusal after revocation.

Both agents reported READY before the restart and again by 19:42 after the broker started around 19:34. They recovered without manual intervention before I opened the app. On each side of the reboot, Codex started one live Betterloop check and Claude Code followed that same task to completion. Each confirmed authentication during the task. These checks reused saved access. No account was imported again.

The only available live login was Betterloop. At the time of installation the Pixel was disconnected and the last observed notification permission was off. See the [later connection check](#pixel-connection). No personal authenticator transfer was established. A carrier SMS and a real authenticator challenge still require an approved login with its verification method linked. I left paused challenges untouched and removed the installation follow-up. The 802 focused tests passed on the installer revision. This was not a complete rerun of the release suite.

## Pixel connection

On December 21 at 21:24 the physical Pixel 10 showed **Notifications connected** in Account Access Phone 0.8.1 build 3. Android reported an association for the companion and notification access enabled. Bluetooth and Wi-Fi were on. Google Messages was the default SMS app with permission to post notifications. The Pixel reached the installed Account Access service directly over private Wi-Fi. The TCP check used the one listener belonging to the service on that interface and sent no application data.

On Mac build 138, **Continue to connection test** opened the saved test pairing. The [two-minute test](../account_access/phone_test.py) started at 21:25:39. At 21:27:42 the Mac reported **Test message was not confirmed**. This does not establish whether the sender sent an SMS. The Mac was returned to **Start message test** with the pairing unchanged. Only nonsecret status indicators were checked. No SMS body, private sender, pairing QR or login code was collected.

When the selected sender is available, start the test and have them send the exact test SMS shown on the Mac within two minutes. Include the period immediately after the six test digits, as in the [exact SMS example](../docs/gmail-authenticator-and-sms.md#android-connection-test). Leave the conversation closed so Android can show the notification. A successful test verifies delivery for this test pairing. A live website login still needs its own approved SMS source.

At 21:36 the owner-started test reached **Waiting for your test message** after Mac approval. At 21:38:19 the Mac reported **Test message was not confirmed**. I returned to **Start message test** without changing the pairing or starting another timer. Android still reported the association and notification permission.

Earlier instructions omitted the required final period. I corrected them and [tested both versions](../tests/test_phone_connection_test.py) with a synthetic sender in a temporary home using the installed build 138 runtime. The missing period caused a mismatch and the test stayed waiting. The complete public example reached **COMPLETED** in the same window. This reproduces a possible cause of the timeout. The actual message and sender remain private, so the physical delivery result is still unverified.

## December 22 restart

After the 13:37 Mac restart, the [upgrade check](../scripts/check_signin_upgrade.py) confirmed a new boot, the installed build 138 image and the app and broker signatures. Both installed agents reported READY before the app opened. At the time of the check Betterloop was the only available live site. Codex started one status check and Claude Code resumed the same task. It completed with authentication confirmed during the task and reused the saved session. This does not measure startup time or prove fresh MFA.

The [installed runtime](../scripts/build_signin_update_image.py) passed the offline browser check and the [import, email, SMS and authenticator journey](../tests/test_verification_journey.py) directly, after worker restart and through the two launchers. The 45 setup and sign-in checks and 15 SMS recovery checks passed in temporary homes. The [site tests](../tests/test_standard_site_journey.py) exercised password, SMS and authenticator sign-in after one setup, reuse by the second agent, a fresh sign-in after session expiry and refusal after revocation.

The Mac reported **Mailbox checked** and **Pairing prepared**. The private Wi-Fi listener returned. **Continue Android setup** opened the saved pairing with **Start message test** enabled. No new timer was started. The Mac had no confirmed carrier receipt. Personal SMS and authenticator sign-ins remain unverified.

## SMS test after a second restart

After the 15:44 Mac restart on December 22, the signed 138 image, app, broker and service check passed. By 16:55 both agents reported READY before I opened the app. Codex started a single live Betterloop check. Claude Code resumed the same task, which confirmed the saved session. Betterloop was the only available site. The Mac retained **Mailbox checked** and **Pairing prepared**, and the service had one listener on the private network. The app showed no confirmed test message or linked authenticator. No private challenge was retried.

All 22 [connection](../tests/test_phone_connection_test.py) and [restart](../tests/test_phone_connection_restart.py) checks passed against the installed runtime with temporary accounts. An independent run also passed both new cases. The tests reopened the demo store after simulating the two-minute deadline. A confirmed test remained verified. An unanswered test rejected a late message before the first poll, expired and accepted a fresh test using the original pairing and certificate. Delivery used a simulated phone over local HTTPS. Real carrier delivery and personal authenticator sign-in remain unverified.

## Installed authenticator and SMS checks

December 22 at 17:19. Build 138 passed all 57 checks in 250 seconds. The installed interpreter loaded Account Access and Playwright from the signed runtime. The [authenticator import suite](../tests/test_authenticator_import.py) and [SMS and authenticator sign-in journeys](../tests/test_standard_site_journey.py) used isolated temporary accounts. For each method, Codex signed in, Claude Code reused that session, and after the test site expired the session Claude Code signed in again. Removing the grant blocked further access.

The live Mac still showed **Pairing prepared** and **Start message test** at 17:20. No carrier receipt was confirmed. The only available live site was Betterloop. The controlled checks do not establish a personal authenticator transfer or fresh real-account MFA. The [setup guide](../docs/gmail-authenticator-and-sms.md#android-connection-test) distinguishes the optional phone test from an approved website SMS source. All 12 labels and the public message were checked against the app sources.

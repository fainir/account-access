# One setup for approved accounts

On December 16 the installed Mac service confirmed Betterloop access without a new import, password or owner prompt. These results cover one approved personal website. The new account screens were tested separately from the installed build 130.

## Installed commands

- The offline update matched its ten source files. On a test home it replaced the previous version on both clients. A second invocation preserved the eight published files.
- On this Mac both public command sets matched the previous revision before installation and the new files afterward. Neither underlying Access launcher nor either instruction file changed. A repeat run preserved all twelve files. The installed owner app passed strict signature verification and still reported build 130.
- Codex and Claude Code separately listed the same one eligible live site. Listing alone proved no session. Codex submitted one approved Betterloop task in 2.0 seconds. Claude Code followed that ID in 5.5 seconds. The completed live result confirmed authentication during the task. No forced logout or new private enrollment was involved.
- The installed app had an empty, unchecked Harel form. Returning to Accounts showed AI tools connected. No login message was sent. The checked mailbox and paused private challenges were left alone.

## Regression checks

- The first [browser](../tests/test_saved_signin_ui.py) and [agent](../tests/test_site_signin.py) run passed 174 cases. After an independent review, the directory omits ambiguous hostnames and a shared Harel hostname that would prefer a paused email login. The direct lookup still honors that pause. The shorter repeat passed 139 checks, excluding two longer agent journeys for the package run.
- [Native checks](../macos/Tests/OwnerScreenChecks.swift) passed all 70 groups in a new unoptimized fixture build after the earlier compiler detected an edit to the input. Opening the protected view with only a saved login now shows Accounts. A new installation still shows Add. A real challenge, failed check or lost grant remains visible. The local web screens passed at 375 and 1440 pixels.
- The independent checker rechecked the two fixes. A separate 114 tests passed for authorization, snapshot consistency, publisher approvals, imports and verification setup. The branch dependency audit found no known issues in the installed third-party Python packages. It excluded the local application. GitHub still reports alerts on the separate default branch.
- Visual review caught a crowded heading and a confusing zero count beside an available login. After correcting both, 13 browser and account checks and all 70 optimized native fixture groups passed. Local CI input, Python lint and both JavaScript syntax checks passed. No hosted job ran.

## Permissions and screens

The [phone](on-request-2026-12-16/web375.png) and [desktop](on-request-2026-12-16/web1440.png) views show a login that can be used on request, a missing permission and a separate device challenge. The examples are fictional.

Independent browser QA found that a long challenge reference expanded the 375 pixel permissions page to 396 pixels. The [fixed page](on-request-2026-12-16/manage-375.png) now fits at 375 and 1440. Revoking and restoring permission from the actual page preserved the login. The unrelated passkey challenge stayed paused. There were no external requests, failed responses, browser errors or provider logins. All 18 follow-up UI and context tests passed.

## Package

The final local build 136 repeats the [two-restart journey](../tests/test_signin_restart.py) after the permissions page fix. One test export, a linked mailbox, a simulated phone and a separate synthetic Google Authenticator transfer supported two sign-ins per method. Both 135 and 136 passed eight fresh test logins each. The provider sessions were expired between cycles. Existing approvals survived both worker replacements. Revoking permission prevented further use.

The arm64 and x86_64 binaries passed local code signature checks. The archive matched every file in the app and the program matched the wheel. All nine files shared with the offline update matched. The build rejected the previous wheel for its outdated permission screen. The packaged program ran in an isolated copy of the validated 132 dependencies. The test signature is local. Distribution still requires Developer ID signing, notarization and an isolated installation check.

A fresh installation of the same build 136 wheel passed 204 tests in 313 seconds. All 54 loaded application modules came from this installation. Coverage included first setup, on-demand status, permission changes, password import, synthetic Harel email and SMS, authenticator transfer, and both agents after test sessions expired. This run used the same local test libraries and browser as the checkout.

## Release recheck

The protected app still reported build 130 and passed strict signature verification. Both installed agents listed Betterloop as the only eligible live site. The two previously paused sites stayed paused. No setup, private email, SMS or authenticator request was made.

The [retained build 132 update](agent-sign-in-2026-12-15/build132.md#notarized-update) matched the original 6,630,306 bytes and SHA-256. The signature, stapled Apple ticket, uncached Gatekeeper assessment and single selected Installer choice all passed. No installation took place. The [Android 0.8.0 APK](gates/android-publisher-acceptance-2026-10-31.md) still matched the publisher certificate, version code 2 and all 12 recorded source files.

One of 271 controlled cases timed out while waiting for the Harel email screen to start. The same [correction test](../tests/test_harel_setup.py) passed three times alone. The complete repeat passed 271 of 271 in 270.76 seconds with the original five-second limit. It included the password journey, mailbox reuse, Harel email and SMS, phone pairing, and authenticator import. The timeout was not reproduced.

There is no separate Mac test system or configured Android emulator. Free space was 2.3 GiB at the end of the packaged checks. The [Android startup requirement](https://developer.android.com/studio/run/emulator-troubleshooting) and [isolated Mac test](harel-sms-2026-12-14/build131.md#signed-130-to-131-update) are release constraints only. The earlier storage request is already recorded.

## Build 136 publisher checks

The [builder](../scripts/build_signin_update_image.py) previously accepted only 132. It now verifies the actual 136 app inventory, program revision, system installation flag, universal binaries and bundled wheel before preparing the update. A separate reviewer confirmed the 21 app entries and pinned source. This preparation applies only to a build 130 predecessor. Recheck the installed version before signing.

The retained 136 app was copied without rebuilding. Running `python -B -m scripts.build_signin_update_image --build 136` in the locked environment checked the 130 baseline, sealed 131 dependencies, packaged browser, direct sign-in, service restart and both launchers on synthetic accounts. The scratch image was removed and only the candidate remained. No publisher dialog, signing, submission or installation occurred.

The [new tests](../tests/test_signin_release136.py) and earlier publisher and wheel tests passed all 67 cases. They cover rejection of stale apps, approval for a different build, cancellation, and an unqualified installer. The Swift dialog passed type checking. A signed 136 image and matching qualified installer are still outstanding.

## Scope

Personal Harel delivery, a physical phone and the owner's authenticator are unverified. These are separate from the installed Betterloop result. New website permissions, device approval and an unrecognized login challenge can still require the owner. The signed system update and restart remain separate release checks.

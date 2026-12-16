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

## Scope

Personal Harel delivery, a physical phone and the owner's authenticator are unverified. These are separate from the installed Betterloop result. New website permissions, device approval and an unrecognized login challenge can still require the owner. The signed system update and restart remain separate release checks.

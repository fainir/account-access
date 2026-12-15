# Account Access build 132 - Mac acceptance, December 15

## Installed service

The Mac still runs **130**. The Codex and Claude Code launchers each returned four accounts and no Harel permission. Codex queued one approved Betterloop status check. Claude Code waited for that same task and got one completed live result with authentication confirmed. This verifies task sharing and an existing session. It does not demonstrate a fresh private MFA challenge.

## Release inputs

The new universal Mac app bundles the [program from full local CI](notes.md#full-local-ci). Its ad hoc signature and both architectures passed inspection. The app requires the system installation. Its embedded package matches the tested wheel. The arm64 runtime uses the exact [build 131 dependency image](../harel-sms-2026-12-14/build131.md), including the three signed helpers, filelock 4.3.0 and OpenTelemetry API 1.45.2. The predecessor for the update is still 130.

The [offline check](../../scripts/build_signin_update_image.py) compares both complete public images with their pinned manifests, copies the dependency image into a private directory and installs the wheel from the candidate app there. Run `.venv/bin/python -B -m scripts.build_signin_update_image` from the release checkout. It does not sign or install anything on the Mac.

The [regression tests](../../tests/test_signin_update_image.py) cover changed inputs, old and new dependency records, skipped sign-in cases, cancellation and a changed checkout. Independent review found that extra files outside the app could pass verification and the active commit could change during approval. Both checks now run before signing. The reviewer confirmed both fixes.

## Packaged sign-in result

The final verification of [the pushed change](https://github.com/fainir/account-access/commit/1a07fad8008ca9cb676dc04df88cccf0a01d7d83) passed **511 tests in 201.47 seconds** across 17 test files. The run covered release input checks, access rules, recovery, both agent launchers, mailbox reuse, Harel email and SMS fixtures, authenticator import and verification failures. It overlaps the earlier source CI run. The working tree was clean and the upstream revision matched.

On December 15 the packaged browser reported ready and the [unchanged four-account test](../../tests/test_verification_journey.py) passed directly, after starting a new worker process and through the generated Codex and Claude Code launchers. The checker exited successfully. Each run imported a synthetic Chrome-format export and connected the example accounts once. After the provider cleared the sessions, the four reads completed with fresh password, email, SMS and authenticator sign-ins. The sources, grants and enrollment records stayed unchanged. The test checked for secret leakage in task results and the audit trail.

The first run stopped at the browser probe during heavy system load. The checker now reports failures separately and still requires both checks. Both passed with unchanged browser and task deadlines. The test used a local mailbox and simulated messages. It did not exercise the native import dialog, carrier delivery, a Mac restart or a personal second factor.

## Publisher review

On December 15 the installed owner executable, property list and broker matched build 130 byte for byte. Both signatures passed strict verification. The service kept the same running PID across three samples. A new Codex task returned a live authenticated Betterloop status through Claude Code. The focused release, browser and verification suite passed 236 tests.

The first interactive run exited before producing a signed image. The original Terminal error was unavailable. The new [native review](../../scripts/PublisherReview.swift) follows [Apple’s alert guidance](https://developer.apple.com/design/human-interface-guidelines/alerts). The [builder](../../scripts/build_signin_update_image.py) accepts `--sign --review-window` in a local terminal. It checks the candidate against the tested copy before showing the dialog and again after approval. Cancel is the default. A missing dialog, changed checkout or unrecognized response stops the operation.

Swift typechecking with warnings treated as errors passed. The [publisher decision tests](../../tests/test_publisher_review.py) and [release input tests](../../tests/test_signin_update_image.py) passed 24 cases without invoking signing. No owner approval is inferred from those results.

The native app review completed successfully. The job reported a signed target image. Independent inspection verified the Developer ID signatures on the owner app and background helper, the required system install flag, build 132 and the original tested wheel. All 27,552 entries under the support directory matched the public manifest and the outer package layout passed. The signed app is under `dist/agent-signin-release132/publisher`. Its [builder revision](https://github.com/fainir/account-access/commit/dc17fe8c1c400db584e97dbef3d45e13a657a4e9) predates the installer source changes. Reuse this image.

## Update from build 130

The [upgrade planner](../../macos/direct_runtime_upgrade_plan.py) matched 74 project Python files to the signed image. The direct native check passed 145 public changes in 20 units. The shared native probe passed all six entry guards without installed reads. The app update retains the installed 130 baseline and uses the unchanged 131 native components. A separate journal directory preserves previous recovery histories.

The runtime compatibility probe passed all 72 checks without reading the installed system. The package builder matched the three native reports against 29 source inputs, the upgrade plan and the signed target qualification.

The release test group passed 251 cases. An independent review confirmed the source, plan and both manifests. The [installer tests](../../tests/test_agent_signin_installer.py) reject an incorrect predecessor, mixed program identities, a changed helper, cancellation, and an app-only response used for Apple submission.

## Remaining acceptance

Harel email needs local enrollment with the checked mailbox, followed by a fresh automatic sign-in. SMS requires the paired device, then Google Authenticator needs its own approved transfer. Passkey prompts stay with the owner. Existing private challenges remain paused.

Build 132 still needs separate installer approval, Apple notarization and installed acceptance. Verify the notarized package and test the update from 130 on an isolated Mac, then check the installed worker and both agents after restart. Keep the existing packages until this succeeds.

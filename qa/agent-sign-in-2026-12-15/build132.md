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

## Notarized update

On December 15 the publisher approved signing the updater and submitting the installer to Apple in a separate local dialog. The [installer revision](https://github.com/fainir/account-access/commit/a53d09957f0647f8674408b53357496a3e0a93d8) passed the 251 release tests on the pushed commit. The signed helper refused ordinary execution. Apple returned **Accepted**, the stapled ticket validated, and a fresh Gatekeeper check with both caches disabled returned **Notarized Developer ID**. Installer parsed one selected choice for the expected update. Independent review confirmed the installed predecessor, signatures, app, wheel, plan and package digest.

The local update is `dist/agent-signin-release132/Account-Access-0.8.0-build-132-update-from-130.pkg`, 6,630,306 bytes. Its SHA-256 is `be96d9ce35b046fa69ea770daeab92c8f38fc9da0e2ee34219b552b0128b2fa6`. The independent expansion matched all eight Installer resources. The Mac still reports build 130. No Installer scripts ran.

## Test with the actual package contents

The two installed launchers still reported four accounts including Betterloop after notarization. Neither had a Harel grant. The installed app remained on 130.

On a private copy of the qualified 130 public files, each of the 20 units in the expanded package's `RuntimeUpgradePlan.json` supplied a replacement, addition or removal from `TargetImage`. Unchanged files came from 130. The complete result matched the 132 manifest, and the app passed strict signature verification. The packaged browser, the four sign-in methods, worker restart and both launchers passed with synthetic accounts.

The first reverse comparison failed on the writable copy. The restart fixture starts an isolated Python subprocess without disabling bytecode. A separate import of the worker modules with `-I` produced 650 cache changes, including 610 outside the replaced trees. The same import with `-I -B` produced zero. The installed runtime is root-owned and the product launchers use `-B`. Keep release files separate from writable test copies.

The second run removed write access to the 1,288 runtime directories on the clone during testing, then restored their original modes. The complete 132 manifest still matched. Reversing all 20 units restored the full 130 manifest and preserved the original support directory and app alias. This exercises public file replacement and reversal only. It cannot prove Installer or protected service recovery.

During this run the [connection check](../../tests/test_verification_journey.py#L135) failed to confirm that all four jobs connected. The Mac reported a one-minute load average above 280 on eight cores after the run. The cause of that individual failure is unconfirmed.

After the load eased, the unchanged test passed on a separate copy of the signed 132 runtime with all 1,288 directories protected again. The offline browser check took 17.8 seconds. Direct execution, worker restart and the two agent launchers finished in 148.1 seconds overall, with the original 30-second connection check in each mode. The result covers the local test providers. Reliability under extreme contention remains unproven.

## Remaining acceptance

Harel email needs local enrollment with the checked mailbox, followed by a fresh automatic sign-in. SMS requires the paired device, then Google Authenticator needs its own approved transfer. Passkey prompts stay with the owner. Existing private challenges remain paused.

Test the existing notarized update on an isolated Apple silicon Mac with the exact 130 installation and synthetic accounts. Check restart, saved grants, service recovery and both agents. This Mac has less than 4 GiB free and no disposable guest or external test volume. [Test environment options](../harel-sms-2026-12-14/build131.md#signed-130-to-131-update) remain unchanged. The update is for build 130 only. Clean install, same-image repair and public release remain separate.

# Account Access - how we work

READINESS.md defines completion. This file assigns the work and its runners.

## Strategy

- Diagnosis: Apple accepted the first installer and the update for build 137. Both agents recovered after restart on the existing Mac. Both clients confirmed one live Betterloop session. One setup handled eight fresh sign-ins with test accounts. No approved live site is ready for automatic MFA.
- Guiding policy: Preserve the installed service and reuse existing grants. Keep release approval separate from personal enrollment.
- Coherent actions: Preserve the working installation and grants. Keep clean-install distribution separate from private enrollment and verify each method only with its approved source.
- Feasible because: All 27,562 public entries recovered from the installed program matched the pinned 136 manifest. Use that program as the sole dependency image for 137 recovery. No additional macOS installation or external drive is needed.
- Next objective: Preserve the [notarized first installer and matching source](qa/first-install-137.md#verification-from-the-delivery-folder). When a clean Mac is available, verify system registration and repair there. Preserve the [working agents](qa/agent-startup-137.md#installed-agents-after-the-update) and existing grants on this Mac.
- Review by: 2026-12-23

- Keep Android pairing, saved authenticator setup and agent use independent of example websites. [Android association](https://developer.android.com/about/versions/15/behavior-changes-all#otp-redaction) requires device approval. Confirm a matching delivery before labelling a phone test successful.
- The [HTML password field](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/input/password) distinguishes a current password from a new one. Let the owner approve an exact HTTPS site with a fixed form and status check before import. Keep unrecognized pages, cross-site submissions and unreviewed destinations closed.

- For F4, [Android checks the package ID, signer and version](https://developer.android.com/google/play/app-updates). The October version ran only in a test emulator. Its [source revision](qa/gates/android-publisher-acceptance-2026-10-31.md) is still available.
- Test an upgrade from that source in a fresh emulator with one disposable signer and [adb install -r](https://developer.android.com/studio/command-line/adb). Require the same app UID, pairing and sign-in access after the update. Keep the publisher check separate.
- For F4, [Android's emulator guide](https://developer.android.com/studio/run/emulator-commandline) recommends selecting the device explicitly. Run the development apps only on an isolated, named emulator and check that pairing survives a second login.
- [Android 15 protects verification messages](https://developer.android.com/about/versions/15/behavior-changes-all#otp-redaction). Test the normal notification path on Android 11 and refusal without an associated computer on Android 15. Keep physical delivery separate.
- Android can keep an existing permission while [the notification listener reconnects](https://developer.android.com/reference/android/service/notification/NotificationListenerService). Show connection state from the live service callback. Verify a fresh agent request after Android restores the listener without repeating setup.

- For F10, [Apple’s packaging guide](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) calls for a Developer ID Installer signature and notarization of the outer package. Reuse the checked 136 image and bind the publisher decision to the exact first-install package.
- For the requested test without a VM, [Apple’s release testing guidance](https://developer.apple.com/documentation/xcode/testing-a-release-build) distinguishes earlier user state from a first installation. Run the notarized payload in an empty directory with a new home, register the two test clients, then check the same logins after file repair. The current installer [requires the boot volume](macos/system_package.py), so keep system registration separate.
- Check the [stapled ticket](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow), Gatekeeper and expanded program before distribution. Exercise setup and recovery on a private copy. Keep clean system installation and repair separate from those checks.

- For D62, follow [W3C guidance on repeated entry](https://www.w3.org/WAI/WCAG22/Understanding/redundant-entry.html). An approved saved login can be used on demand. An idle session alone should never trigger a second setup.
- Keep [browser state private](https://playwright.dev/python/docs/auth) and test with an expired test session. Distinguish setup from a verified sign-in, and keep a challenge on one website from interrupting work on another.

- For D58, [Playwright's session guidance](https://playwright.dev/python/docs/auth) calls for keeping saved browser state private. Test with isolated local accounts, expire their sessions at the provider and check fresh login counts after replacing the service process.
- For D59, [Python wheel contents](https://packaging.python.org/en/latest/specifications/binary-distribution-format/) include the program and command metadata. Check both against this checkout before and after Mac compilation. Two packages labelled 0.8.0 carried different agent commands during this run.

- For D74, use the [existing updater](scripts/install_site_signin.py) and [agent validation](account_access/agent_setup.py). Preserve a valid client during an upgrade and leave custom instructions intact.
- For D77, follow the [verified 136 first installation](qa/first-install-136.md#clean-target-without-a-vm) and [Apple package guidance](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution). Check the full 137 payload, retain a delivery copy outside the checkout and treat the outer signature as a separate publisher decision.
- For D79, test the [exact private delivery](qa/first-install-137.md#notarized-delivery) after the build folder is gone. Compare two independent extractions and repeat [the repair with tasks queued](tests/test_signin_restart.py). The earlier [folder mismatch](qa/first-install-137.md#signed-package-exercise) must still stop recovery.
- For D80, keep [startup discovery](scripts/install_site_signin.py) separate from the [website task](tests/test_site_signin.py). On December 21 the service answered while the browser was still recovering. Allow a bounded extension for that state only and preserve the existing deadline for an unreachable service.
- For D75 and D76, [HTTP retry guidance](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) supports retrying a read before submission. [WebAuthn](https://www.w3.org/TR/webauthn-3/#user-presence) preserves device presence. Use one isolated import and stop on a required passkey.

- For D54, follow [HTTP retry semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) and [bounded retries](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/). Repeat only the read of an accepted task. Never repeat a login request after an uncertain submission.
- For D55, use the installed Mac interpreter and the [standard Python application archive](https://docs.python.org/3/library/zipapp.html). Limit the update to the public agent files. Test it independently of the privileged Installer and retain the existing release checks for that Installer.

- For D49 and D50, reuse only owner-reviewed browser destinations. Follow [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454) for exact origins and [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) for fresh permission checks on each request.
- [Playwright authentication](https://playwright.dev/python/docs/auth) treats saved browser state as sensitive. Prove access with a fresh authenticated marker and keep the page fields and browser state out of the agent response.

- Both installed agents confirmed live Betterloop access by website on December 16. Use their existing grants before proposing setup. For each client update, run the [site sign-in checks](qa/site-signin-2026-12-16.md) against a clean packaged home too. Verify that an interrupted setup restores the prior commands and agent instructions.
- Open only `/Library/Application Support/Account Access/owner.app` by full path. The older per-user preview has the same name and can replace both launchers. Check each launcher's environment and approved read before and after setup. Force expiry only on synthetic accounts and check that both tools can follow one task.
- Use approved accounts directly. The December 17 clarification limits user involvement to initial setup. Never reopen enrollment to obtain QA coverage. Use [Account Sign-in](integrations/account-signin/SKILL.md) to verify access and leave unrelated challenges paused. Record real email, SMS and authenticator coverage only for enrolled accounts.
- Run the four sign-in tests through both agents before signing and repeat them on a private copy updated from the notarized package. Compare the complete public image before and after rollback. Keep actual installation and restart checks separate. The GitHub Actions budget is $0.

## Processes

| ID | Process | When | Runner | How (where the steps live) | Done when | Last run | Health |
|---|---|---|---|---|---|---|---|
| P1 | Verify automatic sign-in after setup | on a connector change or requested sign-in | session | READINESS.md, [phone update and restart](qa/android-upgrade-137.md) and [agent acceptance](qa/agent-startup-137.md#installed-agents-after-the-update) | Both agents reuse the approved setup. No request for test enrollment or duplicate login. | 2026-12-21 | ok |
| P2 | Review and fix isolated setup safety before release | on source candidate | agent | readiness/harel-final-review.md and READINESS.md | Concrete findings fixed and exact release inputs identified | 2026-12-20 | ok |
| P3 | Run and read local qualification | on source change | session | scripts/ci-local.sh, [installed agents](qa/agent-startup-137.md#installed-agents-after-the-update) and [release checks](qa/agent-startup-137.md#full-local-release-checks) | Use a clean commit and the matched full Chromium and headless shell for Playwright. Verify the wheel, app and both clients with a replacement worker. Require a green full local run before merging. Keep GitHub Actions off. | 2026-12-21 | ok |
| P4 | Deliver and accept the installed candidate | on changed qualified installation or service outage | session | [136 to 137 update](qa/phone-recovery-137.md#signed-update-from-build-136), [first installer](qa/first-install-137.md#verification-from-the-delivery-folder) and [installed acceptance](qa/phone-recovery-137.md#installed-build-137) | Check the existing signed target, apply and reverse all planned changes on a private copy, then verify the notarized update, restart, application link, service and both agents on the installed Mac. Check that the native app shows saved accounts after the worker is ready. | 2026-12-21 | ok |
| P5 | Review workflow and remove recurring friction | weekly sun | session | ~/.agents/skills/learn/SKILL.md | ledger/workspace refreshed and one evidence-backed process kept or improved | 2026-12-20 | ok |

## Lanes

| Lane | Covers (tracks, processes) | Runner | Owns (files) | WIP | Waits on |
|---|---|---|---|---|---|
| Approved websites | D49/D50/D51/D52/D53/D54/D55/D56/D57/D58/D59/D60/D61/D62/D63/D87 | session | account routing, agent setup and sign-in tests | 1 | signed service delivery for broker changes only |
| Email and SMS setup | F3/F9/F4/D35/D38/D39/D40/D41/D81/D82/D85/P1 | session | Provider tests and native setup | 1 | Test with controlled accounts. Live email and SMS require existing permissions. |
| Personal authenticator | F5/F12/D86 | session | Native transfer and saved challenge | 1 | Keep the existing Lemon Squeezy challenge paused until the account has an approved verification method. |
| Publication | F10/D37/D61/D64/D65/D66/D68/D69/D77/D78/D79/D83/D84 | session | Release testing in READINESS.md | 1 | Clean Mac installation and separate publication approval. Keep the [signed phone update](qa/android-upgrade-137.md#signed-update) private. |
| Installed service reliability | product, D67/D70/D71/D72/D73/D74/D75/D76/D80/D88, P4 | session | Browser health, sign-in after setup, paired phone recovery and the 137 to 138 update | 1 | New release or observed service regression |

Coordinator owns ledgers/git. The original build128 installation follow-up was deleted. Build 136 passed D36 and D37. The temporary restart check is closed. Native Harel enrollment remains owner-only. No personal-enrollment monitor is scheduled. Keep the [notarized 130-to-132 update](qa/agent-sign-in-2026-12-15/build132.md#notarized-update) as historical evidence. Use the existing [notarized 136 update](qa/release-136.md#notarized-installer) in isolation against the confirmed 130 baseline. Keep installed acceptance separate from the current source tests. Existing PR3 stays draft with current evidence until full qualification; preserve its base branch and do not create a duplicate PR. Preserve the existing approved Chrome/mailbox setup and private challenges. Root fault injection, fresh128/multi-OS public delivery and physical-phone acceptance remain explicitly unqualified.

## Changes (last 10)

- 2026-12-21 - P1/P4 - Distinguish [browser recovery](qa/agent-startup-137.md#slow-browser-recovery) from a stopped service. Verify that both agents [wait for the browser before submitting a sign-in](qa/agent-startup-137.md#one-setup-and-eight-fresh-sign-ins). Use one authorized live task for both clients.

- 2026-12-21 - P4 - Match Apple's existing job to the signed upload, then verify the stapled copy in its final location. Preserve the [installer and matching source](qa/first-install-137.md#notarized-delivery) together outside the disposable checkout.

- 2026-12-20 - P4/P5 - When [agent access succeeds but setup appears](qa/phone-recovery-137.md#native-account-screen), compare the exact public agent instructions with the current signed template before requesting setup. Check the service, the actual agent result and the native Accounts screen separately.

- 2026-12-20 - P3 - The Google Messages extension needs the full Chromium test browser. The packaged headless shell alone cannot run that test. Keep both in an isolated fixture folder and retain only the sealed headless browser in the product.

- 2026-12-17 - P4 - [Verify the signed package](qa/release-136.md#notarized-installer) with the stapled ticket and an uncached Gatekeeper check before reading the notary line. A missing line allows one read-only recheck. Never repeat a completed signature or submission.
- 2026-12-17 - P3 - After an interrupted first-package signing run, distinguish a signed file from a prepared Apple job. A [read-only comparison](qa/first-install-136.md#publisher-review) prevents another signing request for the same artifact.

- 2026-12-16 - P1/P2 - [Check the account overview on reopening](qa/on-request-2026-12-16.md), including a saved login without an active session. Listing usable sites must respect paused accounts sharing a host.

- 2026-12-16 - P1/P4 - Test the [offline agent update](qa/agent-update-2026-12-16.md) on the existing service. Limit disposable system testing to changes that require a privileged installation. Check both agents after an interrupted task.

- 2026-12-16 - During a slow sign-in, retain the task ID before inspecting the result. Poll the existing task. Use the [approved-site checks](qa/approved-websites-2026-12-16.md) to distinguish discovery, verification and an earlier completed task.

- 2026-12-16 - P1/P2 - Check site selection, pending challenges, permission changes, wait interruptions and resumption across clients on each website sign-in change.

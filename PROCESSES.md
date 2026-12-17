# Account Access - how we work

READINESS.md defines completion. This file assigns the work and its runners.

## Strategy

- Diagnosis: The installed 130 app recovers after restart and can confirm one approved live session. Apple accepted the 136 update. No enrolled live route currently allows automatic MFA.
- Guiding policy: Preserve the installed service and reuse existing grants. Keep release approval separate from personal enrollment.
- Coherent actions: Rehearse the signed update and rollback on an APFS clone of the public program. Use native Installer on the existing Mac and check agent access after restart under D37.
- Feasible because: The 130 files and signed 136 package match. All 20 changes in the update plan were rehearsed on the clone. No additional macOS installation or external drive is needed.
- Next objective: Confirm native Installer completion and a later boot with the [installed check](qa/release-136.md#same-mac-update). Confirm that both agents retain their permissions and the browser recovers.
- Review by: 2026-12-23

- For D62, follow [W3C guidance on repeated entry](https://www.w3.org/WAI/WCAG22/Understanding/redundant-entry.html). An approved saved login can be used on demand. An idle session alone should never trigger a second setup.
- Keep [browser state private](https://playwright.dev/python/docs/auth) and test with an expired test session. Distinguish setup from a verified sign-in, and keep a challenge on one website from interrupting work on another.

- For D58, [Playwright's session guidance](https://playwright.dev/python/docs/auth) calls for keeping saved browser state private. Test with isolated local accounts, expire their sessions at the provider and check fresh login counts after replacing the service process.
- For D59, [Python wheel contents](https://packaging.python.org/en/latest/specifications/binary-distribution-format/) include the program and command metadata. Check both against this checkout before and after Mac compilation. Two packages labelled 0.8.0 carried different agent commands during this run.

- For D54, follow [HTTP retry semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) and [bounded retries](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/). Repeat only the read of an accepted task. Never repeat a login request after an uncertain submission.
- For D55, use the installed Mac interpreter and the [standard Python application archive](https://docs.python.org/3/library/zipapp.html). Limit the update to the public agent files. Test it independently of the privileged Installer and retain the existing release checks for that Installer.

- For D49 and D50, reuse only owner-reviewed browser destinations. Follow [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454) for exact origins and [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) for fresh permission checks on each request.
- [Playwright authentication](https://playwright.dev/python/docs/auth) treats saved browser state as sensitive. Prove access with a fresh authenticated marker and keep the page fields and browser state out of the agent response.

- Both installed agents confirmed live Betterloop access by website on December 16. Use their existing grants before proposing setup. For each client update, run the [site sign-in checks](qa/site-signin-2026-12-16.md) against a clean packaged home too. Verify that an interrupted setup restores the prior commands and agent instructions.
- Open only `/Library/Application Support/Account Access/owner.app` by full path. The older per-user preview has the same name and can replace both launchers. Check each launcher's environment and approved read before and after setup. Force expiry only on synthetic accounts and check that both tools can follow one task.
- Use approved accounts directly. Extra personal sites and verification methods are optional. Only if requested, resume the private tests in order, Harel email, SMS, then Google Authenticator. Keep passkey approvals on the device.
- Run the four sign-in tests through both agents before signing and repeat them on a private copy updated from the notarized package. Compare the complete public image before and after rollback. Keep actual installation and restart checks separate. The GitHub Actions budget is $0.

## Processes

| ID | Process | When | Runner | How (where the steps live) | Done when | Last run | Health |
|---|---|---|---|---|---|---|---|
| P1 | Build the next ordered sign-in flow | on a buildable connector gap or native owner enrollment | session | READINESS.md and [agent acceptance](qa/agent-update-2026-12-16.md) | Both agents reuse the existing setup and distinguish historical results from live service access | 2026-12-16 | ok |
| P2 | Review and fix isolated setup safety before release | on source candidate | agent | readiness/harel-final-review.md and READINESS.md | Concrete findings fixed and exact release inputs identified | 2026-12-16 | ok |
| P3 | Run and read local qualification | on source change | session | scripts/ci-local.sh and [release checks](qa/release-136.md#notarized-installer) | Use a clean commit and the fixture browser. Require exact program files in the wheel and Mac app. Run both clients against a replacement worker. Require a full local run through the shared wrapper before merging. Keep GitHub Actions off. | 2026-12-17 | ok |
| P4 | Deliver and accept the installed candidate | on changed qualified installation or service outage | session | [Installed baseline and delivery](qa/release-136.md) | matching signed update, later kernel boot, preserved identities, native UI and both approved agent reads pass | 2026-12-17 | owner |
| P5 | Review workflow and remove recurring friction | weekly sun | session | ~/.agents/skills/learn/SKILL.md | ledger/workspace refreshed and one evidence-backed process kept or improved | 2026-12-15 | ok |

## Lanes

| Lane | Covers (tracks, processes) | Runner | Owns (files) | WIP | Waits on |
|---|---|---|---|---|---|
| Approved websites | D49/D50/D51/D52/D53/D54/D55/D56/D57/D58/D59/D60/D61/D62/D63 | session | account routing, agent setup and sign-in tests | 1 | signed service delivery for broker changes only |
| Optional email and SMS tests | F3/F9/F4/D35/D38/D39/D40/D41/P1 | session | Provider tests and native setup | 1 | Synthetic fixtures by default. For a personal Harel request only, verify native email enrollment before SMS. |
| Deferred personal authenticator | F5/F12 | session | Native transfer and saved challenge | 1 | Only on a request to continue personal verification after email and SMS |
| Publication | F10/D37/D61/D64/D65/D66 | session | Release testing in READINESS.md | 1 | Native update on this Mac, separate fresh-install and publication approval |
| Installed service reliability | product, D67, P4 | session | browser health recovery, the exact 130 to 136 update and installed acceptance (D36/D37) | 1 | Native installation approval and restart on the existing Mac |

Coordinator owns ledgers/git. The original build128 installation follow-up was deleted. Historical130 recovery is retained; current browser recovery and matching delivery are D36/D37. Native Harel enrollment remains owner-only. No personal-enrollment monitor is scheduled. Keep the [notarized 130-to-132 update](qa/agent-sign-in-2026-12-15/build132.md#notarized-update) as historical evidence. Use the existing [notarized 136 update](qa/release-136.md#notarized-installer) in isolation against the confirmed 130 baseline. Keep installed acceptance separate from the current source tests. Existing PR3 stays draft with current evidence until full qualification; preserve its base branch and do not create a duplicate PR. Preserve the existing approved Chrome/mailbox setup and private challenges. Root fault injection, fresh128/multi-OS public delivery and physical-phone acceptance remain explicitly unqualified.

## Changes (last 10)

- 2026-12-17 - P4 - [Verify the signed package](qa/release-136.md#notarized-installer) with the stapled ticket and an uncached Gatekeeper check before reading the notary line. A missing line allows one read-only recheck. Never repeat a completed signature or submission.

- 2026-12-16 - P1/P2 - [Check the account overview on reopening](qa/on-request-2026-12-16.md), including a saved login without an active session. Listing usable sites must respect paused accounts sharing a host.

- 2026-12-16 - P1/P4 - Test the [offline agent update](qa/agent-update-2026-12-16.md) on the existing service. Limit disposable system testing to changes that require a privileged installation. Check both agents after an interrupted task.

- 2026-12-16 - During a slow sign-in, retain the task ID before inspecting the result. Poll the existing task. Use the [approved-site checks](qa/approved-websites-2026-12-16.md) to distinguish discovery, verification and an earlier completed task.

- 2026-12-16 - P1/P2 - Check site selection, pending challenges, permission changes, wait interruptions and resumption across clients on each website sign-in change.

- 2026-12-15 - P1/P4 - Verify the installed agent path before pursuing Installer resources. Preserve task identity, force expiry only on synthetic accounts and check the real result via both launchers. [Evidence](qa/agent-sign-in-2026-12-15/notes.md).

- 2026-12-14 - P1/P5 - Build controlled SMS and offline recovery while owner email remains staged; never treat a reachable service or cached flag as a completed provider sign-in. Source, native and installed acceptance stay separate - evidence: qa/harel-sms-2026-12-14/acceptance.md - read on2026-12-15.

- 2026-11-16 - P4/P5 - Reopen installed acceptance on a real outage; use exact job/log/parent read-back and distinguish discovery from actual operation completion - evidence: socket-recovery-2026-11-16.md - read on 2026-11-18.
- 2026-11-06 - Strategy review - Keep the ordered policy: real native Harel enrollment is still absent; existing retry restores the app while the service is healthy. Preserve the unchanged qualified runtime and leave action22 local; no personal polling or repeated build - evidence: installed128-acceptance.md - read on2026-11-07.
- 2026-11-05 - P1 - Verify reuse after expiring site sessions and reopening fixture state in a separate worker PID; saved-session reads alone do not prove automatic sign-in - evidence: D30 regression and final31 changed-file cases - read on2026-11-06.

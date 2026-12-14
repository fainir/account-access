# Account Access - how we work

READINESS.md defines completion. This file assigns the work and its runners.

## Strategy

- Diagnosis: build130 is installed and its recovery, patched runtime and both approved launcher checks passed on November 17. Native Harel email still needs one-time owner enrollment. D35 native SMS and D36 browser recovery are source-qualified. D37 has signed packages staged for the isolated Installer journey.
- Guiding policy: qualify source and native setup with controlled data while the existing owner email step stays staged. Live verification follows Chrome/password, Harel email, SMS, then Google Authenticator.
- Coherent actions: implement D35 using the fixed Harel SMS adapter, existing Android relay and verified email authority. Preserve the email grant and test fresh SMS delivery after session expiry, pairing changes and cancellation. Include the newly audited filelock patch. Qualify signed delivery from actual130 after source/native checks pass.
- Feasible because: the installed signed browser and local Python/native fixture runners are available. Native identity entry and pairing stay local. The GitHub Actions budget is $0. Local signing storage is available. The disposable macOS test needs the external drive in action26.
- Next objective: verify the exact signed build131 update in an isolated macOS guest after action26, then accept it on the installed Mac. Complete real email when owner action22 is supplied.
- Review by: 2026-12-15

## Processes

| ID | Process | When | Runner | How (where the steps live) | Done when | Last run | Health |
|---|---|---|---|---|---|---|---|
| P1 | Build the next ordered sign-in flow | on a buildable connector gap or native owner enrollment | session | READINESS.md; qa/ordered-verification-2026-11-04/one-time-flow-verification.md | fresh sign-in reuses saved setup; real private result or a reproduced technical defect is recorded | 2026-12-14 | building |
| P2 | Review and fix isolated setup safety before release | on source candidate | agent | readiness/harel-final-review.md; READINESS.md | concrete findings fixed and exact release inputs identified | 2026-12-14 | ok |
| P3 | Run and read local qualification | on source change | session | shared local CI wrapper; READINESS.md | exact-source local reports inspected; failures fixed; full check passes with the fixture browser before merge; no GitHub Actions | 2026-12-14 | building |
| P4 | Deliver and accept the installed candidate | on changed qualified installation or service outage | session | qa/ordered-verification-2026-11-04/installed128-acceptance.md; qa/ordered-verification-2026-11-04/socket-recovery-2026-11-16.md | matching signed update, later kernel boot, preserved identities, native UI and both approved agent reads pass | 2026-12-14 | owner |
| P5 | Review workflow and remove recurring friction | weekly sun | session | /Users/nirfeinstein/.agents/skills/learn/SKILL.md | ledger/workspace refreshed and one evidence-backed process kept or improved | 2026-12-14 | ok |

## Lanes

| Lane | Covers (tracks, processes) | Runner | Owns (files) | WIP | Waits on |
|---|---|---|---|---|---|
| Ordered email then SMS | F3/F9/F4/D35/P1 | session | account_access/, macos/AccountAccess.swift, provider tests, qa/ordered-verification-2026-11-04/ | 1 | live email needs owner action22 |
| Deferred authenticator and publication | F5/F10/F12 | session | release evidence and native enrollment review | 1 | verified Harel email then SMS; owner approvals |
| Installed service reliability | product, P4 | session | browser health recovery, build131 security inputs and installed acceptance (D36/D37) | 1 | action26 |

Coordinator owns ledgers/git. The original build128 installation follow-up was deleted. Historical130 recovery is retained; current browser recovery and matching delivery are D36/D37. Native Harel enrollment remains owner-only. No personal-enrollment monitor is scheduled. The signed build131 packages are ready for isolated Installer acceptance after action26. Existing PR3 stays draft with current evidence until full qualification; preserve its base branch and do not create a duplicate PR. Preserve the existing approved Chrome/mailbox setup and private challenges. Root fault injection, fresh128/multi-OS public delivery and physical-phone acceptance remain explicitly unqualified.

## Changes (last 10)

- 2026-12-14 - P1/P5 - Build controlled SMS and offline recovery while owner email remains staged; never treat a reachable service or cached flag as a completed provider sign-in. Source, native and installed acceptance stay separate - evidence: qa/harel-sms-2026-12-14/acceptance.md - read on2026-12-15.

- 2026-11-16 - P4/P5 - Reopen installed acceptance on a real outage; use exact job/log/parent read-back and distinguish discovery from actual operation completion - evidence: socket-recovery-2026-11-16.md - read on 2026-11-18.
- 2026-11-06 - Strategy review - Keep the ordered policy: real native Harel enrollment is still absent; existing retry restores the app while the service is healthy. Preserve the unchanged qualified runtime and leave action22 local; no personal polling or repeated build - evidence: installed128-acceptance.md - read on2026-11-07.
- 2026-11-05 - P1 - Verify reuse after expiring site sessions and reopening fixture state in a separate worker PID; saved-session reads alone do not prove automatic sign-in - evidence: D30 regression and final31 changed-file cases - read on2026-11-06.
- 2026-11-05 - P4 - Close the installation process from actual scoped completion, later kernel boot, exact public bytes, lstat identities and real agent results; remove its finished monitor - evidence: installed128-acceptance.md and independent read-only review - read on2026-11-06.
- 2026-11-04 - P2 - Separate release preparation from the product writer - read on2026-11-05: kept; independent source/installed reviews completed without shared-file writes.
- 2026-11-04 - P3 - Read kernel boot and completed CI before diagnosing a lost runner; use detached ordinary execution - read on2026-11-05: kept; actual reboot and final local-ci success were independently read back.

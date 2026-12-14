# One-time setup qualification - 14 December 2026

Requirement: install, import passwords once, connect email/SMS/Google Authenticator once, then let both agents perform approved supported sign-ins without repeating enrollment.

## Current results

- Installed software: build130 still reports130. Strict owner-app and broker signatures pass. A copy containing only its public software matches the complete qualified130 package manifest. Vault, home, control, run and installed owner metadata were excluded from the copy.
- New Harel SMS backend:28 controlled cases pass, including complete email setup, SMS qualification, expired-session automatic recovery using the same pairing, status-only publication, revocation, cancellation, restart and abrupt-exit recovery. Independent backend review found no remaining blocker.
- The ordered one-import, reusable Gmail/native SMS/Google Messages, password import and authenticator setup selection passed111 controlled cases. It includes expired sessions in a separate worker process; it uses synthetic factors, not the owner’s phone or authenticator.
- Existing Harel protocol/email-pattern cases:161 pass. Existing email enrollment:35 pass. The combined229-case run has227 passes and two five-second email fixture timeouts. Those two cases pass on recheck alongside route/release tests:15 passes. No deadline or assertion was weakened.
- Trusted SMS routing and existing web UI:4 cases pass, including375px/1200px layouts, native Unix cancellation and legacy HTTP refusal. Stricter malformed-body assertions pass in the15-case recheck.
- Native candidate: source compiles and all66 controlled screen groups pass. The first run exposed a fixture that started SMS before the preceding Accounts refresh finished; waiting for that navigation fixes the fixture. Pairing/start serialization, stale replies, preserved email and refreshed visible SMS account confirmation pass. [Raw native result](native-ui.log). All87 native gateway checks pass with ad-hoc fixture peers; publisher-signed installed peers remain D37. [Gateway result](native-gateway.log).
- Controlled SMS screens at880px and desktop render without clipping. Screenshots are [narrow](native-sms-880.png) and [desktop](native-sms-desktop.png). A fresh-context independent Codex fallback judged both screens ship; Claude authentication was expired and the headless Codex wrapper returned no verdict. [UI verdict](quality/native-sms-880.png-a9e953-20261214-151533.json). This screen verdict does not qualify the whole product or installed behavior.
- Release131 starts from the exact130 image and adds the vendor-fixed filelock4.3.0 wheel. The initial audit found30 filelock advisories; the updated locked environment audit reports no known vulnerabilities (the local project itself is not a published PyPI package). Only filelock changes dependency version. [Vendor advisory](https://github.com/tox-dev/filelock/security/advisories/GHSA-gqj6-5294-r46r). The first universal owner/broker build attempts failed when the Mac exhausted disk space. The complete source suite was stopped at680 passes, one skip and disk-I/O failures. After removing only old unused compiler-cache files and stopping concurrent builds,77 affected cases pass, including every failed SQLite case. Full source verification and sequential compilation must be retried; no failed build is qualified or installable.

The paired-source lifecycle uses the existing single active Android companion pairing, not a second invisible phone connection. The native message warns about replacement. Backend preservation is covered by `tests/test_harel_sms_setup.py::test_automatic_sms_test_publishes_only_status_then_recovers_with_same_pairing`; native completion separately asserts the existing email account remains.

## Installed issue under repair

The approved public inventory request returned `service_unavailable`; its only retry returned `account_busy`. A later installed `doctor` read returned reachable service, running background recovery, four standing accounts and browser runtime `UNAVAILABLE`. The broker has one launch and a stable PID. This does not prove a completed provider operation.

The source probes the offline browser once during worker startup, so a transient failure stays visible indefinitely. D36 adds a bounded offline retry and shutdown cleanup;116 controlled compatibility tests and13 final browser-health tests pass, with independent review clean. This fix is not installed. Do not send more sign-in requests or remove locks to manufacture acceptance.

A check-before-prepare regression also verifies a positive, stable terminal revision across restart; delayed prepare/start cannot issue a sign-in.

## Storage handoff

After the77-case recovery pass, the complete verification retry again exhausted disk space with no concurrent compilation. It ended at340 passes, one skip,109 errors and one failure; the errors are SQLite disk-I/O failures. The runner recorded committed/pushed PASS and tests FAIL. This is not a green complete CI result.

System Settings > General > Storage is open for owner25. The native panel shows roughly1.7GB including reclaimable capacity, while actual filesystem free space repeatedly fell below250MiB. About289MB of old unused compiler modules was removed. The keep list protects the large workspace folders. No test/build is still running; require at least8GiB actual free space before the next broad run.

## Pull request read-back

The follow-up check found about3.1GiB actual free space, below the8GiB minimum; no test/build was restarted. Existing [PR3](https://github.com/fainir/account-access/pull/3) targeted `codex/full-image-update`, so that base was preserved. It is now draft, and a separate API read-back matches the complete [prepared description](pr-description.md). Historical126 results no longer stand as current release acceptance in its body.

The description passed an independent same-tool fallback [quality review](quality/pr-description.md-b90f99-20261214-154449.json). The GitHub connector lacks workflow configuration listing, so a read-only CLI query supplied the current [workflow states](workflow-states.tsv):31 repository-managed workflows disabled manually, two generated security workflows active. No workflow was dispatched, rerun or enabled.

## Final blocking check

The third consecutive goal turn found112,652KiB (about110MiB) actual free space. No owned QA/build process remains live. System Settings > General > Storage was reopened and raised; its roughly1.6GB displayed available includes reclaimable capacity. Owner25 remains the exact storage action. No further test/build was attempted below the recorded minimum.

## Still unverified

The new source is not installed. Real Harel email enrollment/action22 is unchanged; SMS follows it. Actual carrier SMS and the existing Google Authenticator transfer/login remain owner/device acceptance. A public example or synthetic factor is not private MFA proof. The paused Lemon Squeezy and Namecheap challenges are preserved.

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

133 release and launcher tests passed. Independent review confirmed the predecessor identity, target manifests, update plan and wheel. Local CI collected its tests before the last changes. It logged 5,801 passes, six skips and three timeouts. The same three Bitwarden, saved-session and mailbox tests passed individually and together on retry without a code change.

The update covers 20 program files in 12 operations. The direct native check passed eight refusal cases, nine recovery checks and two projection checks. The shared installer passed 54 source, 49 recovery and 88 transaction assertions. The runtime passed all 72 checks and refused execution outside Installer. The builder matched the native reports to the updater source and all 78 packaged Python files to the reviewed program. The Mac still runs build 137. Apple submission, installation, carrier SMS and private authenticator use have separate acceptance checks.

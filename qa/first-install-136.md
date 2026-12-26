# First installation of Account Access 0.8.0 build 136

## Scope

On December 17 the [existing installation](release-136.md#installed-build-136) had already been updated and restarted. These checks use the separate first-install package for Apple silicon. They do not install over the working system or replace an owner account. Public release still requires a clean system installation and repair through Apple Installer.

## Packaged sign-in

The [review command](../scripts/review_first_installer.py) checked the existing unsigned package from [the build record](release-136.md#first-installation-on-a-new-mac). macOS Installer selected one component. Full expansion produced 27,575 entries. The preinstall and postinstall scripts matched the release source. The verifier matched its copy in the payload. The distribution checks, four Developer ID signatures and all 27,562 public entries matched the signed build.

The extracted runtime started its signed browser and ran the [four-account journey](../tests/test_verification_journey.py) directly, with a restart and through both agent commands. The test used a synthetic Chrome export and controlled password, email, SMS and TOTP sign-ins. It cleared provider sessions before reuse. Codex started one task, Claude Code completed it, and retrying returned the same result. The complete package inventory was unchanged afterward. This does not test the delivery of personal codes or bypass a passkey prompt.

The retained Bitwarden 2026.10.0 source archive is 219,117,936 bytes. The [source validator](../macos/bitwarden_runtime.py) checked all 867 materials. The source metadata and notices matched both runtime directories. Keep the corresponding source with the package at distribution.

## Installation and repair

The packaged Python interpreter ran [ImageRecovery](../account_access/install_image.py) from the matching signed image as the ordinary Mac user. The [recovery test pattern](../tests/test_install_image.py) used empty temporary Library, Applications and journal directories. The run stopped immediately after publishing the support directory. On retry it kept the original directory identity, verified 25,229 files, 2,312 directories and 21 links, and completed the installation record.

After adding a synthetic vault file, a second repair recognized the completed installation and verified the same content. All 27,562 public entries kept their original identities, modes, sizes and link targets. The synthetic file kept its inode, mode and contents. The temporary copy was removed. This tests the packaged file operations. It does not exercise a root install, account provisioning, launchd registration or a private vault on a new Mac.

The separate installer, repair, native verifier and first-run tests passed 446 cases. One case in `test_install_manifest.py` skipped because this filesystem prevents a case collision. Both [first-run scenarios](../tests/test_signin_first_run.py) performed eight synthetic logins after setup, then verified that a revoked permission prevented another login. On the installed Mac both launchers reported one eligible live website, a ready browser, running recovery with zero consecutive failures and unchanged grants. No personal challenge was retried.

## Publisher review

The first installer and the update from build 130 require separate decisions. The [publisher dialog](../scripts/PublisherReview.swift) defaults to Cancel. The tool checks the release revision, signer, entire expanded image and submission digest. Existing outputs prevent a second signing attempt. If signing was interrupted before preparation, use `python -m scripts.review_first_installer --verify-signed` for a read-only comparison. For an existing Apple job, use the [notarization tool](../macos/notarize.py) with the same `fresh-notary-136` directory. A missing local report never authorizes a second upload.

The Swift dialog type-checked and all 202 targeted publisher and notarization checks passed. Independent review found a recovery problem for an interrupted signing run. The separate read-only check resolved it and passed re-review. The first run of a new test replaced the expansion function it needed to exercise. Separating the input fixture from the signing mock restored the real check and its rejection assertions.

## Signed first installer

The owner approved the separate first installer on December 17. The signed package is 289,609,728 bytes. The publisher matched the expected Developer ID Installer certificate and trusted timestamp. All expanded files, scripts, directory modes and link targets matched the checked package. The [review tool](../scripts/review_first_installer.py) submitted the matching bytes once. The prior 130 to 136 updater and its approval were left untouched.

Apple returned **Accepted** for the submitted archive. The job ID, archive hash, status and successful result in the Apple log matched the request. The ticket was stapled to a copy. The original output and the local delivery copy both passed `stapler validate`, Gatekeeper installation assessment with caches disabled, the exact publisher check and Apple trust in `pkgutil`. Installer showed one selected component.

I expanded the final delivery copy again. Installer selected the expected component. The signed native verifier accepted the release manifest and refused malformed input. All 27,575 entries, the package scripts and the four code signatures passed. The packaged browser and all three modes of the four-account journey passed again. The complete inventory matched after sign-in. An independent read-back passed nine checks covering Apple acceptance, both copies, trust, Installer selection and the matching source archive. Nothing was published.

The local folder `dist/agent-signin-release136/first-install-136` contains exactly two files.

| File | Bytes | SHA-256 |
|---|---:|---|
| `Account-Access-0.8.0-build136-Mac-arm64.pkg` | 289,612,211 | `f0d0c7cc4ffe62626ea1c1e82a353bca29e3c07e2153a74b07d1d732570e774d` |
| `account-access-bitwarden-2026.10.0-corresponding-source.tar.gz` | 219,117,936 | `8d31c19571b032bfd557716b4b7c124f6a4624b917eca25cda359944c1fe2753` |

## Verification methods

All 376 targeted checks passed for password import, checked Gmail and IMAP connections, Harel email and SMS, Android relay rules, authenticator transfer and recovery after an interrupted sign-in. They include [one-time enrollment with the agent commands](../tests/test_harel_agent_signin.py), [owner-presence requirements](../tests/test_multifactor.py) and [session expiry after worker exit](../tests/test_signin_restart.py). These cases use controlled data. The three separate local test groups passed 1,024 cases in total with one filesystem skip. They are targeted checks, separate from the [earlier full run](agent-update-2026-12-16.md#local-release-checks).

## Clean target without a VM

On December 17 the [ordinary user test](../scripts/check_clean_install.py) ran against the exact notarized first installer listed above. From the checkout on this Mac, run `.venv/bin/python -E -B -s -u -m scripts.check_clean_install` without arguments. It creates a private, temporary home and an empty target and removes them on exit. It refuses a root user or another package.

The publisher and ticket checks passed. Installer selected the expected component. The signed native verifier accepted the manifest. The recovery code matched the packaged code byte for byte. Native and Python checks verified all 27,562 public entries before and after the exercise.

One synthetic Chrome import and one setup covered password, email, SMS and a Google Authenticator transfer. The [restart test](../tests/test_signin_restart.py) completed **eight synthetic sign-ins** across two worker restarts with Codex and Claude Code. With four requests queued and the worker stopped, the installer repaired the same image and kept the test vault. The original requests completed. Revoking access prevented another login.

An independent review identified a possible dependency on the existing Mac runtime. This test runs both copied sign-in entry points directly with the new Python and checks that the generated service launchers also select it. The outer shell shortcut is covered separately on the [installed Mac](release-136.md#agent-access-after-restart). The first repair check caught unexpected Python cache files in the writable copy. Keeping runtime directories read-only through polling and worker restarts reproduced the ordinary user's access on the installed Mac. No package files, validation rules or real permissions changed.

The [safety tests](../tests/test_clean_install.py) and related installer, Harel and authenticator tests passed **421 cases**. The native gateway passed **87 checks**, including seven for Harel. The local workflow checks passed. These results are separate from the earlier targeted runs above.

The Mac still has its original upgraded installation. Its signatures and public files matched build 136 after restart. The expected broker was running. The installed launcher reported a ready browser and running recovery. The [package](../macos/system_package.py) requires the boot volume. Installer's selection check makes no changes. A fresh system service registration and repair through macOS Installer remain untested.

### Live verification

The installed launchers showed no authorized Harel email or SMS route. The mailbox was previously checked. The signed app was opened for initial Harel identity and permission review. The original Lemon Squeezy task still needed the owner, with no completed steps and automatic recovery unavailable. No repeat sign-in was submitted. Real email delivery, carrier SMS and Google Authenticator sign-in remain unverified.

## After initial setup

On December 17 the user clarified that setup should be their only routine task. The Harel request came from the test plan. The installed agents do not require it for Betterloop. The project no longer asks the user to connect a new private account to fill a test gap.

Both installed agents listed one usable live site, Betterloop. Codex submitted one status request. Claude Code followed that same task to `COMPLETED` with `authenticated_during_task=true`. No import, grant, manual verification or additional login request took place. This confirmed an existing session. It does not prove a fresh MFA login.

All 101 targeted tests passed. After one setup the [two agent commands](../tests/test_site_signin.py) completed eight fresh sign-ins with expired synthetic sessions across password, email, SMS and authenticator accounts. The [restart test](../tests/test_signin_restart.py) verified that grants stayed unchanged and revocation prevented further access. [Harel tests](../tests/test_harel_agent_signin.py) reused the original checked mailbox or paired relay after a simulated expiry. These cases used controlled accounts. Personal email, SMS and authenticator sign-ins remain unverified.

### Authenticator transfer with a pending request

The [transfer test](../tests/test_signin_authenticator_transfer.py) used the signed build 136 runtime and bundled browser with a temporary home and the local Lemon Squeezy fixture. One Chrome import granted only status. The first agent request paused before sending a password. After the worker stopped, the owner service reviewed a synthetic Google Authenticator export, applied one mapping and verified the site.

The reviewer pointed out that the owner service can finish the task during verification. The final test held the job lock during setup and checked that the original task was still queued with no results. A replacement worker then completed that exact task for Claude Code. Expiring the test session caused one new automatic password and authenticator login. The status grant and authenticator generation stayed the same. An unrelated challenge stayed paused and revocation prevented another login.

Seven installed-runtime cases passed for this journey, Harel email and SMS, the four-account journey and worker restarts. The strengthened transfer test passed again on its own with all Account Access and Playwright modules loaded from the installation. Provider responses, transfers, mailbox and phone messages were controlled. The owner's vault, actual phone and real MFA were not used.

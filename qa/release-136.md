# Build 136 release check on December 17

## Installed build 136

On December 17 the matching 130 to 136 postinstall reached `complete` at 13:19:45 local time. It reported `UPDATED_GUI_UNVERIFIED`. The same macOS Installer process reported success one second later. The next kernel boot began at 13:20:36. No second installation was started.

The [installed check](../scripts/check_signin_upgrade.py) ran with the saved preflight values. The new boot session, support directory and application link passed. All 27,562 public entries matched the notarized target including the alias. The app and broker passed strict signature checks. Independent review confirmed both identities and one broker launch with zero exits. The signed app opened from its protected path.

### Agent access after restart

Both launchers initially returned a retryable service error. The same broker brought up its worker without a manual restart. Both agents reported a ready browser, background recovery running and zero consecutive failures by 13:27:56, about seven minutes after boot. This is an upper bound on first readiness. Agent requests during startup can return a retryable error. Failure injection was limited to controlled tests.

Codex started one live Betterloop status task. Claude Code resumed the exact task and confirmed authentication in 24.8 seconds overall. This verifies reuse of the saved session. No logout, new password import or new grant was needed. After the protected app opened, both launchers again reported service version 0.8.0 and the same four permissions. The original Lemon Squeezy task retained its challenge. Namecheap stayed paused, the public example still needs review, and no Harel grant was present. Personal email, carrier SMS and authenticator checks remain open.

After restart 194 targeted tests passed. They covered interrupted sign-ins, browser recovery, approved site sessions, agent commands, installer trust, the 136 release and the before and after checks. This suite overlaps the preflight tests. The temporary installation monitor was removed.

## Before the update

Before installation the protected app reported build 130. The approved installation manifest matched its pinned SHA-256. I compared only the public entries it names. All 25,174 file hashes, sizes and modes matched, as did 2,297 directories, 20 symlink targets and the Applications alias. The app and broker passed strict code signature verification. A second reviewer checked all 22 app and broker entries independently. No account files were inspected.

## Sign-in

Both installed agents reported one eligible live website. The service reported a ready browser, running background recovery and zero consecutive failures. Codex queued one Betterloop status request. Claude Code followed the same ID to completion and confirmed authentication during the task. This verifies access to the existing session. No forced logout or second login was attempted.

The installed launcher returned the original Lemon Squeezy task and challenge unchanged with no completed steps. Namecheap stayed paused. There was no Harel permission. No login code was sent or accessed. The [controlled tests](on-request-2026-12-16.md#release-recheck) do not establish personal email, carrier SMS or authenticator acceptance.

## Delivery

[Apple’s distribution guidance](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) puts app signing before the installer and notarization. The [publisher tool](../scripts/build_signin_update_image.py) uses the 130 baseline and sealed 131 dependencies for 136. Independent review confirmed there is no dependency on an installed 132. Installing that intermediate build would change the required predecessor.

## Signed build 136

The publisher approved the [tested 136 app](on-request-2026-12-16.md#build-136-publisher-checks) and helper locally on December 17. Both Developer ID signatures passed the team check across all architectures. Both executables carried trusted timestamps. The 27,561 entries in the signed target matched its manifest. The audit covered 49 native files and 34 wheels.

The updater used to look for the packaged sign-in script at its destination path in Git. The project includes it from `integrations/account-signin/scripts/signin.py`. The [installer](../scripts/build_direct_runtime_upgrade_candidate.py) now checks that one mapping against the pinned build configuration. All 77 packaged Python digests matched. Earlier releases keep their original source checks.

The direct native check passed for 163 changes in 20 units, 24 journal operations and eight refusal checks. The shared probe passed six guarded entry checks. All 72 compatibility checks passed. The three reports agreed on all 29 native inputs. [Regression tests](../tests/test_saved_signin_installer.py) cover changed sources, different approvals, cancellation and publisher settings.

All 20 changes were applied to a private copy using the public files selected for the update. The resulting 136 tree matched the complete signed manifest. Its packaged browser, four controlled sign-in methods, restart and both launchers passed. The full manifest still matched after testing. Reversing the changes restored the entire 130 manifest and signature with the same support directory and application alias. This test used no Installer privileges or real accounts.

Independent review identified an option to supply different signing identities or a different notary profile. Build 136 now requires the reviewed identities, local compilation and the selected Apple profile. It checks the installer certificate and expanded resources before submission. The reviewer confirmed the change and earlier release compatibility.

Before packaging, 366 cases passed. An older inert package had no selectable volume on this Mac and was skipped.

## Notarized installer

The Mac restarted at 08:53 on December 17. The earlier job had stopped before installer signing. The installed 130 baseline still matched every public file. The signed 136 image and all three native checks were reused. The publisher approved the installer in the restored dialog. Apple returned **Accepted** for the only submission.

The final local update is `dist/agent-signin-release136/Account-Access-0.8.0-build-136-update-from-130.pkg`. It is 6,677,765 bytes. Its SHA-256 is `ac2cf95ab2bca5d8a79033c421f69563e8479a7fac7c74bc3a16c89886403ddd`. It requires build 130. Use only the matching signed update in the [same Mac procedure](#same-mac-update).

The original job stopped at `signed_package_trust_missing` because the first signature report omitted the notary line. The package remained intact. Following [Apple’s ticket guidance](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) and [Gatekeeper check](https://developer.apple.com/videos/play/wwdc2019/703/?time=957), the new check validates the attached ticket and runs an uncached installation assessment before reading the signature. It rereads a missing line once. An explicit rejection, changed bytes or wrong signer stops the check.

Both the original signed package and the saved copy passed ticket validation, the expected Developer ID Installer certificate, Apple notary trust and Gatekeeper with both caches disabled. Installer parsed one selected choice for each file. The only postinstall script has a 1,800-second timeout and requests a restart. No installation ran. The original failure log is retained. The recovery completed without a second signature or submission.

Independent inspection matched the final archive to all 255 staged entries, including all eight top-level resources. The package contains all 244 expected support entries. The updater, app and helper signatures passed. All 29 native inputs matched the [packaging revision](https://github.com/fainir/account-access/commit/0ea8b520c17b9ccd1dd3c2a94f97ed912ae9f150). The local suite passed 593 release and sign-in cases. After the packaging fix, 107 focused cases passed, including [trust checks](../tests/test_installer_trust.py). The two suites overlap. The earlier signed 132 update also passed the new checks.

## Upgrade rehearsal and limits

The actual notarized package was expanded and compared with the pre-submission files. Its plan applied all 20 units to a private copy of the public 130 image. All 163 changes matched. The complete signed 136 image passed before and after exercising the packaged browser, password, email, SMS and authenticator sign-ins, service restart and both launchers with synthetic accounts. Reversing the update restored the complete 130 manifest, signatures and original directory and alias identities.

On 130 before the update, both installed agents reported a ready browser and running recovery with zero failures. One live Betterloop status task completed across the two agents. This confirmed session access only. The existing Lemon Squeezy task still needed its original challenge. Namecheap remained paused. There was no Harel grant. The Android companion signature still matched the [tested APK](gates/android-publisher-acceptance-2026-10-31.md). No real mailbox, carrier or authenticator challenge was attempted.

## Same Mac update

The owner chose to use the existing Mac. For this upgrade the test uses an APFS clone of the approved public program and synthetic accounts. The signed installer runs with native approval. Fault injection, service removal and clean-install tests stay off the working installation. No separate OS, external disk or GitHub Actions are needed for this path.

A repeat check confirmed the signed and stapled file, Gatekeeper assessment, Installer choice, all 255 expanded entries, 77 application sources and 29 native inputs. All 20 units applied on the private clone. The packaged browser and both agents passed password, email, SMS and authenticator tests across a service restart. Rollback restored the exact public 130 image, signatures, support directory identity and app link. No live account data was copied.

An independent check found that the owner app was running. After a normal quit the process was gone and the protected broker remained active. The installed volume had 6,891,085,824 available bytes at preflight. The native update preparation reserve for these changes is 11,226,711 bytes. Installer checks the protected binding and remaining space itself. The [completed installation](#installed-build-136) was checked separately.

## Installed image check

The [read-only check](../scripts/check_signin_upgrade.py) takes the notarized package and checks its ticket, publisher, Gatekeeper result and pinned plan. It uses the corresponding manifest to check the installed app, public program files, modes, alias and broker. It only reads the program paths approved by the manifest. It checks for the expected broker path and a stable running process three times.

Before updating build 130, the baseline passed and the check for an installed 136 correctly failed. On the private 136 copy, the file check matched every entry in the target manifest. The [tests](../tests/test_signin_upgrade_check.py) reject replaced roots, an unchanged boot session, a different service, modified files and a link changed during inspection.

On this Mac the ordinary-user baseline command `python -m scripts.check_signin_upgrade "$PKG"` checks the exact notarized update above. Its three arguments for the later check are in the private, ignored `dist/agent-signin-release136/install-baseline` file. Confirm the matching postinstall reached completion before the new boot. Pass those three values as data to the same command with `--after`. Verify browser recovery, both launchers and original grants. Never reapply an update based on a timeout or on the Installer progress bar.

The expanded set of installer and recovery checks on the pushed revision passed 559 cases. One macOS volume check skipped for an inert test package. The actual 136 package parsed successfully. GitHub's 31 default-branch alerts concerned filelock and OpenTelemetry API. Both the release lock and packaged runtime contain filelock 4.3.0 and OpenTelemetry API 1.45.2. A fresh dependency audit found no known issues among the 34 third-party packages in 136 or the 66 in the local development environment. Both audits skipped the local Account Access project itself.

The user journey suite passed all 568 cases in 460 seconds on the same revision. It covered first setup, Chrome-format imports, agent restarts, saved sign-ins, mailbox reuse, Harel email and SMS, authenticator import, Lemon Squeezy and browser recovery with synthetic data. These runs overlap the earlier checks. Live personal verification remains open.

## First installation on a new Mac

On the [pushed revision](https://github.com/fainir/account-access/commit/74329c302e34fc0eae562fe9b86526a61c5b21be), I used the existing signed 136 image and the preassembled mode of [the Mac packager](../macos/system_package.py). The resulting `fresh-check-136/Account-Access-arm64-unsigned.pkg` under `dist/agent-signin-release136` is for local QA only. It is 289,596,577 bytes. The outer package is **unsigned**, with no Apple submission, installation or publication. Never use it to update an existing Mac.

Installer recognized one selected component. Full expansion confirmed the original preinstall and postinstall scripts, the exact verifier, arm64, macOS 14 or later, the local system volume and the 2,079,383,552 byte space check. The app, broker, bootstrap and verifier passed their Developer ID checks. The complete public image matched the target manifest of the notarized update, including 25,229 files, 2,312 directories and 21 links. Independent review confirmed the package identity, unsigned status, current target and unchanged signed updater. 216 fresh and repair packaging tests passed. The [later signed first installer](first-install-136.md#signed-first-installer) passed Apple notarization. System installation and repair on a clean Mac remain open under F10.

The retained public 130 test image at `dist/harel-sms-release131/base-image` also matched the notarized updater's base manifest and both signatures. The directory name refers to the later update that retained this baseline. Only the public files were checked. D37 requires the installed predecessor and a working service.

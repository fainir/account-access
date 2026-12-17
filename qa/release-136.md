# Build 136 release check on December 17

## Installed Mac

The protected app reports build 130. The approved installation manifest matched its pinned SHA-256. I compared only the public entries it names. All 25,174 file hashes, sizes and modes matched, as did 2,297 directories, 20 symlink targets and the Applications alias. The app and broker passed strict code signature verification. A second reviewer checked all 22 app and broker entries independently. No account files were inspected.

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

The targeted suite passed 366 cases. One older inert test package had no selectable volume on this Mac and was skipped. There was no separate macOS test system available. The Mac reported 6.7 GiB free and no external disk. The final installer needs its own publisher decision and isolated installation and restart test before use here.

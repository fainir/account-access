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

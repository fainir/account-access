# Account Access 0.8.0 for a new Mac

December 20, 2026. Private Apple silicon installer for macOS 14 or later. The [signed 136 to 137 update](phone-recovery-137.md#installed-build-137) is already installed on this Mac. The first installer has its own Apple review. Never run it on the existing installation.

## Package

Cleanup of the previous worktree removed the [136 first installer](first-install-136.md#signed-first-installer). The [packager](../macos/system_package.py) at revision `f77c3a6` accepted only the qualified 137 manifest for this new package. It reused all 25,229 files, 2,312 directories and 21 links from the signed program. No application rebuild, runtime transformation or account files were involved.

The 289,602,624 byte unsigned package matched the [pinned review input](../scripts/review_first_installer.py). The build checked publisher signatures across 49 native files, 11 executables, one app and 34 wheels. The offline reviewer expanded all 27,575 entries. macOS Installer selected one component. Native manifest verification succeeded. The package checks for 2,079,391,744 bytes of available space.

The release folder outside the worktree retains a byte-identical private review copy under `release-137/agent-signin-release137/fresh-check-137`. The [corresponding source tool](../macos/bitwarden_sources.py) recreated the 219,117,936 byte source archive under `release-137/first-install-sources`. It matched the previously verified release digest. The independent source reader verified all 867 materials and the notices.

## Checks

The first negative test rejected a changed manifest in the underlying image reader. The packager now identifies the changed input before that reader runs. All 213 focused packaging, repair, publisher and recovery tests passed. One inert installer fixture skipped because macOS returned no volume candidates. The actual package passed selection. Swift type checking, Python lint and an independent review passed.

## Empty target

The [disposable exercise](../scripts/check_clean_install.py) ran with `--candidate-137` as an ordinary Mac user from 21:26 to 21:31. It expanded the pinned first installer, verified the copied verifier against the signed image, and started only the new copy with a private test home. Native and Python checks verified the entire public image before and after repair.

One synthetic Chrome import, email and SMS setup and a separate authenticator transfer supported eight sign-ins. The [two agents](../tests/test_signin_restart.py) kept the same task IDs through two worker restarts. The second group of four requests survived a repair while queued. Provider counters confirmed a fresh sign-in after expiration. Revocation prevented another login.

This exercised the packaged program in an empty folder on this Mac. It did not register a system service, alter the installed app, consume personal verification codes or use a VM.

## Publisher

The [native review](../scripts/PublisherReview.swift) for build 137 is separate from the app, the updater and the 136 first installer. The [tests](../tests/test_first_install_137.py) reject their approvals, a changed file and a second submission. The offline command is `.venv/bin/python -E -B -s -m scripts.review_first_installer --build 137`.

After publisher approval, use the existing `fresh-notary-137` state to check and finalize the same submission. Verify the final package with `.venv/bin/python -E -B -s -u -m scripts.check_clean_install --notarized-137`. Keep the signed delivery and its corresponding source together outside the checkout. Actual clean-system registration, repair and public release remain separate from the disposable exercise.

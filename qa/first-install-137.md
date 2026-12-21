# Account Access 0.8.0 for a new Mac

December 21, 2026. Apple accepted the private first installer for Apple silicon and macOS 14 or later. The [136 to 137 update](phone-recovery-137.md#installed-build-137) is already installed on this Mac. Keep it in place.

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

The publisher approved the 137 first installer. Apple returned **Accepted** with status code zero for the existing 289,615,775-byte signed upload. The upload receipt, job ID, filename and SHA-256 in the Apple log matched. One ticket was attached to a copy. No repeat signing or submission was needed.

## Notarized delivery

The 289,618,258-byte package and matching 219,117,936-byte source archive are together in `release-137/first-install-137` outside the disposable checkout. The delivery passed the Developer ID Installer check, ticket validation, uncached Gatekeeper assessment and one-component Installer selection. An independent check confirmed the Apple job, signature, delivery bytes and corresponding source. The source reader verified 867 materials and the notices.

| Private file | SHA-256 |
|---|---|
| `Account-Access-0.8.0-build137-Mac-arm64.pkg` | `1e108006a52deaece002f1eecc4ce1658dba7d607fe520f18f7b5cb7347a92f8` |
| `account-access-bitwarden-2026.10.0-corresponding-source.tar.gz` | `8d31c19571b032bfd557716b4b7c124f6a4624b917eca25cda359944c1fe2753` |

The local run passed 325 installer and notarization tests. One inert Installer fixture skipped because macOS returned no volumes for it. The actual package passed selection. Lint and local CI input checks passed. No public download was changed.

## Signed package exercise

On December 21, the `--notarized-137` check compared the complete expanded package to the reviewed input, including its scripts, links, modes and manifest. The first attempt stopped during repair at `install_image.py:653`. The immediate names in the temporary extracted program folder no longer matched the manifest. The check stopped before inspecting the repair target. It did not identify the changed name or its cause.

A second run used the same stapled bytes and unchanged [exercise](../scripts/check_clean_install.py) in a new private folder. A read-only observer counted the public filenames. From completed extraction through repair, all 11 top-level entries matched. The final public image check passed. One synthetic Chrome import and one setup supported eight sign-ins through both clients, including email, SMS and authenticator verification. The four queued requests kept their IDs through repair. Two worker restarts and revocation passed. The first mismatch did not recur. Keep the strict check in place for clean-system testing.

On the existing Mac after restart, both installed clients reached `READY`. Their read-only discovery agreed on Betterloop. No live MFA or additional personal account was used. A real clean-system Installer transaction and public download remain outside this exercise.

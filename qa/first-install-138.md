# Account Access 0.8.0 build 138 for a new Mac

December 22, 2026. The Mac runs [build 138](automatic-setup-138.md#installed-build-138), and the signed installer for new Macs is now the same build. The previous one was [build 137](first-install-137.md).

## Package

The [packager](../macos/system_package.py) at `2fc9b51` accepted only the signed 138 program image that the update installed here. It reused 25,230 files, 2,312 directories and 21 links without rebuilding the app. The build checked publisher signatures across 49 native files, 11 executables, one app and 34 wheels.

| Unsigned package | Value |
|---|---|
| Path | `dist/agent-signin-release138/fresh-check-138/Account-Access-arm64-unsigned.pkg` |
| SHA-256 | `5969d8017d66180462fad81f69e4b6e1302d5ad88f4784b02ffbb1386df18ca6` |
| Program manifest | `8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194` |

The [offline review](../scripts/review_first_installer.py) expanded the package and matched all 27,576 entries. 143 focused packaging, approval and delivery tests passed. The [138 tests](../tests/test_first_install_138.py) refuse earlier approvals, a changed file and a second submission.

The first two builds stopped because the disk filled. The packager now makes its private copy with [`copyfile` cloning](../macos/system_package.py), which uses no extra space on APFS until a file changes.

## Release files

On December 22 the 137 first installer, the three 138 update packages and the installed app all passed signature, ticket and Gatekeeper checks again. Both agent launchers reported `READY`. Each completed one live Betterloop check with the saved session: `ee5d4e4c9ed8328c33e1bf3b69e5e086` from Claude and `2184f7cfb38fc722c0b5b280529848f8` from Codex. These reused a session, so they do not show a fresh sign-in after expiry.

## Empty-target exercise

The [exercise](../scripts/check_clean_install.py) passed twice on December 22, with `--candidate-138` on the unsigned package (431 seconds) and with `--notarized-138` on the signed one (541 seconds). Each run used a new empty folder and passed the native file checks. It completed one setup, eight synthetic logins, two worker restarts, a repair while tasks were queued and a revocation. System Installer registration, the production vault and live verification codes were not exercised.

## Notarized delivery

The publisher approved the package in the Account Access Publisher window. It was signed at 17:10:12 UTC. Apple accepted submission `eeef351c-c7d8-49c5-a4db-119514789562` with no issues. The stapled package passed the signature, ticket and Gatekeeper checks.

The package and its corresponding source are together in `release-138/first-install-138`, next to the earlier releases outside the checkout. All 21,913 Bitwarden entries are identical in 137 and 138, so the same source archive applies.

| File | SHA-256 |
|---|---|
| `Account-Access-0.8.0-build138-Mac-arm64.pkg` | `15820ef6b621ff28d60906bb9846383ee1104f918e6628b2687aad0e381b4373` |
| `account-access-bitwarden-2026.10.0-corresponding-source.tar.gz` | `8d31c19571b032bfd557716b4b7c124f6a4624b917eca25cda359944c1fe2753` |

Do not sign or submit this package again.

## After the Mac restart

The Mac restarted at 18:38. The sign-in service reported `READY` and one live Betterloop check completed with the saved session, task `f4e248d89d7422631b78bf779a26e50a`. No setup was repeated.

## Local CI

The first full run on `0484cc0` was stopped at 469 MB of free disk. Two owner-review tests in `tests/test_multifactor.py` failed in that run and passed in the next one. The next one, on `ea7404d`, completed all three test parts: 5,853 tests passed, 6 were skipped and 4 failed. Three causes were found, none in the installed app:

- The four tests in [test_standard_site_journey.py](../tests/test_standard_site_journey.py) move `HOME` to a temporary folder, so Playwright could not find its browser when the file ran without the rest of the suite. The fixture now keeps the installed browser folder. All four pass.
- The offline build could not find `hatchling` because the local package listing had been cleared. One online build restored it. The offline build and the wheel check pass again.
- macOS ended the native screen checks because the phone pairing screen started real Bluetooth in a test program that declares no reason for it. The installed app declares one. The [test build](../macos/AccountAccess.swift) now leaves Bluetooth off and all 74 groups pass. The code compiled into the app is unchanged.

The complete run on `44cbbc0` passed all 28 stages in 2,104 seconds: 5,857 tests passed, 6 were skipped and all 74 native screen groups passed. GitHub shows the `local-ci` success for that commit. Real signing, the privileged Installer, physical phones and private verification codes are outside this run.

## Still open

- System registration and repair on a separate clean Mac.

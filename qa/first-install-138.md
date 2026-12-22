# Account Access 0.8.0 build 138 for a new Mac

December 22, 2026. The Mac runs [build 138](automatic-setup-138.md#installed-build-138), while the signed installer for new Macs was still [build 137](first-install-137.md). This page tracks the matching 138 package.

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

## Local CI

The full run on `0484cc0` did not finish. It was stopped at 469 MB of free disk while swap grew. Lint, the dependency audit and the locked requirements passed. The three test parts had reached 28%, 47% and 68%. Two owner-review tests in `tests/test_multifactor.py` had failed by then. All 41 tests in that file passed when run alone, so the cause is not confirmed. A complete run is still needed.

## Still open

- The [empty-target exercise](../scripts/check_clean_install.py) with `--candidate-138` has not passed yet. One attempt was stopped after four seconds at 178 MB of free disk, before it installed anything. It needs about 1.6 GB while it runs.
- Signing and Apple submission need the publisher's own approval. Run `.venv/bin/python -E -B -s -m scripts.review_first_installer --build 138 --sign-and-submit` after the exercise passes.
- System registration on a separate clean Mac.

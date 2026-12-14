# Build 131 qualification

## Signed 130-to-131 update

The Mac had more than 10 GiB free when testing resumed. On build 130, the installed service still answered its health request and reported browser runtime unavailable. The installed app version remained 130 after the package checks.

The build 131 public image uses the exact build 130 predecessor. The signed owner app and native components contain both `arm64` and `x86_64` slices. The installer payload targets Apple silicon. The image audit checked 49 native files and 34 wheels, and the publisher-signed browser executed its sandboxed offline check. The only dependency version change was filelock 4.3.0.

The updater binds all 74 target Python sources and the observed build 130 package identity. The exact plan changes 141 public entries in 20 units. The native direct-plan check, shared installed-source probe, 72 runtime checks, 224 focused Python cases and independent source review passed. The existing build 130 binding and earlier release pins remain required.

The staged package is named `Account-Access-0.8.0-build-131-update-from-130.pkg` under `dist/harel-sms-release131/`. It is 6,615,254 bytes with SHA-256 `44b3f60c714b77d543cf63d3fdd813a5e3388113b788a4704ac7cc5af3041613`. Apple accepted the submission and the stapled ticket validated. Cache-independent Gatekeeper reported `Notarized Developer ID`, and macOS Installer parsed its choices. Independent expansion matched the signed target image and fixed Installer resources. A separate reviewer also checked the published bytes, signatures, ticket, Gatekeeper result and exact Installer choices.

The update awaits an actual Installer journey on a disposable Apple silicon Mac with the exact build 130 predecessor. The existing destructive Installer probe is restricted to an isolated hosted runner. This project has a $0 GitHub Actions budget, and this Mac has no local disposable macOS VM configured. The installed Tart version supports local Apple silicon virtualization and defaults to a 50 GB guest disk, with additional space needed for the image and Installer scratch files. An external APFS disk with 60 GB free would provide practical headroom. [Tart setup](https://tart.run/quick-start/). The owner installation, reboot, saved-data preservation and actual reads via both agents remain open.

The separate fresh-install package is `notary-fresh/Account-Access-arm64-notarized.pkg` under the same release directory. SHA-256 is `63473768745bfd12b8b9e75be7dea665b1d0dbfc75158f886712043afd5b45d0`. Apple accepted it, the stapled ticket and cache-independent Gatekeeper check passed, and Installer parsed its choices. Independent expansion matched all 27,553 public entries, both Installer scripts and the signed verifier. This package is for a clean installation or repair of the same image.

## Local CI

The existing source suite ran with installed headless Chromium. The Google Messages extension test requires full Chromium and passed on recheck with a fresh local test profile using Playwright’s pinned full browser. It loaded the registered extension identity with zero site origins and no cookie permission. The release worktree’s focused suite and native probes were run against the actual build 131 inputs.

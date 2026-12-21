# Android update after one setup

December 21, 2026. The October 0.8.0 app was a private emulator candidate. Its [source revision](gates/android-publisher-acceptance-2026-10-31.md) is available in Git. The owner does not need to locate an old installer.

## Live Mac check

The protected service reported ready. Both installed launchers offered only Betterloop for live sign-in. Codex submitted one status request and Claude Code resumed the same ID. It completed in the live environment with `authenticated_during_task` true. That confirms the saved session during the check. No fresh password use or live second factor was observed. The other private challenges stayed paused.

In a separate temporary home the installed interpreter and app modules passed all four selected checks in 180.86 seconds. [First setup](../tests/test_signin_first_run.py) ran once per permission scenario. Each scenario finished eight fresh sign-ins across both agents using password, email, SMS and authenticator fixtures. Revoking the grant stopped further access. The pending authenticator transfer also survived a worker restart and a mandatory owner-presence challenge remained explicit.

## Phone verification

On a fresh Android 11 emulator at 375 dp, [the local upgrade test](../scripts/android_emulator_update.py) built 0.8.0 from the October source and 0.8.1 from [the new phone source](https://github.com/fainir/account-access/commit/4d2f1fec0df2ad591fac95a1f6293f8d47fc89cc). Each pair of app and test packages used the same disposable development signer. The normal signed Mac 137 runtime and browser used a temporary home and a controlled website.

1. Version 2 stored the test pairing once and completed a sign-in from a synthetic Android notification.
2. Android updated the app to version 3 and reapplied it. The package manager reported the same app UID. Installed package bytes matched the intended file at all three points. The new app opened in a different process and showed **Notifications connected** without another scan.
3. After the site session expired, a fresh agent task finished the second notification sign-in with the phone in the background. The manual fallback then completed a third browser verification using that pairing.

The first exercise passed. A second run stalled on the agent request with the emulator clock behind the Mac. The run did not retain a definitive refusal reason. The test now waits up to five seconds for the emulator clock to reach the moment a synthetic notification was issued. Neither system clock nor the service freshness rules changed. A worker timeout, failure, contradictory output or late success now fails the test.

The final run reused the same four development packages on an empty emulator. Android reported version 0.8.1, code 3. The browser recorded three verifications and the agent completed its task after the upgrade. All 60 guard tests passed. Independent review approved the corrections.

## Signing preparation

The [local signer](../scripts/android_update_publisher.py) can recreate the private October reference using its recorded source and the existing publisher identity. The reference is a newly built comparison file. The tool checks the actual alias against the original public certificate before each signature and requires a clean, unchanged checkout across the [native review](../scripts/PublisherReview.swift). It verifies the signed reference before signing the update. There is no upload, installation, credential export or key creation.

The preparation check passed on this Mac using the public certificate and saved revisions. The review window passed Swift type checking with warnings as errors. [The isolated SDK test](../tests/test_android_update_publisher.py) used an unrelated disposable identity and a simulated approval. All 31 publisher tests passed in 168.99 seconds, including certificate mismatch, cancellation, changed source and a second run against existing output. Independent review approved both the source and certificate checks.

## Signed update

The owner approved **Sign Phone Update** on December 21. The Mac signed both private packages with the original publisher identity. A separate check used Android's `apksigner` and `aapt2` on both files in `release-137/android-phone-3`. The package name, certificate, version, byte count and file digest matched the two release reports.

| File | Version | Bytes | Verified relationship |
|---|---|---|---|
| Reconstructed reference | 0.8.0 (2) | 303,601 | Built from the recorded October source |
| Update | 0.8.1 (3) | 307,697 | Records the verified reference digest and version |

All package entries outside the signature metadata matched the corresponding tested development build after decompression. No new key was created and neither file was published. Keep the signed update for the next release comparison. Do not repeat signing or ask for the October file.

The release verification run passed 279 tests. Two opt-in SDK checks were skipped in that run and passed when enabled separately.

## Signed Android 11 test

On an empty Android 11 emulator, the package manager reported the signed 0.8.0 reference as version code 2. A simulated keyboard timed out and later entered only 294 of 336 characters. Neither attempt saved a pairing. A test helper then entered a complete synthetic pairing in the visible password field in one action. The app confirmed the pairing through **Use pasted pairing**. The helper was removed before the update and no other third-party app remained.

Android accepted the signed 0.8.1 update in place. Installed APK bytes, version code 3 and the absence of debug or test-only flags were checked against the release. The app kept the same Android UID. [Its screen](phone-restart-137/30-signed-081.png) showed **Notifications connected**, the original synthetic sender and the Android Messaging app without a new pairing.

Reapplying the same signed update preserved the pairing and notification access again. With the phone app in the background, a new agent task on the Mac opened a controlled website in the installed browser. The website issued one synthetic login SMS through the emulator modem. The Android Messaging notification reached the signed phone app. The Mac's HTTPS relay accepted it once, the website counted one completed SMS verification and the agent returned its permitted summary. This run used the installed Mac 137 runtime and service code with a temporary test home. No carrier, personal account or manual code entry was involved.

## Physical phone installation

December 21, 2026. After the owner connected the phone, the Mac found one authorized physical Android device over USB. No companion package was present. Android's signing and package tools checked the private update and its reference against the recorded publisher and versions before installation.

The Pixel 10 (API 37) accepted 0.8.1, version code 3. The installed base APK digest matched the signed update and neither debug nor test-only flags were set. Android reported a successful launch of the main activity. A later check confirmed the process was running. The Mac app launched and its protected service returned READY.

The phone reported Bluetooth LE and companion device support. Bluetooth was already on at the Mac and was enabled on the phone for pairing. The phone showed a direct Wi-Fi route to the Mac. This does not establish an application connection. Account Access notification access was off. No Android permission was granted by the installer.

Neither agent has an approved Harel route. The [first Harel email setup](../docs/gmail-authenticator-and-sms.md#harel-with-a-checked-mailbox) precedes the [Harel SMS pairing](../docs/gmail-authenticator-and-sms.md#harel-with-sms). Use the Harel pairing directly to avoid replacing a separate test pairing. The original Lemon Squeezy task still reported a missing authenticator. No new live sign-in was submitted.

## Limits

The [Android 15 refusal](phone-restart-137.md#android-15) and the gap while Android reconnects remain relevant. The emulator sign-in used test data. The physical phone has passed installation and launch only. Real Harel email and SMS do not have approved routes. Lemon Squeezy has no linked authenticator and Namecheap is paused at a device challenge. Carrier delivery, personal MFA, system installation and repair on a clean Mac, and public distribution remain unverified.

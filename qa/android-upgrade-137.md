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

Only **Sign Phone Update** in Account Access Publisher can authorize the real signatures. Inspect both release files in the private delivery directory after completion. Verify the version codes, publisher, signed bytes and prior package link. Treat any partial output as incomplete. Do not repeat the first identity setup.

## Limits

This exercise used no publisher key, real phone, carrier or private login messages. The [Android 15 refusal](phone-restart-137.md#android-15) and the gap while Android reconnects remain relevant. Public distribution, physical delivery, personal MFA and clean Mac system installation remain unverified.

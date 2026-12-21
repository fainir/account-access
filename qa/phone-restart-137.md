# One phone pairing across sign-ins

December 21, 2026. The Mac ran the signed build 137 runtime and browser with disposable test accounts. The Android builds used a disposable development certificate. No personal messages, passwords, QR images, account permissions or publisher keys were used.

## Android 11

The first run found a missing network route. Once connected, the first login succeeded but a second message sent immediately after process exit timed out. Android still listed permission for the phone, even though its notification listener was absent. The previous screen also offered to pair again.

On an empty ARM64 API 30 emulator at 375 dp, the app now shows the next step for the saved pairing. After a process change it showed **Reconnecting to Android**, then **Notifications connected**. The app requests a rebind only for an authorized, paired phone. No setup was repeated.

The [journey](../scripts/android_journey.py) completed **three browser verifications** with one test pairing.

1. Android delivered a fresh fixture notification to the Mac over pinned HTTPS and the test site accepted the login.
2. The normal phone app opened with a different process ID. After the live connection indication, the test returned the phone to the background and expired the test site's session. A new agent task completed the second login using another notification and the same pairing.
3. The test entered a synthetic value through the phone's manual fallback. The browser completed a third login. No personal SMS was sent.

The Mac checks its own endpoint. It cannot tell when Android reconnects. The test waited for the phone's live indicator. A message sent during the gap can still expire.

[First launch](phone-restart-137/30-fresh.png) · [Invalid paste](phone-restart-137/30-invalid.png) · [Saved phone after restart](phone-restart-137/30-ready.png)

## Android 15

On an empty ARM64 API 35 emulator, the [paired phone](phone-restart-137/35-connect.png) requested Android's computer approval. Both the notification and manual paths refused delivery without it. An unrelated notification preserved the refusal. The manual input was cleared and the test found no saved code. The test site recorded zero verifications, as expected.

## Installed Mac after the OS update

The original [post-restart check](phone-recovery-137.md#after-restart) passed on December 20. Replaying that check on December 21 stopped at `installation_roots_replaced`. The support directory identifier differs from the original baseline. The application link identifier still matches. A macOS update was recorded between checks. Its role is unknown. The original baseline was preserved.

The independent read-only check at 12:31 local time verified the notarized first installer, corresponding source and Installer selection, then compared all 27,562 public entries and their modes against the signed update. Both public roots stayed stable throughout this comparison. The installed app and broker signatures passed strict verification and the broker was healthy. This confirms the current contents only.

The installed interpreter, broker, phone module and browser passed 18 isolated checks covering import, repeated agent use, Harel email and SMS, Gmail HTML, authenticator transfer, recovery and the required user presence stop. The fixtures used a temporary home. Both installed agents listed only Betterloop as available. The [earlier live session check](agent-startup-137.md#installed-agents-after-the-update) remains distinct from this run. No new live request or private challenge was submitted.

## Regression checks

The local release test initially rejected the edited Android sources because the builder compares every input with the current Git commit. On commit `4d2f1fe`, all 240 targeted tests passed in 81.57 seconds. The [SDK fixture](../tests/test_android_release.py) signed versions 2 and 3 with a disposable identity, verified the predecessor, and refused a different signer and a downgrade. No signing guard changed. Local CI input checks, process validation and lint passed.

The [earlier full run](agent-startup-137.md#full-local-release-checks) applies to the unchanged Mac application and service. The new phone work received targeted regression and emulator testing. Run full local CI on the final candidate before a merge.

## Release limits

This run did not test positive Android 15 Bluetooth association, carrier delivery, a clean Mac system installation or personal MFA. The [October publisher APK](gates/android-publisher-acceptance-2026-10-31.md) was version code 2 and predates these changes. No copy was found in the recorded release directory, local project locations or the connected Drive by exact name. An empty private folder is ready under `release-137/android-publisher-2` outside the checkout. A publisher update needs the original signed APK for the predecessor check and separate signing authorization. Keep the existing publisher identity.

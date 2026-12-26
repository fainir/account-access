# Account Access Phone for Android

This companion pairs with the Mac/local Account Access service on private Wi-Fi. It observes notifications from the selected SMS app, discards nonmatching notifications locally, and forwards matching login messages to a scoped HTTPS endpoint. If Android hides a code, the owner can enter the six digits in the companion; it places those digits in the already reviewed message template and sends them only over the paired, certificate-pinned connection. Manual entry is the owner's confirmation that the code belongs to the current login request from the approved sender; the phone cannot independently prove the original SMS arrival time or sender. The computer checks the reviewed sender, recipient, message template, active login window, submission freshness, duplicates, and ambiguity before submitting a code. No notification history or login-code API is exposed to agents.

Android's notification-access permission grants broader access than the app's own filter. The companion does not request SMS inbox permissions, become the default SMS app, or upload a notification archive. Messages hidden by Android, the SMS app, a work profile, or notification settings cannot be retrieved this way. Codes approving payments or account changes must never be configured as login messages.

## One pairing for every website

Mac build 141 and phone app version 4 use one pairing for the text message codes of every website the owner added. The phone sends only messages that look like a sign-in code. The Mac uses one only while a sign-in waits, only if the message arrived after that sign-in began, and only if it names that website where a sign-in message puts the name. Every other word in the message must be ordinary sign-in wording. A message that names no website, has a word that could be another company, mentions a payment or a reset, or fits two waiting sign-ins supplies nothing. Some messages cannot be told apart: a bank that texts only "your verification code for" the waiting website without naming itself, or a company whose whole name is ordinary sign-in wording. A website's exact reviewed message works through the same pairing.

1. In Account Access on your Mac, open **Verification** and choose **Connect my Android phone** under **Text message codes for your websites**.
2. Scan the QR with the companion and follow the steps on the phone. The Mac shows **On for all your websites** only after the phone answered.

**Stop using this phone** on the Mac ends it for every website at once, also for a sign-in that already waits. The phone keeps one pairing. Pairing a connection test or one exact message instead ends the pairing for every website, and the Mac shows that. The pairing lasts two years on the same private network address. A permanent move needs a new QR.

Version 3 of the companion refuses this QR. This pairing has automated checks only. It has not been tested on an emulator or a physical phone.

## Setup for one exact message

1. Install the signed **development preview APK** from the release. It is not a Play Store distribution or a validated production phone release.
2. In Account Access on your Mac, open **Verification → Set up Android phone**. Enter the exact sender number or contact name shown in the phone notification, then choose **Save sender and pair Android**. This connection test is available before connecting a website. For an existing website-specific Android source, select that source and choose **Pair Android phone**.
3. Open the phone companion and scan that QR. Camera permission is requested for this scan. You can also paste the pairing text from your Mac. After saving it, follow the step shown on the phone.
4. On Android 11 to 14, choose **Allow login notification access** and enable **Account Access login codes** in Android Settings. On Android 15 and later, confirm the computer first as described below. Keep both devices on the same private Wi-Fi. The SMS app must show the matching notification for automatic delivery.

After an app restart, **Reconnecting to Android** means the phone still has its pairing. Wait for **Notifications connected** before the next sign-in. This confirms Android is listening. Use the Mac's message test to verify delivery. A message sent while disconnected may be missed. If Android hides the code, you can use the manual field for the current login after confirming the computer.

On Android 15 and newer, keep the updated Mac app's pairing screen open and turn
on Bluetooth on both devices. After scanning, choose **Connect computer with
Android** and confirm the matching discovered device in Android before enabling
notification access. The Mac advertises a fresh discovery UUID for five minutes,
or until you leave the pairing screen. The UUID contains no account or login data.
Messages still travel through certificate-pinned HTTPS on private Wi-Fi.

After Android confirms the computer, choose **Continue to connection test** on
the Mac, then **Start message test**. Within two minutes, have the selected
sender send this exact SMS: `Account Access connection test: 123456.` The Mac
reports delivery without returning the message or test value to an AI. Cancel,
expiry, changed pairing, unrelated messages and ambiguous deliveries stop the
test. This test creates no website permissions and does not establish a private
website sign-in. Pairing prepared means a QR was issued; only the completed
message check confirms delivery.

The app uses ordinary Bluetooth LE discovery, without privileged self-managed,
computer or watch roles. Android can redact login codes from ordinary notification
listeners. The manual fallback accepts only six ASCII digits, sends them in the
owner-reviewed template, keeps them out of preferences and saved view state, and
requires the current Android computer association before network delivery.
Revocation, replacement and disconnect stop forwarding. An old QR
without Bluetooth discovery information requires a new QR from the updated Mac
app. Devices without companion-device setup or supported Bluetooth discovery
cannot complete this connection. Positive Bluetooth pairing and physical-phone
delivery remain unqualified; the Android 15 emulator only checks that forwarding
stops without a confirmed association. The Android 11 emulator checks successful
notification-to-browser delivery.

References: [Android 15 notification protection](https://developer.android.com/about/versions/15/behavior-changes-all#otp-redaction)
and [ordinary companion-device pairing](https://developer.android.com/develop/connectivity/bluetooth/companion-device-pairing).

Pairing is encrypted using the Android Keystore. The phone pins the computer's TLS certificate and refuses public IP destinations, HTTP and redirects. Pairing rotation replaces the source's previous token. Disconnect on the phone to remove its pairing, or disable the source in owner setup to reject further deliveries.

In the Mac source for build 137, restarting offline, temporarily switching networks or finding the saved port busy leaves the original pairing intact. The service checks the saved address and listener before requesting an SMS. It can resume when the original endpoint is available again. The Mac checks its own listener only. The phone still needs to be reachable on that network. A permanent move or an expired certificate requires a new pairing. The certificate lasts 30 days for one exact message and two years for every website.

The development source retries the same fresh notification after temporary
socket, timeout or DNS failures. Each attempt checks that the pairing and login
message are still current. Certificate failures, server refusals and changed
pairing stop delivery; retries never switch destinations or extend freshness.
Physical-phone delivery, owner-entered code delivery on Android 15+, and the updated APK still require release validation.

The preview currently uses the device's default SMS app. Some phones display a saved contact name instead of the sender number: the reviewed source must match the displayed sender. General authenticator push notifications are not supported by this companion.

## Build and verification

Requires JDK 17 and Android SDK platform/build tools 36. Override `ACCOUNT_ACCESS_JAVA_HOME` and `ANDROID_SDK_ROOT` on other machines.

```sh
sh android/build.sh
sh android/test/build.sh
```

The build uses the [vendored, checksum-pinned ZXing Core 3.5.3](vendor/README.md), licensed under Apache-2.0, for on-device QR decoding. It needs no QR-library download and uses no cloud scanning service. The preview APK uses a local development signing identity; publisher signing and physical-phone validation are separate release work.

The APK bundles the upstream ZXing 3.5.3 license and notice text. Open **Open
source licenses** in the phone companion to read it without a network connection.

The manifest requests Android's normal companion background-execution and
background-data permissions for the system-approved computer association, as
described in the [Android companion guidance](https://developer.android.com/develop/connectivity/bluetooth/companion-device-pairing).
The app still requires the saved pairing and current Android association before
forwarding notifications on Android 15+. It keeps the same sender/template,
freshness, certificate and private-network restrictions. Screen-off, Data Saver,
reconnect and carrier delivery must still pass on the physical phone; declaring
these permissions is not that acceptance.

The separate hosted emulator fixture checks a normal Android update from two
successive APK versions signed by one disposable test certificate. It must
decrypt the same fictional pairing after the update and reapplication, preserve
the stored ciphertext and SMS preferences, and keep the app UID. The harness
refuses physical or ambiguous ADB targets before installing or removing apps.
This does not establish physical-phone pairing or a publisher-signed update.

[Local emulator QA](../qa/phone-restart-137.md) uses development builds, synthetic notifications and a test website. Android 11 verifies automatic sign-in again after the phone app restarts. Android 15 verifies that neither path can send a code without a computer association. See the [test setup](../qa/README.md) for the required disposable devices.

Keep the preview and instrumentation builds local. They use a disposable test identity and cannot update a publisher-signed phone app.

## Recover the private October reference

The [private 0.8.1 update](../qa/android-upgrade-137.md#signed-update) and its reconstructed reference have already been signed and checked. Keep the update for the next version comparison. The steps below document how these files were made. Do not run them again for this release.

The October phone build was tested locally. The [update rehearsal](../qa/android-upgrade-137.md) uses its saved source. No phone user needs to find an installer, repeat a password import or create a signing identity.

For the publisher on this Mac, use the [existing identity update](../scripts/android_update_publisher.py) in a clean checkout. Run `python -m scripts.android_update_publisher "$release/android-phone-3"` from the project's virtual environment with `release` set to the existing private delivery directory outside the checkout. This checks the two source revisions and the public certificate. It cannot sign anything in this mode.

Add `--review` in a local terminal only when preparing these two signatures. Cancel is the default. **Sign Phone Update** approves a reconstructed 0.8.0 reference and the 0.8.1 update. The Mac uses its existing Keychain entry locally. The tool checks the actual signer, verifies the signed reference before building the update and refuses to overwrite a prior attempt. Preserve any partial result for review.

Keep `reconstructed-reference` private. It is a new build from the same source. Only `update/Account-Access-Phone.apk` is the new candidate. No upload, public distribution or installation is part of this action. For a previously distributed release use its actual signed APK with the ordinary update procedure.

## Sign phone app version 4

Version 0.8.2 (4) updates exactly the signed 0.8.1 file. Run this from the project's virtual environment, in a clean and pushed checkout. Both paths must be absolute.

```bash
python -m scripts.android_update_publisher "$release/android-phone-4" --previous "$signed_3/update/Account-Access-Phone.apk"
```

This checks the source revision, the signed 0.8.1 file and the public certificate, and signs nothing. Add `--review` in a local terminal to open the approval window. Cancel is the default. **Sign Phone Update** signs one local file with the existing Keychain entry. Nothing is uploaded or installed. Only `VERIFIED_LOCAL_PHONE_UPDATE` means the file is finished. Keep any partial result for review.

## Publisher signing candidate

For a first Android production identity, the agent can prepare
`python -m scripts.android_keychain_publisher` and request explicit approval of
one new identity and one signed APK. The approved mode generates the password
inside the child and stores it in native Mac Keychain, verifies storage before
key generation, and uses the pinned SDK signer. It refuses existing identity
or output directories and has no plaintext storage fallback. Its Keychain
service reference and public certificate remain beside the private keystore
outside the checkout; retain these and the Keychain credential for updates.
It does not install or upload the candidate. Without
`--approve-first-identity`, it only checks and describes the plan. This option
cannot replace an existing production signer. [Prepared scope and checks](../qa/gates/android-keychain-plan-2026-10-31.md).

On the publisher's Mac, open [`publisher-setup.command`](publisher-setup.command)
locally for the owner-present setup. Choose an existing publisher identity, or
explicitly confirm creation only for the first Android production identity.
New-key passwords are entered into keytool's local hidden prompt; existing-key
passwords are entered into the signer's local hidden prompt. Nothing is installed
or uploaded by this setup. It refuses to overwrite an existing key directory,
retains a partially created identity for review, and records the new public
certificate before signing. Keep the key and its password for future updates.
The checked-in launcher stages version 0.8.0/code 2 in
`dist/android-publisher-2`; an update to a previous publisher release requires
the previous APK and a strictly higher version code. A preview certificate is
not a publisher certificate.

The launcher resolves the installed `uv` runtime without relying on Terminal's
shell startup configuration. A first identity uses the fixed `phone` alias;
only existing identities need an alias question. If setup stops, its printed
step and `dist/android-publisher-setup-status.txt` contain only a fixed diagnostic
category, with no entered values, passwords, keys or raw signer errors. This is
the current status, not a transcript. Do not delete or replace a partially
created identity to retry; keep it for review.

`scripts/build_android_release.py` builds with an existing publisher keystore
outside the checkout. It requires the independently recorded certificate
SHA-256, an explicit non-preview version, and either an initial-release choice
or the previous signed APK. Updates must use that exact certificate and a
higher version code. The tool never generates a replacement key, installs an
APK or uploads a release. The keystore must be a private, single-link file in a
private publisher directory; passwords are entered without echo in the local
terminal and passed only to the SDK signing process.

For an update, run this locally with your actual paths and public certificate
fingerprint:

```sh
python3 scripts/build_android_release.py \
  --keystore /private/publisher/phone.jks --alias phone \
  --certificate-sha256 YOUR_RECORDED_CERTIFICATE_SHA256 \
  --version-code 3 --version-name 0.6.0 \
  --previous-apk /private/publisher/previous-phone.apk \
  --output dist/android-publisher-candidate-3
```

Use `--initial-release` instead of `--previous-apk` for the first candidate.
The output includes `Account-Access-Phone.apk` and a credential-free review
record. The signed candidate is independently checked with `apksigner` and
`aapt2`; source files must match the current Git commit and remain unchanged
during the build. Development certificates are refused. The default preview
build and its signing key remain separate. Android will not accept a different
certificate as an update to an existing preview, and this tool never uninstalls
that preview or discards its pairing.

An explicit SDK-only CI fixture signs successive versions with a disposable
fixture key and checks wrong-certificate and downgrade refusals. That fixture
does not use a publisher key or install on a physical phone. Publisher-signed
distribution, physical installation, pairing preservation across a real update
and Android 15+ delivery still need acceptance.

References: [Android app signing](https://developer.android.com/studio/publish/app-signing)
and [the SDK signer](https://developer.android.com/tools/apksigner).

For iPhone on Mac, use the separate Messages reader after configuring text forwarding and granting the signed Account Access app Full Disk Access. An iPhone companion cannot be assumed to read arbitrary SMS inboxes.

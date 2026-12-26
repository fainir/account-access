# Set up automatic sign-in on your Mac

Open **Automatic sign-in** in Account Access. Start with the accounts you want
your agent to use. You can leave other accounts and methods unconnected.

| Where you normally find the code | What Account Access uses |
| --- | --- |
| A message in Gmail | A connected mailbox and a reviewed filter for that website's login messages |
| Google Authenticator on your phone | A copy of that website's original authenticator setup key |
| An SMS text message on your iPhone or Android phone | Forwarded Messages on a Mac, or the paired Android SMS companion |

## One setup for later sign-ins

If you already approved an account, ask your agent to sign in to that website.
There is no need to import its unchanged password again. Only set up a method
the website uses. Each account can sign in independently.

1. Under **Passwords**, import a Chrome password export locally and select the
   [websites your agents may sign in to](password-import.md#your-other-websites).
   Review each selected username before you save. Skip this step for logins you
   already imported.
2. Under **Gmail or email**, look for **Mailbox checked**. A checked mailbox
   can be reused. Approve the login messages for the specific website once.
3. For text messages, choose **Connect my Android phone**. Select the
   approved login and scan the Mac pairing QR in Account Access Phone.
   Confirm the computer on Android when prompted and allow **Account Access
   login codes** in notification access. Keep both devices on the same private
   Wi-Fi. The current phone app keeps one sender and message pattern at a time.
   A new pairing replaces the previous one. Skip the separate message test
   when pairing for a website. Preparing a QR alone cannot prove delivery.
4. For Google Authenticator, choose **Import my authenticator accounts**
   under **Authenticator app**. Select only the entries you want to link.
5. Ask Codex or Claude Code, “Which websites can you sign in to?” Then ask
   it to sign in to one of those sites by name. A successful sign-in gives
   the agent only the access you approved. The agent never sees your
   passwords or login codes.

The service reuses an active session first. When it expires, supported sites
can sign in again with the approved sources. If a site requires a passkey,
confirm it on your device. A changed password, revoked permission or new
challenge can also require your attention.

**Import my authenticator accounts** accepts one complete Google
Authenticator transfer export and lets you map several keys to configured
website sources in one review. Every mapping starts at **Do not import**. Select
each key at most once, check its website/account, then approve **Import selected
authenticators**. All selected source definitions, account bindings and enrollment
revisions must still match for any selected key to change. Successful
enrollment and consumption of the encrypted preview share one transaction.
Unselected keys are discarded. This does not add websites, credentials or AI grants.
The earlier per-website setup-key/QR path remains available under Verification.

The [installed build 137](../qa/phone-recovery-137.md#installed-build-137) includes password import,
email setup, a standalone Android test and Google Authenticator import.
Direct pairing from the import summary requires build 138. Signing in to other
websites from an export requires the build after 138.
The public 0.7.4 preview has different controls. A saved source
alone does not confirm that a website has accepted a new sign-in.

Passkeys are not carried by the supported password CSV import. Existing platform
passkeys, fingerprint, security-key, push and administrator approvals keep their
required owner confirmation. [Apple's passkey contract](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys)
and [WebAuthn](https://www.w3.org/TR/webauthn/) describe those presence and
verification requirements; copying an authenticator key does not replace them.

## Android connection test

This optional test checks the phone connection. For a website you already
paired, ask your agent to sign in by name. Switching to a test sender would
replace that website’s pairing.

| What the Mac shows under **Automatic sign-in** | What to do |
| --- | --- |
| **Pairing prepared** | If you already scanned the QR, keep the pairing. Choose **Continue Android setup** to return to the saved test. |
| **Test message received** | The phone delivered the test text. You can skip the test after a restart. A website still needs its own approved SMS source. |
| **SMS source saved** | Finish pairing on the phone if needed. The next approved sign-in that requests an SMS checks delivery. |
| **SMS delivery verified** | Use the approved login by name. Keep the phone on the same private Wi-Fi as the Mac. |

Before starting the timer, open Account Access Phone on Android. Wait for
**Notifications connected** and check that both devices use the same private
Wi-Fi. On the Mac, **Saved test sender** must match the name or number shown
at the top of the phone's SMS notification. When that sender is ready,
click **Start message test** and approve the Mac prompt if it appears.

Once the Mac shows **Waiting for your test message**, the sender has two minutes
to text this public test message to the paired phone. Include the final period.

`Account Access connection test: 123456.`

Keep the conversation closed so Android can show a notification. If the
period was missed and the timer is still running, the sender can send the
corrected message once. After a timeout choose **Review Android setup**.
**Android test message received** confirms the test delivery only.

## Harel with a checked mailbox

1. Open **Add account → Connect Harel with email**. Use the checked
   mailbox that receives your Harel mail. Its password is already saved.
2. Enter your identity number and the mobile number registered with Harel
   in the Mac app. Use digits only. Select **Allow this Harel email setup**
   and click **Send Harel login email**.
3. Enter the first code in the app and choose **Review this login email**.
   Check the sender, recipient, subject and message pattern. If they match
   your sign-in, choose **Approve and test automatic email sign-in**. The app
   requests a second email and tests it automatically. Keep both codes private.
4. Wait for **Harel email sign-in verified**. Then ask an agent to confirm
   your Harel sign-in. It can report status only. It cannot read policies,
   medical information or payments.

If the app asks for a review, resolve that step in the app. Do not repeat
the password import or switch to SMS to recover a pending email sign-in.

## Harel with SMS

This option requires a build that includes **Connect Harel with SMS** and a
verified Harel email connection. It reuses the identity and phone number from
that connection. An emulator can test the app with fictional messages. It
cannot confirm delivery to your registered mobile number.

1. In **Add account**, choose **Connect Harel with SMS**. Enter the
   exact sender and the text of a previous Harel login message locally.
   Replace the verification digits with the literal text `{code}`.
2. Check **Allow this Harel SMS setup** and choose **Prepare Harel SMS pairing**.
   Pair the Android companion on the same private network and allow notification
   access. If Android asks for computer association, choose **Connect computer
   with Android** on the phone and confirm the Mac.
3. Choose **Test automatic Harel SMS** once. Wait for **Harel SMS sign-in
   verified**. The phone needs to stay connected for later SMS logins.

## Gmail

Google recommends **Sign in with Google**. Account Access supports an operator-configured Gmail OAuth connection, but the public preview does not include a registered, ready-to-use Google OAuth application. A generic “Connect verification” button is not evidence that this setup has been completed. [Google's Gmail connection guidance](https://support.google.com/mail/answer/7126229).

The consumer OAuth path needs a publisher-registered desktop client. Google's
[desktop flow](https://developers.google.com/identity/protocols/oauth2/native-app)
uses the external browser with PKCE and a local callback. For broad consumer
release, the `gmail.readonly` scope also requires Google's restricted-scope
verification. [Gmail scope requirements](https://developers.google.com/workspace/gmail/api/auth/scopes).

**Current 0.8 candidate:** when the publisher has configured that Gmail
connection, **Verification → Connect with Google** opens Google's genuine
consent page in your default browser. Select the mailbox approved for the
website's login messages, review Google's mailbox read permission, and return
to Account Access. No Google password, app password or copied authorization
code is entered in Account Access. After consent, the app checks the mailbox
address without fetching messages or starting a website login. If that check
temporarily fails, choose **Check Google connection** to retry using the saved
grant; another consent flow is not needed.

You can connect and check Google before adding a website's email source. The
checked mailbox then appears in the verification-source picker. For the reviewed
PyPI connector, find **PyPI · Device confirmation email**, select the mailbox,
choose **Review email connection**, then **Confirm email connection** after
reviewing its recipient and approved reads. Connecting Google does not enable a
new website source or grant account operations by itself. **Google mailbox
checked** confirms the mailbox address and access; it does not prove website
email delivery.

For an ordinary configured Gmail code source, choose its checked mailbox under
**Use a connected Gmail mailbox**, review the displayed sender, recipient and
subject, then choose **Connect verification**. The desktop and local web setup
reuse the saved Google connection without another password or consent screen.
Only the exact configured Google account and recipient are offered. The source
must already have a reviewed website login flow and message filter; connecting
Gmail does not add missing website support. Namecheap's device-email route is
still outside the current connector.

If the website filter, approved account, source enrollment or Google consent
changes while setup is open, the old selection cannot enable it. Reopen
**Verification** and choose the checked connection again. Routine access-token
renewal keeps the selection valid. Disabling the source or revoking Google
access stops pending code reads.

Normal automatic token renewal preserves that mailbox selection. New consent,
revocation, or a changed Google account invalidates the old selection, so it
cannot silently switch to another mailbox. Check the connection and review the
affected website source again in those cases.

The protected Mac installation runs its loopback callback in the signed
desktop app. It sends the response through the owner channel to the isolated
worker, where PKCE, state, token exchange, encrypted token storage and renewal
remain. Callback host, path, method, state and size are checked; attempts expire
after five minutes and cannot be replayed. Cancelling preserves any existing
Google connection. This handoff removes the former requirement for the
isolated worker to launch a browser in the owner's desktop session.

New Google consent is accepted only when its token response includes the exact
configured Gmail read scope and a refresh credential for unattended renewal.
Missing renewal access or extra permissions produce a local reconnect/review
message before replacing an existing connection or resuming queued work. A
previous working connection is preserved if that new consent is rejected; the
app never combines a new account's access token with an older account's refresh
token. Configured Google authorization parameters are preserved, without adding
an extra consent prompt during normal renewal.
[Google's desktop-flow contract](https://developers.google.com/identity/protocols/oauth2/native-app#exchange-authorization-code)
describes the refresh credential and checking granted scopes.

The Gmail card now marks locally known revoked, uncertain, underscoped or
nonrenewable saved access as needing reconnection. **Renewable access saved**
means the encrypted grant has the required renewal credential; it is not a live
Google acceptance, mailbox-identity or delivery check. Google may revoke or
expire access later, so real consent and automatic renewal remain separate
release tests.

These controls have synthetic provider and local callback tests. They do not
establish a completed real Google consent, verified Google application or real
email-code delivery. If no registered connection is configured, the app explains
that publisher requirement and offers the app-password alternative below.
An operator template is [gmail-oauth.json](../examples/gmail-oauth.json); its
placeholder client ID and message filter are not a ready-to-use connection.

The video shows the **Gmail app-password option**, for accounts where Google permits it. A reviewed connector must already configure its email-code source with Gmail's mail server, `imap.gmail.com`, port `993`. That makes the source appear in **Verification**; importing a website password alone does not create a mailbox connection.

You can also connect a reusable TLS IMAP mailbox before adding a website.
Open **Verification → Connect Gmail or email → Use an app password**, keep **Gmail** selected, and enter
your email address and Google app password locally. The app supplies Gmail's TLS
IMAP settings. A read-only connection check fetches no messages and starts no
website login. **Other email · TLS IMAP** accepts your provider's server and port.
This is mailbox setup, not universal access to every webmail service.

![Actual candidate Gmail setup; app password stays in the local form](gmail-mailbox-setup.png)

The encrypted mailbox is reusable: a website's existing approved email source
can select it when its exact recipient, server and port match. A single checked
match is preselected for a new source, so you do not enter the app password again.
Click **Connect verification** to check that website's sign-in. A mailbox cannot
create a website connector, change its message filter, or grant more account reads.
Disconnecting it stops future email-code recovery; an existing website session
can continue under its existing permissions.

**Update app password** changes only the encrypted local mailbox password;
the email address and server stay fixed. **Disconnect mailbox** removes that
local connection and stops future/pending code reads. It does not revoke the
Google-issued app password at Google or revoke independent website permissions.
Temporary mailbox outages retry automatically during delegated work; rejected
credentials or a certificate-verification failure require local repair.

In the newest development candidate, a verified repair of a recognized mailbox
access problem can resume its original queued task automatically. The service
requires its saved source context, unchanged permissions/configuration and a
fresh mailbox check. A delivery timeout, ambiguous code or website security/
device/action challenge still needs its specific repair; checking the mailbox
does not clear it or mark website sign-in successful. Historical challenges
without a bound source remain available for explicit owner review.

The following source-specific steps also apply to the published 0.7.4 preview:

1. Open your [Google Account's App passwords page](https://myaccount.google.com/apppasswords). Sign in yourself. This option requires Google's 2-Step Verification.
2. Create an app password for **Account Access**. Google generates this separately from your normal Google password.
3. In Account Access, open **Verification**, select the configured Gmail email source, and check that its mail server is `imap.gmail.com`.
4. Enter your Gmail address and paste the app password into **Mailbox application password**, locally in the app. Click **Connect verification**.

Some work/school accounts, Advanced Protection accounts and security-key-only setups do not offer app passwords. Use a configured Google OAuth connection in those cases. [Google's app-password instructions and availability rules](https://support.google.com/accounts/answer/185833).

During a supported website login, Account Access retrieves a fresh email matching that website's approved sender, recipient, subject and message template. It submits the login code to the website. It does not expose the inbox or code through the agent's account API.

The current 0.8 candidate checks the mailbox connection when saving email setup.
You can also select **Check email connection** to test the saved setup without
starting a website sign-in. TLS IMAP checks authentication, read-only inbox
selection and message tracking; the configured Gmail OAuth route reads the
[Gmail profile](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users/getProfile)
and verifies the approved mailbox address. Neither check fetches messages.
**Mailbox connection checked** means email access passed that check; it does
not mean a website has delivered a code or completed sign-in. Other saved
verification sources display **Setup saved** until the website check succeeds.

The IMAP reader searches from the pre-login UID boundary, rejects excessive or
incomplete results, and verifies each fetched message's UID. It cannot silently
choose from the last twenty messages while hiding other matches. Changing or
disabling the source invalidates the saved connection-check result.

The 0.8 candidate supports plain-text and HTML-only login messages. Formatting
can vary, but the approved words and login purpose must match; Account Access
does not guess a six-digit number from an arbitrary email. It never opens email
attachments, executes message HTML or loads remote images. Existing messages,
ambiguous matches and incomplete mailbox results cannot supply a code. A Gmail
OAuth connection is checked before password submission and can renew expired
access through its existing authorization. These parser and renewal checks have
controlled tests; a real connected Gmail mailbox remains a separate QA gate.

The new recording explains Google's app-password prerequisite and shows the real native form configured for Gmail. It uses an example address and masked example app password without submitting them. It does not record the creation of a real Google credential or a completed Gmail connection. The later email-code login remains the independently verified TLS IMAP test delivery from the four-account task.

## Google Authenticator on your phone

```mermaid
flowchart LR
    W[Website setup QR or key] --> P[Google Authenticator on phone]
    W --> C[Account Access on computer]
    P --> R[Same changing login codes]
    C --> R
```

Google Authenticator generates codes using a setup key originally supplied by the **website**. Account Access can use that same key to generate the same changing codes on your computer. Your phone can keep using Google Authenticator. A Gmail connection does not connect the Authenticator app. [Google's explanation of Authenticator codes](https://support.google.com/accounts/answer/1066447) and [Google's setup-QR format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format).

For an account already in Google Authenticator, use the transfer option first.

1. On your phone, open **Google Authenticator → Transfer accounts → Export accounts**.
   Select the accounts you want to connect. They stay on your phone.
2. In Account Access, choose **Automatic sign-in → Import my authenticator accounts**,
   then **Scan with this Mac's camera**. Hold the QR code up to the camera. With
   several QR codes, tap **Next** on the phone after each one. Android does not
   allow screenshots of this screen. Images from another device also work with
   **Choose QR images instead**. Never send an image, setup key or code in chat.
3. Check which website each key belongs to and click **Connect these keys**. Every
   website with a saved login is offered. A clear match is already selected.

You do this once for all your websites. A website that was waiting for a code
continues when your AI asks again or while its request is still open.

Before build 145 this step offered only websites whose authenticator was prepared
one by one, and needed image files.

For a new website that gives you its own setup QR, use its individual setup.

1. Get the website's original authenticator setup QR or setup key from its two-step verification settings. When first enrolling, this is the QR you scan with Google Authenticator on your phone.
2. In Account Access, open **Verification**, select that website's authenticator source, and choose **Read a setup QR image**, or enter the setup key locally.
3. Click **Connect verification**. During later supported sign-ins, Account Access generates and submits the code using its saved key.

If the current code is about to expire, the 0.8 candidate waits a few seconds for
the next code before submitting it. This does not require an owner prompt.

If you have neither a usable transfer nor the original setup QR, use the
website's own recovery process. Keep your existing method active until the
website confirms that the replacement works.

The published 0.7.4 preview accepts a website's standard `otpauth://totp/` setup QR/key: six digits, a 30-second period and SHA-1. Its importer does not accept Google Authenticator's different “Transfer codes / Export codes” format. **The 0.8 candidate adds local transfer-QR import:** scan the export with the camera, or select all images from one Google Authenticator export together. Review the matching websites before connecting. Up to 16 QR parts and 100 six-digit SHA-1 TOTP entries are supported; their batch identity, size and every part index must match. Missing parts, duplicates and mixed exports are rejected without changing enrollment. Only the keys you approve are connected; the others are discarded. Keys with other settings are named and left out. Previews are encrypted, expire after ten minutes and become invalid if you replace or disable that source. Importing the selected key and consuming its preview commit together. The app does not read your phone screen or retrieve keys from Google's Authenticator cloud sync. Never send a private setup QR/key in chat.

Fingerprint, passkey, push, device and administrator approvals remain owner actions; they cannot be replaced by generating an authenticator code.

## iPhone and Android: these connections are for SMS text-message codes

**iPhone with a Mac:** Make SMS appear in Messages on your Mac using Messages in iCloud or text forwarding. For explicit forwarding, on your iPhone go to **Settings → Apps → Messages → Text Message Forwarding**, then enable your Mac. Use the same Apple Account on both devices. In Mac privacy settings, grant the signed Account Access app Full Disk Access, then enable its iPhone Messages source. [Apple's forwarding instructions](https://support.apple.com/102545).

**Android:** Install and pair the [Account Access phone companion](../android/README.md), permit notification access, and keep it on the same private Wi-Fi as the computer. Its job is to relay matching SMS-app login notifications to Account Access's pinned HTTPS endpoint. It does not connect Google Authenticator.

**Android 15 or newer also needs computer association.** Keep the Mac's **Pair
Android phone** screen open, enable Bluetooth on both devices, scan its current
QR, then choose **Connect computer with Android** on the phone and confirm the
matching discovered device. Notification access alone is insufficient. Bluetooth
is used for discovery; messages still travel over private Wi-Fi. This physical
pairing and delivery flow remains a release test, not a verified capability on
your phone.

These OS permissions are broader than the app's sender/template filter. Account Access uses matching fresh codes during an active supported login. The video shows setup instructions; physical phone delivery has not been validated. The recorded SMS login uses a test Messages database, and the separate Android emulator journey is described in the phone companion's documentation.

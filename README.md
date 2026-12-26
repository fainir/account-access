# Account Access

[Local release checks](READINESS.md#gates)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Connect once. Let your AI agent handle routine sign-ins.**

Account Access is a local service that manages saved passwords, sessions and
configured login codes for approved account operations. Ask your existing AI
agent for the work in ordinary language. Its portable skill and CLI use Account
Access automatically when relevant, without a slash command or an MCP server.
Codex and Claude Code have been exercised. Other local agents can load the same
skill or use the CLI.

**Already have the protected Mac app?** Open **Applications > Account Access**
and choose [Automatic sign-in](docs/gmail-authenticator-and-sms.md#one-setup-for-later-sign-ins).
Import selected Chrome logins once. Connect just the email, SMS or authenticator
methods those sites need. Ask Codex or Claude Code, “Which websites can you
sign in to?” Then name a site from the list. [Use your connected accounts](#connect-and-use)
without repeating setup. A required passkey still needs device confirmation.
Avoid starting the older preview. It can replace the connection your agents use.

**New to Account Access?** The [public download](https://github.com/fainir/account-access/releases/tag/v0.7.4)
is the 0.7.4 preview. The protected 0.8.0 release for Apple silicon and macOS
14 or later is still in testing. Apple notarized the [build 138 installer for new Macs](qa/first-install-138.md#notarized-delivery).
The [update for existing installations](qa/phone-recovery-137.md#installed-build-137) is a separate package.
The first installer remains private pending installation and repair on a clean Mac.
Each website needs a reviewed connector.
Importing an unsupported login does not enable it.

After the [original Chrome import and private Betterloop sign-in](qa/betterloop-private-2026-11-02/acceptance.md),
both [updated agent commands](qa/agent-startup-137.md#installed-clients) confirmed the
session after the [signed upgrade to build 137 and restart](qa/phone-recovery-137.md#after-restart).
Personal verification by email, SMS and authenticator remains open.
The [original Android app](qa/gates/android-publisher-acceptance-2026-10-31.md)
was tested on an emulator. The [signed Android 0.8.1 update](qa/android-upgrade-137.md#signed-update)
kept its pairing and completed an agent sign-in using an emulated SMS. It is still private.

See [release checks](READINESS.md) and [how Account Access handles your data](docs/data-handling.md).

![Account Access dashboard](docs/account-dashboard.png)

## Install the 0.7.4 preview on a Mac without the protected service

1. On your Mac, [download Account Access 0.7.4](https://github.com/fainir/account-access/releases/download/v0.7.4/Account-Access-Mac-preview.zip).
2. Unzip it and open **Account Access**.
3. Click **Install Account Access**. The preview prepares its runtime, browser,
   local service and agent integration. This flow needs no terminal commands or
   developer tools.

Have your AI tool installed and signed in first. Setup detects Codex and Claude
Code and installs one shared skill; there is no agent-selection step. Start a
fresh agent session after installing so it loads the new instructions.

The preview is Developer ID signed, but Apple notarization is pending. A fresh
download can be blocked by Gatekeeper; installation on a clean separate Mac has
not been validated. The qualified protected 0.8 candidate remains a draft and
is **not** the download above. [Mac distribution notes](macos/README.md).

Linux has a [developer setup guide](docs/setup.md#linux-sandbox-setup). Native
Windows support is not implemented. A cloud agent needs a reachable HTTPS
broker; a local skill does not expose your computer's localhost to the cloud.

## Connect and use

Already connected? Ask **“Which websites can you sign in to?”** to see
which approved websites your agent can try now. You can also ask for a
specific website directly. A pause on another account can wait.

**Set up once.** Choose **Import saved passwords**, select the accounts you
want to use and approve the specific operations your agents may perform.
On the protected Mac app, open **Automatic sign-in** and connect the email,
Android SMS or authenticator methods those accounts need.

**After setup**, ask your agent for the work. It can reuse an existing session
or sign in again with the saved login and linked verification method.
For routine sign-ins you won't need to repeat the import, run a separate
test or approve each request.

For a connected website, ask **“Sign in to Betterloop”** or give its exact
hostname. The [Account Sign-in skill](integrations/account-signin/SKILL.md)
uses the existing Account Access launcher. It checks the approved session,
returns only a confirmation and keeps the session inside Account Access.
It cannot sign a separate Chrome tab in. A passkey or device confirmation
still happens on your device.

Setup from this source installs both skills for the detected agents. Start a
new Codex or Claude Code session to load them. If a command disappears, run
agent setup again. It keeps the same client connection and leaves custom
files alone. Unknown or ambiguous websites stop before a login attempt.

Signed Mac builds 130 and 132 predate automatic installation of the sign-in
skill. For existing connections, the [offline agent update](docs/mac-agent-setup.md#update-the-commands-on-an-existing-mac)
installs both commands using the runtime already on the Mac. Your approved
accounts, permissions and installed service stay in place. Older services
support recognized built-in status operations.

On this source version, agents can also check an approved browser site
that has no dedicated status operation. The service uses the one permitted
page on the login origin, preferring a session-only page. It verifies the
signed-in marker without extracting any fields. Separate status permissions
are always respected. Several possible pages or accounts require an
unambiguous selection. This does not add support for arbitrary URLs.

The agent uses `signin --available` to list eligible real sites and
`signin --sites` to include paused connections and examples. Neither
command starts a login. A shared hostname is omitted from suggestions when
it could select a different account or verification method.
If the service drops a reply, the command can check the same task again
within its three polling windows. A longer interruption returns the task ID
so the agent can keep waiting without submitting another login.

An agent with a short tool timeout can use `signin HOST --start` to get the
task ID before waiting for the browser. It can then use
`signin HOST --poll TASK_ID` for one status read, or
`signin HOST --resume TASK_ID` to wait for that same task. The agent handles
these steps. A queued request still needs a confirmed result.

For the included public shopping and membership examples:

> Find the cheapest item in my shopping account and show my membership welcome message.

The agent discovers your permitted accounts and operations. Account Access
reuses an accepted session or performs the configured password and verification
steps locally. It starts its saved local service when needed. Your computer
must be awake and its secure keyring available. If you pause access, reopen the
app to resume it.

The built-in catalog includes public SauceDemo and The Internet test accounts.
The 0.8 candidate also includes narrow Betterloop, Namecheap, PyPI and Read the Docs
Community pilots. Betterloop's password/status acceptance passes; other private
provider and MFA acceptance remains unfinished. Read the Docs requires a
locally enrolled authenticator and permits only checking the signed-in username.
PyPI supports the reviewed password/authenticator
route. In **Verification**, you can link an already checked mailbox for PyPI's
new-device confirmation emails without editing configuration. This picker uses
checked Google browser connections or saved TLS IMAP connections, including Gmail
app-password mailboxes. Google browser consent requires a configured publisher
application; consent is followed by a mailbox-address check.
[Connect PyPI confirmation email](docs/device-email-setup.md).
[Provider coverage and limits](docs/other-service-validation.md).
Other private websites require an operator-supplied reviewed connector. A provider's
mandatory passkey, biometric, phone unlock or administrator approval still needs
the owner. [Automatic sessions and their limits](docs/automatic-sessions.md).

### Import passwords and keep them current

Export passwords from Chrome or your password manager, then select the file in
**Import saved passwords**. Supported layouts include Chrome, Apple Passwords,
compatible 1Password CSV and Bitwarden CSV. The 0.8 development candidate also
accepts unencrypted Bitwarden JSON with multiple website addresses per login;
cards, notes, passkeys and deleted entries are not imported.
[Supported files and import review](docs/password-import.md).
[Chrome export instructions](https://support.google.com/chrome/answer/13068232)
and [Apple export instructions](https://support.apple.com/guide/passwords/mchl35b12625/mac).

The app hides passwords during review and saves only approved selections in its
encrypted vault. Unsupported entries are not retained. CSV and unencrypted JSON exports contain
plaintext passwords: keep them local and use the app's option to move the export
to Trash afterward. This does not securely erase it or empty Trash. Never upload
an export or paste credentials into chat.

In the account list, **Export saved login** creates an owner-selected plain-text
CSV for a supported website login. **Forget saved login** removes that login,
its website session and its local password-source link; it keeps approved reads
and shared verification methods. These controls are in the development build
and are not in the currently published preview.

The legacy per-user CLI has a password-protected backup and restore feature.
It does **not** back up or restore the protected vault used by the installed Mac
app. Portable protected-vault backup is outside v1; do not run the legacy
commands expecting them to recover the installed service. See the
[scope and legacy backup guide](docs/vault-backup.md).

**Chrome and other CSV imports are snapshots.** Re-import after changing a
password. The 0.8 candidate supports ongoing updates from approved Bitwarden
items through a separate, explicitly connected local vault session, and from
1Password items using a read-only service account or Connect. The Bitwarden
session has broad vault-decryption authority; its setup explains this before
consent. A JSON import remembers the exact selected item for later linking.
Background checks run every five minutes when due, and a password login checks
the source again. Changed usernames/sites need review. Chrome
live sync is not shipped. Editing a saved login replaces its previous manager
connection, so sync cannot undo your edit.
[Bitwarden setup and security limits](docs/bitwarden-sync.md),
[1Password setup](docs/onepassword-sync.md) and
[password-sync details](docs/security-and-password-sync.md).

### Connect email, SMS and an authenticator

| Login-code source | One-time local setup | During supported sign-in |
| --- | --- | --- |
| Gmail | Connect with a Google app password, or an operator-configured Gmail OAuth connection | Read a fresh matching login email and submit its code |
| Other email | Connect your provider's TLS IMAP mailbox | Read a fresh matching login email and submit its code |
| iPhone SMS on Mac | Enable text forwarding to Mac Messages and grant the signed app Full Disk Access | Read a fresh incoming text matching the approved sender and template |
| Android SMS | Pair the [Android preview](android/README.md), complete its Android 15+ computer-association step when required, grant notification access and use the same private Wi-Fi | Deliver a matching SMS-app notification over pinned HTTPS; physical-phone acceptance is pending |
| Google Messages Web (0.8 candidate, GitHub only) | Pair your phone, then use [Verification → Set up Google Messages](docs/google-messages.md) to prepare and add the Chrome extension | Read a newly arriving matching login text through the local bridge |
| Authenticator TOTP | Enroll the website's original setup key or supported QR locally | Generate and submit its changing six-digit code |

See the [step-by-step Gmail, SMS and Google Authenticator guide](docs/gmail-authenticator-and-sms.md).
The build-121 candidate also offers **Verification → Set up Android phone**
before a website is connected. Its bounded [connection test](android/README.md#setup)
confirms only a matching test message and creates no website permissions.
The public preview has no ready-to-use consumer Google OAuth application, and
some Google accounts cannot create app passwords. Email support depends on a
configured Gmail API or TLS IMAP connection; arbitrary webmail is not supported.

Google Authenticator setup uses the website's secret key; it does not read codes
from your phone screen. The 0.8 candidate also accepts a complete Google
Authenticator transfer batch: select all QR images from the same export
together, then review the matching account locally. Up to 16 parts and 100
supported TOTP entries are accepted; only your selected account is enrolled.
Missing, duplicate or mixed parts are refused. Phone export authorization is an
owner step. Push approvals, nonstandard TOTP settings and Authenticator cloud
sync are not supported.

Codes are consumed only during an active matching login. Stale or ambiguous
messages stop recovery. Passwords, cookies and codes are not returned through
the agent API. Mac Full Disk Access and Android notification access are broader
OS permissions than the app's own message filters. **Mailbox connection
checked** confirms mailbox access; it does not prove website code delivery.

## Watch the 85-second explainer

[![Claude Code returns four account results after automatic sign-ins](docs/video/gmail-authenticator-sms-preview.jpg)](https://github.com/fainir/account-access/releases/download/v0.7.0/account-access-security-explainer.mp4)

[Watch the installation and use recording](https://github.com/fainir/account-access/releases/download/v0.7.0/account-access-security-explainer.mp4).
It shows a computer downloading/installing the earlier 0.6 app, importing
passwords, configuring verification and asking Claude Code for work without a
special command. The accounts are fictional. Email uses synthetic TLS IMAP
delivery; SMS uses a Messages-format fixture. The Gmail setup fields do not
demonstrate a completed real Gmail connection. Waiting is shortened.
[Captions and recording evidence](docs/video/README.md).

## How it works

```mermaid
flowchart LR
    A[Your AI agent] --> S[Portable skill and CLI]
    S --> B[Local access service]
    B --> W[Reviewed website or API connector]
    O[Owner setup and permissions] --> B
    B --> R[Permitted result or owner challenge]
    R --> A
```

The owner grants named operations once. The agent cannot choose arbitrary
destinations or grant itself access through the service API. Saved tasks can
resume supported steps after temporary failures or repaired authentication;
this does not restart an entire stopped AI conversation.

The preview encrypts credentials, sessions and task outputs, but it does not
protect them from unrestricted tools running as the same OS user. The 0.8
candidate adds a separate Mac service identity, native owner authorization,
protected key custody and an offline installer. Controlled cross-user tests
pass; genuine consumer setup, updates/reboot and private sign-in QA remain open.
[Architecture](docs/architecture.md), [security boundaries](docs/security-and-password-sync.md)
and [Mac installation work](docs/mac-system-provisioning.md). The development
source also includes [explicit installation-root revalidation](docs/installation-root-revalidation.md);
its disposable-Mac Installer qualification and the affected Mac's startup repair
passed. Full-image upgrades and successful private password/code sign-ins
remain separate acceptance steps.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| Agent cannot find Account Access | Start a fresh session. See [automatic setup](docs/automatic-sessions.md). |
| Imported entry is left out | It is an app, a local address or a website that needs its own support. See [your other websites](docs/password-import.md#your-other-websites). |
| Password saved, account not connected | Open **Review sign-in help** for connection and verification options. This version cannot open a visible sign-in window. |
| `NEEDS_USER` | Complete the specific owner step locally. Keep the same task; do not send secrets in chat. |
| `DENIED` | Review account permissions locally. The agent must respect the denial. |
| Service unavailable or deliberately paused | Reopen Account Access and resume it. |
| Password changed since import | Import the current export, or repair your approved password-sync connection. |

## Development and evidence

```sh
git clone https://github.com/fainir/account-access.git
cd account-access
uv sync --locked
uv run playwright install chromium
uv run pytest -q
uv run ruff check account_access tests scripts
uv build
```

Tests use controlled accounts unless explicitly labelled otherwise. Native
privileged acceptance belongs in disposable CI Macs. Do not run those harnesses
against an owner's installation. Current CI results do not establish successful
private authentication or physical phone delivery.

- [Validation and production gates](docs/production-gates.md)
- [Detailed test evidence](docs/validation.md) and [machine-readable reports](artifacts/)
- [Build 76 local installer and native setup review](artifacts/build76-review-080.json)
- [Build 76 installed startup failure and completed CI](artifacts/runtime-acceptance-080-build76-20261020.json)
- [Build 76 startup diagnostic attempt and unresolved capture](artifacts/startup-check-attempt-080-build76-20261020.json)
- [Follow-up inspection of the retained startup capture](artifacts/startup-capture-inspect-attempt-080-20261020.json)
- [Build 67 installer/source review and remaining release gates](artifacts/build67-review-080.json)
- [Earlier build 66 setup validation](artifacts/setup-completion-080.json)
- [Completed email-setup validation at source 1bba84f](artifacts/consumer-mail-setup-080.json)
- [Earlier mailbox authorization and sync repair results](artifacts/mail-source-authority-080.json)
- [Earlier import and Gmail repair results](artifacts/unattended-import-080.json)
- [Earlier connected setup and canonical installation results](artifacts/connected-setup-080.json)
- [Earlier verification-authority and signed-Chrome results](artifacts/verification-authority-080.json)
- [Resumable installer verification results](artifacts/resumable-installer-080.json)
- [Genuine publisher and runtime checks](docs/publisher-runtime-checks.md)
- [Preview validation history](docs/preview-validation-history.md)
- [Current agent QA boundary](docs/agent-qa-boundary.md) — Claude passes controlled fictional login; local Codex QA stops before startup until its permissions can be attested.

That Codex preflight belongs to the optional isolated CLI test harness. The
installed skill and client do not run it. Protected setup also supports an
explicit upgrade from a recognized preview connection, preserving personal
instructions and tool settings. See [agent setup and upgrades](docs/mac-agent-setup.md).
- [Advanced setup and other agents](docs/setup.md)
- [Contributor guide](CONTRIBUTING.md) and [security reporting](SECURITY.md)
- [Research and design](docs/research.md)

## License

[MIT](LICENSE). Dependencies retain their own licenses.

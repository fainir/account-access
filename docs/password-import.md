# Import saved passwords

Choose **Import saved passwords** in Account Access and select a local export.
The candidate accepts Chrome, Apple Passwords, compatible 1Password and Bitwarden
CSV files. It also accepts Bitwarden's **unencrypted JSON** export. You choose
the website accounts your agents may sign in to before anything is saved.
Passwords stay hidden and encrypted during local review; only selected accounts
are enrolled. The review expires after ten minutes. One import saves up to 100
logins.

## Your other websites

The review lists accounts with a built-in connection first. Every other public
website in the export follows under **Your other websites**. Nothing is selected
for you. Search the list, select the websites your agents may sign in to, then
import. Each website keeps one login.

Selecting a website approves one thing: signing in at that exact address and
reporting whether it worked. The agent cannot read the website's pages, and it
never receives the password, a code or the session. Nothing is visited until an
agent asks for the first sign-in.

If a website is missing from the export, choose **Automatic sign-in → Add a
website**, enter the address of its sign-in page, then import its login.

### What happens at a sign-in

1. Account Access opens the sign-in page and finds the username, password and
   code fields by their meaning, in English or Hebrew. It follows a **Log in** or
   **Log in with email** link when the page starts with one.
2. It checks the address again before typing each value. From the first password
   character, that browser can reach only addresses you approved. Files the page
   already loaded from other hosts are replayed from memory.
3. It opens the same address twice: once as a stranger, once with the new
   session. The sign-in counts only if the stranger is asked to log in and the
   session is not. The saved session is reused until this check fails.

### When a website stops

A stopped sign-in waits for you, except for one unclear answer (see the table).
Open the website from your accounts to see the reason and the next step:

| Reason | What you can do |
| --- | --- |
| It asks for a code | Connect that method once: authenticator app, SMS on Android or a checked mailbox. |
| It continues at another address | Allow that address only if you know the company uses it. The screen says when it is a different website. |
| The password was not accepted | Import the current password. |
| It needs a passkey, a CAPTCHA or approval on another device | Sign in yourself. Account Access does not get past these checks. |
| The result could not be confirmed | Nothing at first. If the website did not refuse, for example because it never answered, Account Access tries once more by itself after about a minute. Otherwise, and after that, it waits for you. |
| No known sign-in form | The saved login is kept. This website needs its own support. |
| Its page did not finish loading twice in a row | Check the website in your own browser, then choose **Check this sign-in now**. |

For email codes you name the sender's domain. Only a new message from that domain,
to that mailbox, during that sign-in is considered, and only if it holds a
single sign-in code. Public mail providers and shared domains are refused.

### Limits

- A website that hides its result behind files from an address you have not
  approved can stop as unconfirmed even after a correct sign-in.
- The username is not treated as a secret. The page can share it as it could in
  your own browser. A password or code cannot leave the approved addresses.
- An approved website can still misuse its own login.
- Websites reached only through a company proxy are not supported.

## Bitwarden JSON

In Bitwarden, open **Export vault**, choose the vault you want to export, and
select the plain **.json** format. Complete Bitwarden's own export authorization,
then choose that file in Account Access. Do not choose **.json (Encrypted)** or a
ZIP archive. File import does not ask for your Bitwarden master password or
attempt to decrypt a protected backup. A separate optional live connection has
its own [local setup and vault-access consent](bitwarden-sync.md).
[Bitwarden's export instructions](https://bitwarden.com/help/export-your-data/).

One login can contain several website URIs. Account Access shows each distinct
literal web URI for local review, matching it only against existing reviewed
connectors. You choose the account when several connectors match the same origin.
Nothing is visited or imported during preview. Entries that are not public
websites are excluded from encrypted staging.

Only active login items can provide a username and password. Notes, payment
cards, identities, SSH keys, passkeys, password history, attachments and custom
fields are not retained. App-only URIs and URI entries configured as **Never** or
**Regular expression** are skipped. Other URI matching settings do not broaden
the connector's reviewed origins or destinations. This follows the public
[Bitwarden JSON structure](https://sdk-api-docs.bitwarden.com/src/bitwarden_exporters/json.rs.html)
and [URI setting values](https://sdk-api-docs.bitwarden.com/bitwarden_vault/enum.UriMatchType.html).
Login items without website URIs are skipped, including the omitted collection
allowed by Bitwarden's [client export model](https://github.com/bitwarden/clients/blob/main/libs/common/src/models/export/login.export.ts).

Included authenticator secrets require the separate **Also enroll included
authenticator keys** checkbox and a matching supported login factor. The import
accepts supported six-digit, 30-second SHA1 TOTP settings; unsupported keys are
reported without retaining their value. There is no silent authenticator import.
Changing or disabling the saved authenticator while a review is open invalidates
its authenticator selection; choose a fresh preview before replacing that key.
Password-only import does not depend on the authenticator enrollment.

Exports are limited to 4,000,000 UTF-8 bytes, 10,000 items and expanded login rows,
and 64 URIs per Bitwarden item. Duplicate JSON keys, encrypted exports, malformed
login values and incomplete JSON are refused before credentials are saved.

## Keep the export local

Plain CSV and JSON exports contain passwords and may contain authenticator keys.
Never upload them or paste their contents into chat. The native app can move the
chosen export to Trash after a successful import. That does not securely erase
the file or remove copies and backups; the browser setup page cannot delete it.

Saving a selected login replaces its previous saved login and session and removes
an older password-manager source for that account. A later background read cannot
overwrite that explicit import. Account grants remain limited to the reads you
approve, and importing does not dismiss independent website challenges.

## Password changes

CSV and Bitwarden JSON imports are snapshots. Re-export and review a changed
password when needed. Account Access does not watch a plaintext export or provide
continuous Chrome synchronization. For ongoing updates, separately connect
[Bitwarden](bitwarden-sync.md) or a
[1Password service-account or Connect source](onepassword-sync.md). A supported
Bitwarden JSON item ID is retained only as a suggestion for that later owner
setup; it is not an enrolled source or a grant of vault access.

The JSON import tests use fictional exports and local websites. Real private
Bitwarden export and sign-in acceptance remain unverified.

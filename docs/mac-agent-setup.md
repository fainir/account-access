# Portable client setup for the isolated Mac service

The native owner app now connects a fresh isolated store to the portable skill.
There is one `generic` client identity and no Claude/Codex selector. This is part
of the development candidate; the published preview does not provision the
system runtime or enable this path.

## Update the commands on an existing Mac

On a connected Mac, ask **“Which websites can you sign in to?”** first.
If the agent lists your approved connections, you can use them. A paused
connection needs its own local review. Reimporting all passwords will not
resolve a verification prompt.

**For maintainers of builds 130, 132, 136 and 137.** Earlier signed builds already
contain the Account Access launcher and interpreter. The offline update adds
the website sign-in command to the connected host or hosts. It needs no
administrator access, new Python installation, external drive or account
enrollment. It cannot update the protected service or enable new sites.

Build the archive from the reviewed source on the development machine.
Use a new destination for each build.

```sh
python3 -I scripts/build_signin_companion.py Account-Access-agent-update.pyz
```

Only run your own verified local build. This archive has no separate Apple
signature and is not a customer download. From its directory, run the following
as the connected Mac user. Do not use sudo.

```sh
"/Library/Application Support/Account Access/runtime/bin/python" -I -B -S ./Account-Access-agent-update.pyz
```

The installer checks both destinations before replacing any recognized command
files. It adds website instructions beside a matching older block and preserves
custom text. If a destination has unknown content, it stops. It leaves the
native Account Access launchers and command permissions in place.

On builds 136 through 140, maintainers can place the matching reviewed archive in a
private, permanent location to enable the startup check. With an existing
user-owned `~/.local/bin` directory and no earlier file at this path, run
these two commands from the checkout instead of running the temporary copy.

```sh
python3 -I scripts/build_signin_companion.py "$HOME/.local/bin/account-access-agent.pyz"
"/Library/Application Support/Account Access/runtime/bin/python" -I -B -S "$HOME/.local/bin/account-access-agent.pyz"
```

Before updating an existing Mac to a new build, such as from 138 to 139, update the
startup archive first. The older archive cannot recognize the new program. Confirm that the
installed archive matches the saved release copy, keep that copy, and replace
only the matching user-owned file with the reviewed new archive in the same
private location. Keep its mode at 0600. Then run it once without arguments, as in the
second command above. A new build can bring new sign-in command files, and until they
are updated the new archive answers `UNAVAILABLE`. Leave custom files and the agents'
permissions alone. Check both clients before the update and again after it.

```sh
for client in codex claude; do
  "/Library/Application Support/Account Access/runtime/bin/python" -I -B -S "$HOME/.local/bin/account-access-agent.pyz" --wait-ready "$client"
done
```

After a restart or outage, the updated agent instructions call the archive
with `--wait-ready codex` or `--wait-ready claude`. The service gets up to 15
minutes to respond. If the worker is running and only its browser is still
starting, the same check can wait up to 25 minutes total. A denial or a
request for owner confirmation ends the wait. It prints only a status and
`verified_now: false`. It cannot start a login. Continue on `READY` by checking
the approved sites. If an earlier task exists, follow that same task.
Keep the archive in place while the agents reference it.

Start a fresh agent session and ask for a specific approved website.
The agent can use `signin --available` to list eligible real websites without
starting a login. Use `signin --sites` for the full approved directory,
including examples and paused accounts. An idle website marked
`login_recovery_ready` supports a sign-in attempt with its saved setup.
Leave unrelated challenges paused. File verification and
discovery alone do not prove a sign-in. A fresh result must say
`COMPLETED` with `authenticated` true in the expected environment.
If the agent loses a reply, it can check the same task. A resumed result
confirms only what happened during that earlier task.

For short tool calls, `signin HOST --start` submits one request and returns
the task ID before waiting for the result. Keep that ID. The agent can use
`signin HOST --poll TASK_ID` to read the status once, or
`signin HOST --resume TASK_ID` for a longer wait. Only `--start` exits
successfully while a task is pending. A pending poll returns exit code 2.
Read the status before deciding what to do. Never resubmit an unconfirmed
request or switch verification methods after a challenge.

## First connection

After first-vault setup, the desktop can continue automatically into agent setup.
If the owner opens a store without a completed connection, it offers **Connect
automatically**. Opening an already connected store checks its local installation
and the broker's public client ID without enrolling again or requesting setup
approval. A manual reopen after a lost response checks state; it does not repeat
a write automatically.

### Approve setup on this Mac

When Account Access asks for setup approval, macOS opens a separate dialog named
**Authorize Account Access setup**. Approve it with Touch ID or your Mac login
password. This is the password used to sign in to this Mac, not an Apple ID or
Developer account password. Keep the Account Access window open; it continues
after macOS accepts the approval. Never enter this password in Account Access,
an agent conversation, or a website.

The native app invokes the immutable system runtime as the ordinary owner user:

`/Library/Application Support/Account Access/runtime/bin/python`

Only the fixed `account_access.agent_setup` module and `prepare`, `install`,
`status`, `prepare-upgrade` or `install-upgrade` action can be selected. Python runs with isolated imports and a sanitized
environment. The app verifies the protected runtime before execution. The helper
uses the OS account's home, not an inherited `HOME`, and refuses root execution.
Production has no arguments or environment override for the home, client location,
interpreter or service endpoint.

Both installers honor a custom `CODEX_HOME` inherited by the app when it is a
validated private namespace beneath the actual owner's home. Personal Codex
settings and authentication files are not read or changed. Instructions and the
narrow client rule use that namespace; the shared skill remains in `.agents`.

## Upgrade a preview connection

Open **Account Access** from the system Applications folder. A previous preview
in your home Applications folder can still point your AI tools at demo accounts.
If you see only examples after opening that copy, quit it and reopen the system
app. Choose **Upgrade AI connection** there. The app checks the protected
connection before it changes either launcher. If the preview recreated an
identical public backup, the new upgrader keeps the extra copy outside the
skills folders. It stops if the backup contains unfamiliar files.

A recognized preview skill shows **Upgrade AI connection**. Choose it once to
connect both detected agents to the new protected store. The helper first
prepares a separate capability, the native app obtains owner approval, and the
new broker confirms that capability before any launcher changes. Unknown or
modified skills remain preserved for review.

The upgrade replaces only known managed skill files and instruction blocks.
Recognized owner-local preview roots may use the default `account-access` name
or a bounded `account-access-` suffix beneath `.local/share`. The old client
descriptor and runtime must belong to that same root. Exact reviewed templates,
launcher bytes, private file metadata and no-follow directory checks still apply;
the old runtime is never executed and its credentials are never imported.
Publication failures restore the old launchers; an interrupted upgrade can be
retried. Existing personal instructions, hooks, settings and unrelated command
rules are preserved. The preview vault, website passwords, old tokens and old
grants are not copied. Import and approve the accounts intended for the protected
store through its local setup flow.

The next source candidate identifies a failed connection's stage using fixed
messages: preparation, local identity validation, enrollment, agent-file
installation, confirmation, or final verification. Known connection conflicts
and revocation receive separate review messages. It never includes an exception,
response, filesystem path or capability in the explanation, and does not retry
an operation automatically. This diagnostic improvement is not installed in
package 95 and does not resolve or identify the owner's current failure by itself.

Source `6736a20` passed all 55 optimized native UI checks locally, including
injected exceptions and malformed results at each connection stage. Both hosted
native jobs also passed. The installed runtime and templates passed two isolated
preview migrations with fictional discovery; no owner service was contacted.
Diagnostic app build 96 compiles for both Mac architectures and passes strict
Developer ID signature verification. Its public delta changes only the app
executable, bundle version and derived package identity. It has no qualified
successor installer yet: the existing package 95 controller accepts only its
frozen predecessor and target. Updating the installed app requires a new
controller that verifies the completed predecessor and preserves its history;
copying this candidate over the installed app would invalidate that state.
The new owner successor controller and completed-runtime verifier now pass local
native checks: 29 parser checks, 26 namespace checks, 477 tree-storage checks,
324 mixed-transition checks, the inherited 68 runtime checks and ordinary-user
refusal of both controller APIs and the Installer entrypoint. The source also
preserves the earlier shared native acceptance. Its package builder accepts only
the frozen package 95 inputs, exact diagnostic app and matching source QA.
Actual Installer qualification remains required before owner installation.
[Controller source QA](../artifacts/owner-upgrade97-controller-source-20261025.json).
[Source checks](../artifacts/agent-connection-diagnostics-source-20261025.json) ·
[App build](../artifacts/owner-diagnostics96-build-20261025.json) ·
[Public delta](../artifacts/owner-diagnostics96-public-delta-20261025.json).

The data-only successor proposal now pins the exact before/after manifests,
all twelve compiled native source files, and the three permitted public changes.
Its 25 synthetic contract tests reject extra runtime or private-file changes,
changed source bindings, wrong permissions, signature changes outside the owner
role, and a plan claiming installation authority. The real public inputs also
pass that parser. The native completed-runtime proof and controller are now
implemented and locally checked. Actual Installer and interrupted-update
acceptance remain required before installation.
[Proposal checks](../artifacts/owner-diagnostics96-proposal-20261025.json).

## Client publication

1. The helper checks the destination skill folders and instructions before
   creating an unregistered random capability. It preserves that same capability
   across interrupted setup. Its files live separately from the legacy store, in
   `~/Library/Application Support/Account Access/client-v1`.
2. The app checks the local capability's public digest against the helper result
   and sends it over the pinned native connection with setup authorization. The
   broker enrolls only `generic`, stores only the digest and grants no account
   permissions. Its response contains no token. An existing different connection,
   revoked capability or orphaned principal history requires repair/migration;
   enrollment cannot silently replace it or inherit old access.
3. The helper verifies that exact capability with an account-discovery read on
   the isolated service. It then installs the shared launcher, the Claude alias
   when that host is detected, and the existing automatic-session guidance for
   detected Codex/Claude installations. It preserves unrelated preferences and
   restricts the Codex execution rule to the client-only launcher.
4. The app confirms the completed installation to the broker using the public
   client ID and known host names. This is an assertion by the trusted owner app
   after local writes; the broker does not inspect the owner's filesystem.

The portable skill is installed at `~/.agents/skills/account-access`. Its shared
identity applies the same owner-approved account operations in different agents.
The installed launcher uses the protected interpreter rather than a Python
command from PATH. An installed instruction block makes relevant plain-language
requests use the skill in new sessions; no per-session command is required.
Existing conversations may have cached their instructions. Other agents must
support the portable skill/CLI convention; this does not intercept arbitrary
browser tools or resume an entire stopped AI conversation.

An unsuccessful or unknown local discovery result stops setup with a review
message. It cannot be treated as a missing connection or trigger enrollment.

## Files, interruption and revocation

The capability is private owner-user client material, not a vault key or website
credential. It authorizes only the broker's existing standing grants. It is not
returned in helper stdout, setup responses, owner state, instructions or skill
installation metadata. Passwords, cookies and verification codes stay inside the
credential service and its supported trusted-source paths.

Preflight rejects symbolic paths, hard-linked files, unsafe owners/modes and ACLs
that grant access. Restrictive Darwin deny entries, such as the standard home
folder delete restriction, are allowed. A recognized legacy skill uses the
explicit upgrade path; an unknown or modified skill is preserved.
Installation success is recorded only after the service read and file writes.
Status checks compare skill resources, launcher metadata and session guidance,
including the narrow Codex execution rule, so stale files cannot claim readiness.

Native enrollment and confirmation require a live setup lease. Repeated enrollment
of the same valid client is idempotent; it does not rotate tokens or alter grants.
A lost reply is surfaced and reopening only checks progress. A deliberate retry
can finish setup with the same local capability. Revoked or missing/conflicting
client material is not recreated automatically. Its repair/migration UX remains a
release gate. The agent client cannot call the owner enrollment endpoint.

## Verification and remaining work

Focused tests use temporary owner homes and fictional accounts. They exercise
private capability preparation, one broker identity shared by both launchers,
preserved preferences, denial after revocation, refusal to inherit orphaned
permissions, altered/missing files, symlinked destinations and Darwin ACLs.
Native screen checks use a synthetic helper/channel to exercise setup and
reopening without another enrollment or approval. Transport tests reject malformed
client requests and unauthenticated setup sessions.

Disposable Mac CI adds an ordinary-owner process that prepares and installs the
skill against a real newly enrolled worker. A native owner setup session enrolls
the capability and confirms installation; positive authorization remains synthetic
and in-process. Both launchers must discover an empty permitted-account set, omit
the capability from output, preserve both hosts' instructions and receive an actual
permission error when opening the broker store. Client state must survive worker
reopening. This is client-bootstrap acceptance, not a private website sign-in or a
run of the real Claude/Codex products. The matching revision passed [40 first-vault/client assertions and 38 transport
checks](../artifacts/mac-agent-setup-080.json) in two complete repeats. See
[validation](validation.md) for source, results and limitations.

Consumer provisioning must create the immutable runtime and the fixed agent socket
at `/Library/Application Support/Account Access/run/agent.sock`, with the listener
ownership and group policy described in [system supervision](mac-supervision.md).
It must also publish the [native desktop registration](mac-desktop-connection.md).
A complete consumer package, genuine OS approval through these screens, trusted
email/SMS/browser collectors, migration/revocation repair, publisher continuity,
notarization and private/physical-device QA remain required. No installed owner
app, credential file or existing skill is changed during development tests.

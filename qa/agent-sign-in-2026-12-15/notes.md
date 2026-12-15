# Agent sign-in checks on December 15

## What worked on the installed Mac

Build 130 uses the protected service at version 0.8.0. Codex and Claude Code each discovered four accounts, including examples. Both installed launchers returned **COMPLETED**, **live** and **authenticated** for the approved Betterloop status check. Codex submitted a one-step task and Claude Code read back the completed result. The earlier [Chrome import](../betterloop-private-2026-11-02/acceptance.md) and permission were still usable. This proves live access. It does not establish that the site requested a fresh password or a second factor today.

Opening Account Access by display name during testing started the old per-user preview and replaced both launchers. They reported version 0.6.0 and three demo accounts. We closed the preview and preserved two verified duplicate public skill backups without overwriting earlier copies. The signed owner app at `/Library/Application Support/Account Access/owner.app` completed **Upgrade AI connection**. Both agents again returned 0.8.0 and four accounts. The same earlier task still returned 1/1 live. Overlapping requests under load returned temporary busy and unavailable states. A single serial retry per client completed live and authenticated on both. The preview remains on disk.

The installed **Connect Harel with email** screen selected the existing checked mailbox. Consent was off and sending disabled. No identity, phone number or code was entered. Harel has no grant yet. Namecheap and Lemon Squeezy remain paused. No mailbox credentials, browser stores or private authenticator material were inspected.

## What passed using controlled accounts

- [Launcher journey](../../tests/test_verification_journey.py) imported a synthetic password export through the review API. After session expiry the generated Codex launcher submitted one request through a local socket. The Claude Code launcher waited for all four results. Password, email, SMS and authenticator sign-ins completed again. Resubmitting returned the same result. Each factor was used twice and the approval records were unchanged. Direct and restarted-worker cases passed too.
- [Worker checks](../../tests/test_access.py) cover a queue with 20 paused sign-ins, approval replacement, interrupted recovery and a second worker racing a deferred retry. A pending challenge no longer prevents other jobs from advancing or prompts again after resolution.
- [Upgrade checks](../../tests/test_agent_setup.py) reproduced the failure when both preview backups already existed. The updated native upgrade helper retains identical public copies outside discovery only after confirming the protected client. Four cases pass, including refusal for changed backups on either host and an unconfirmed connection. The [maintenance path](../../tests/test_retain_duplicate_preview_skills.py) also preserves older copies.
- The Mac setup screen shows saved passwords, checked email and linked methods. A review found a Chrome session-transfer button pointing to an unavailable protected route. Both screens now hide it on protected installations and recheck before use. The [first screen](automatic-progress-880.png) and [remaining methods](automatic-methods-880.png) use synthetic data. Chrome password import is independent of session transfer.

## Full local CI

The full run of `bash scripts/ci-local.sh` on [dce945c](https://github.com/fainir/account-access/commit/dce945c3acbef05dd2fbb33df15d3fc294103f3e) finished with **zero failed stages**. The existing fixture browser directory supplied both full Chromium and its headless shell. No GitHub Actions ran. Logs are under `dist/local-ci-20261215T114911Z` on the build Mac.

- Python reported **5,239 passed, 5 skipped**. The separate commit check confirmed 105 tests, a clean worktree and the pushed revision.
- Both architectures passed. All 69 owner UI and 87 gateway checks passed, along with the desktop channel, browser bridge, mailbox callback, startup and update probes. The gateway used test peers. The updater probes reported no installed reads.
- The dependency audit, pins, lint and Python build passed. The default branch's 31 open alerts covered filelock and opentelemetry-api. The tested branch pins their patched versions 4.3.0 and 1.45.2. The installed service still needs the filelock update.

## Focused verification

The following runs overlap. Counts are reported separately.

| Test group | Result |
|---|---|
| Password import, Gmail, Harel setup and protocol, browser challenges, service startup, public example and agent setup | 360 passed |
| Access rules, worker recovery, browser sessions, provider verification and account context | 236 passed |
| Launcher journey, Harel SMS reuse, Lemon Squeezy challenge, authenticator import and setup | 71 passed |
| Harel SMS setup, routes, Messages and Harel UI | 37 passed |
| Agent setup, public backup handling, session guidance, managed client, launcher restrictions and installation | 205 passed, including four repeated-preview scenarios |
| Mac setup | 69 native groups passed, including light and dark status text contrast. The arm64 and x86_64 typechecks passed. |

An earlier test run had setup errors. A later run stopped after 273 passes when the SMS revocation fixture timed out. The affected groups passed separately and in the final full run without relaxing deadlines. The local CI input check confirmed 30 workflows with no automatic triggers.

## Release limits

The installed SauceDemo example stopped at a retired script (HTTP 404). In an isolated public-example run the corrected connector read six product names and prices on both the initial and repeat request. [Repair checks](../../tests/test_public_example_repair.py) limit updates to known old profiles. The installed example still needs the new connector and its reviewed update.

Build 131 predates these changes. It remains a [staged update](../harel-sms-2026-12-14/build131.md). Release testing is separate from normal agent use. A real first Harel email and automatically verified second sign-in, real SMS on a paired device, and the existing Google Authenticator transfer are still open. A Mac passkey prompt still requires its owner. No private MFA completion or public release is claimed.

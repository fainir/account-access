# Account Access on the existing Mac - December 16

## What changed

The agent can keep checking an accepted sign-in when a read times out or the local service briefly drops its connection. One retry uses a remaining polling window, up to three windows total. A stopped worker, denial or challenge ends the wait. An uncertain submission never triggers another login. A bad response cannot confirm a session or replace the accepted task ID.

## Installed Mac

- Before the update, both commands listed three approved live sites, including two paused connections. Codex requested live Betterloop status and got confirmation in 42.5 seconds. Claude Code checked the same task in 2.5 seconds.
- The new [offline update](../scripts/build_signin_companion.py) contained ten public files and was 15,457 bytes. Each file matched the reviewed source. A new temporary home with two test launchers accepted the update with just the installed Mac interpreter, without site packages, a checkout or a network connection.
- Both original sign-in commands matched the recognized previous version. The installed interpreter ran the archive under the ordinary Mac account. All eight new skill files matched the new release sources. A second run preserved inode, mode, length and modification time on those eight files, both Account Access launchers and both agent instruction files.
- Both agents still listed three sites and two pauses. Claude Code confirmed **live** Betterloop status in 137.8 seconds under load. Codex took 27.9 seconds to confirm the same task and reported that the result was historical. No second login was submitted for that task. No private session was deliberately expired. This timing is an observation, not a latency guarantee.

## Get the task ID before waiting

The 137.8-second result exposed a problem for agents with short tool limits. The command now supports `--start` to collect a task ID, `--poll` for one read and `--resume` for a longer wait. These options never change a website's permissions. A running task can only signal progress. The agent needs a completed, matching operation before confirming what happened.

Both hosts received the revised 15,990-byte archive through the installed Mac interpreter. All ten public source files matched. The same fresh-home, repeat-install and custom-file checks passed. Both real installations matched the updated files. A second update preserved metadata for the same twelve files.

On the installed service, Codex received an accepted Betterloop task in 61.1 seconds. Claude Code checked the original ID and received a running status in 40.8 seconds. Codex resumed it and received authenticated confirmation for that same task in 63.7 seconds. The final response marked the earlier result as historical. This proves one task across tools. Discovery and submission have their own latency and can still exceed a minute on a heavily loaded Mac.

An independent review identified two errors. A pending synchronous task could exit successfully, and a failed discovery during a follow-up could lose the original ID. Seven new tests reproduced these failures before the fix. Only a successful start can exit zero with a pending status. Follow-ups retain a validated ID on temporary discovery failure, without asserting a grant. The reviewer accepted both fixes.

## Controlled acceptance

The first 36 new tests passed together in 76.64 seconds. This covers the offline installer, response recovery and the Harel connector. These are separate from the tests of the installed Python wheel below. With short calls added, 132 focused checks passed. The reviewer then requested the two corrections above. The 48 recovery checks passed after both fixes. The exit tests were also extended to cover queued tasks.

The independent code judge accepted the final command update against all four checks. They covered the original task and permission, installation without reimport, the difference between controlled and personal data, and pending versus completed results. The full product review remains open for private verification and the protected service release.

- [Interruption and identity tests](../tests/test_signin_recovery.py) first reproduced a lost response. Independent review identified malformed replies losing the task ID, incomplete archive publication on disk failure and misleading installation confirmation. Added tests reproduced the failures. All 118 focused cases passed after the fixes. The reviewer accepted the changes.
- [Offline installation](../tests/test_signin_companion.py) uses isolated Codex, Claude Code or combined homes. It checks repeat installation, modified file refusal, interruption, revocation and two agents following a single service task. The installer verifies the command files. Only a completed account request establishes sign-in.
- [Two Harel tests](../tests/test_harel_agent_signin.py) passed through the actual commands with a fictional provider, TLS test mailbox and simulated phone relay. After native setup logic and expiry of each test session, one new delivery completed each sign-in. The service lost its first status reply in each test. Email used the default name. SMS used the exact enrolled account after email setup. The second client confirmed the same task, with one submission and unchanged source generation. No Harel website or private mailbox was contacted.
- The wheel and offline update matched in all nine shared files. A fresh Python environment outside the checkout passed dependency checks for 67 packages and [36 first-run and permission tests](../tests/test_signin_first_run.py) in 248.89 seconds. Two clean setups used a dedicated status permission and a summary permission. Each setup imported one synthetic Chrome export. Each agent completed fresh password, email, SMS and authenticator sign-ins after test sessions expired, for 16 total. Revocation stopped further use.

The revised wheel with short calls then passed the same 36 isolated checks in 225.35 seconds. Again, all 67 packages were compatible and the nine shared files matched the revised Mac archive.

## Mac release boundary

The owner app is still build 130. The installed app, broker and Python interpreter passed strict signature checks. The broker was running under the same process ID before and after the checks. The [existing 132 update](agent-sign-in-2026-12-15/build132.md#notarized-update) matched its reviewed digest, Apple signature, notarization, stapled ticket and a cache-independent Gatekeeper assessment. Installer parsed one selected choice. A temporary case-sensitive APFS image on internal storage passed all 37 [manifest tests](../tests/test_install_manifest.py), including the filename collision case. It was detached after testing.

The agent update requires no system installer or external drive. It does not update the protected service. The privileged 130-to-132 install, restart and rollback need an isolated macOS system with the exact predecessor. No such guest was available. Personal Harel email, carrier SMS and Google Authenticator verification remain untested. The public 0.7.4 preview is separate. The private 0.8.0 release remains in draft.

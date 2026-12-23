---
name: account-signin
description: Sign in to a connected website by name or check whether a website sign-in works. Use automatically with Account Access for sign-in requests in Codex or Claude Code.
---

Use the [local sign-in command](scripts/signin) by its absolute path. It discovers the host's approved Account Access operations and calls the installed Account Access launcher. For a request such as “Sign in to Betterloop”, run `scripts/signin betterloopai.com`. Supply only the website's exact host or a known service name. Never pass a full link containing a path, a query or credentials. This command cannot navigate to a supplied address.

- For a named site, use the command directly. A saved login marked `login_recovery_ready` can sign in on request even without an active session. Let the service try it. Never ask for setup again just because a session expired.
- To see which real sites can be tried now, run `scripts/signin --available`. For a requested site's missing entry, or to review examples and paused connections, use `scripts/signin --sites`. Both list approved routes without starting or verifying a login. After a large password import, `websites` holds the exact hosts by state. Use one of them as HOST. For a general account list, use Account Access with `accounts --brief`. Never guess between accounts or switch to another website.
- Stay with the requested account. Leave unrelated challenges paused. Never ask for enrollment on a different site, or an additional factor just for testing.
- If your tool may time out, use `scripts/signin HOST --start` for the initial request. Keep the returned task ID and follow it yourself with `scripts/signin HOST --resume TASK_ID`. For short calls, `scripts/signin HOST --poll TASK_ID` reads the same task once. Allow time between checks. A queued or running task is not proof of sign-in. Never start a second request to recover the first.
- A live `COMPLETED` response with `authenticated` true confirms the service's session. Other environments are examples. For follow-up work, use the Account Access skill and its permitted reads. The session stays in the service.
- If a task is still running or the wait was interrupted, check that same task with `scripts/signin HOST --resume TASK_ID`. A resumed result confirms only the prior task. Use a fresh request for a later login check. If submission is unconfirmed, do not automatically submit a duplicate.
- If the service reports an existing challenge, preserve it. Surface the local action only once. Never ask for a password, verification code, passkey or QR in chat.
- If access is unavailable, explain the specific limitation. Do not start another import, guess a different website, retry another factor, or ask for another login because a site lacks support.

---
name: account-signin
description: Sign in to a connected website by name or check whether a website sign-in works. Use automatically with Account Access for sign-in requests in Codex or Claude Code.
---

Use the [local sign-in command](scripts/signin) by its absolute path. It discovers the host's approved Account Access operations and calls the installed Account Access launcher. For a request such as “Sign in to Betterloop”, run `scripts/signin betterloopai.com`. Supply only the website's exact host or a known service name. Never pass a full link containing a path, a query or credentials. This command cannot navigate to a supplied address.

- For an unfamiliar site, run `scripts/signin --sites` once to see approved hosts and connection states without starting a login. Use an exact host or the unambiguous account handle the user intends. Never guess between accounts. A listing does not verify a session. Leave existing challenges paused.
- If your tool may time out, use `scripts/signin HOST --start` for the initial request. Keep the returned task ID and follow it yourself with `scripts/signin HOST --resume TASK_ID`. For short calls, `scripts/signin HOST --poll TASK_ID` reads the same task once. Allow time between checks. A queued or running task is not proof of sign-in. Never start a second request to recover the first.
- A live `COMPLETED` response with `authenticated` true confirms the service's session. Other environments are examples. For follow-up work, use the Account Access skill and its permitted reads. The session stays in the service.
- If a task is still running or the wait was interrupted, check that same task with `scripts/signin HOST --resume TASK_ID`. A resumed result confirms only the prior task. Use a fresh request for a later login check. If submission is unconfirmed, do not automatically submit a duplicate.
- If the service reports an existing challenge, preserve it. Surface the local action only once. Never ask for a password, verification code, passkey or QR in chat.
- If access is unavailable, explain the specific limitation. Do not start another import, guess a different website, retry another factor, or ask for another login because a site lacks support.

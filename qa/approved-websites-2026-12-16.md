# Agent sign-in on approved websites

## What counts as a sign-in

A saved account or a list of sites never proves authentication. The installed agent must submit a task on the approved site and receive a successful sign-in check. A resumed result describes that earlier task. The session remains inside Account Access. No test here signs in a personal Chrome tab.

## Which sites are eligible

[Discovery](../account_access/account_context.py) keeps the dedicated status permission when a connector defines it. If no status operation exists, the service prefers an approved session-only page or uses one unambiguous approved browser page on the login origin. Related scripts and resource hosts confer no authority. An unreviewed site in an export remains unsupported. The service projects only the authentication result before page fields are extracted.

The [service tests](../tests/test_approved_site_sessions.py) exercise approval changes after submission, stale configuration, ambiguous pages, unrelated hosts, malformed confirmation data, expiry, revocation and rollback. An older worker cannot mistake a queued authentication check for an ordinary read. The read and the session check cannot share a request key.

## Installed agent commands

The exact earlier pair of sign-in skills was recognized on this Mac. Updating both and running the installer a second time preserved the existing Account Access launchers. Both agents listed three live website routes with two existing challenges paused. A lookalike hostname was denied. The separate public shopping example has an inventory grant and no dedicated status operation on the installed version.

The first Betterloop status check outlasted the original polling window. The service audit reported completion at 15:16:01 local time. The test wrapper had discarded the task ID before inspecting the result. The amended [command](../integrations/account-signin/scripts/signin.py) follows the same task for up to three polling windows. It stops on a challenge and returns the ID if the task still needs time. The service also experienced a temporary discovery timeout under load. No duplicate login was requested during the pending task.

After the polling and discovery changes, Claude Code started a live Betterloop task by name. Codex checked that same ID by hostname, reported the earlier successful result and marked it historical. Codex then started a separate task by hostname. The two fresh tasks had distinct IDs and returned live authentication confirmed. These were direct calls to the installed launchers on build 130. They checked the service session without forcing logout, testing host model selection or requesting a new password. No challenge was retried on another site.

## Controlled sign-ins

The [two-agent test](../tests/test_site_signin.py) used the original four example website profiles, each with just a summary permission. One generated password export, one setup and expiry between clients led to eight fresh sign-ins. Two used a password alone, two used test email, two used test SMS and two used test authenticator verification. All eight saved results contained only the authenticated flag. The same task could be checked later without another login. Revocation blocked a new attempt.

## Packaged first setup

The final wheel under `dist/site-default-qa/approved-sites-guidance` matched six service and setup modules and four agent files. All 67 installed packages passed dependency checks in a temporary Python environment outside the checkout. Isolated Python verified the imported skill path. [First setup](../tests/test_signin_first_run.py) and [permission and migration tests](../tests/test_approved_site_sessions.py) passed 36 cases in 126 seconds.

Two independent clean setups covered a dedicated status permission and a summary permission respectively. Each imported one generated Chrome-format export and installed both commands in the original setup. Each produced eight fresh fixture logins across the two clients after clearing test sessions, for 16 total. The test clock adjustment touches only the example login cooldown. Unattended sign-in stopped after revocation.

## Service availability

The [discovery check](../tests/test_approved_site_sessions.py) counted one database connection across the example accounts. It also verified that the next lookup sees an expired permission, a new challenge, a changed profile and revocation. Authentication rechecks the permission separately. The installed service on 130 still uses its earlier lookup.

The command retries one read-only lookup after an unavailable service or timeout. A stopped worker returns a retryable result with the task ID. A pause, denial or device challenge does not trigger a retry. Controlled tests cover these cases, and the independent reviewer accepted the changes after the alias conflict, leftover repair files and stopped-worker result were fixed.

Lint passed. The first pushed revision for D49 through D52 passed 238 regression tests. The local dependency audit reported no known issues for the dependencies it could check. It skipped the unpublished project itself. The independent quality judge accepted the source change, with the signed release and real verification methods still unverified. The earlier full Mac run predates this increment.

## Plain-language sign-in

An independent agent was asked “Check whether I'm signed in to Betterloop.” The original instructions led it to use the direct launcher. It saw a busy account after a timeout. The service later recorded completion of the original read. The standalone installer now adds the sign-in instruction only beside an exact recognized earlier block. Both real hosts retained that entire block, all surrounding bytes and file permissions. A repeat installation left both instruction files unchanged. No execution rules were changed.

A new agent received the same request with no command name supplied. It selected the installed Account Sign-in launcher and reported a fresh completed live task with authenticated true. The independent run used the installed local tools. It does not establish automatic skill selection in every external agent host. The two host launchers were tested separately. Tests cover customized instructions, a damaged second host, non-default Codex home, size limits and migration to the newer native instructions without duplication.

## Release boundary

The installed protected service is build 130. The notarized 132 update also predates the new service discovery behavior. Installation and restart acceptance on an isolated system, a subsequent signed release containing the changes, and personal verification for Harel email, carrier SMS and Google Authenticator remain open. The release stays in draft. All tests of the new browser behavior use approved test profiles. No real codes, exports, passwords or private setup values were used by the test operator.

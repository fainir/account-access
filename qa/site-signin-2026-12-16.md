# Sign in by website after one setup

## Installed on December 16

The [installer](../scripts/install_site_signin.py) added the [Account Sign-in skill](../integrations/account-signin/SKILL.md) beside the protected Account Access launcher in both Codex and Claude Code. A second run verified the same files. Both installed skills passed validation. The owner app still reports build 130. No account or verification setup ran on the personal installation.

| Check | Observed result |
|---|---|
| Codex asked for a lookalike Betterloop hostname | Denied because no approved site matched |
| Codex asked for Betterloop by hostname | A new task completed with live authentication confirmed |
| Claude Code resumed the same task | The task ID matched. The response confirmed the prior result and marked it as historical |
| Claude Code asked for Betterloop by name | A different task completed with live authentication confirmed |

Both clients used their own installed launcher. These calls verified a live service session. They did not force a password prompt, clear personal sessions, or sign in a separate browser. No requests went to the two paused sites or Harel. The commands were invoked directly. Automatic skill selection in a new conversation has not been observed.

## Controlled end-to-end checks

The [54 website tests](../tests/test_site_signin.py) passed. One generated Chrome-format import and one enrollment of each simulated factor supported eight fresh sign-ins. The test cleared only the example provider's sessions between agents. Both clients completed password, mailbox, SMS and authenticator checks. The provider recorded eight logins, two emails, two SMS codes and two authenticator validations. Resuming an earlier task did not add a login. Revocation denied the next request.

The test used local example providers, temporary skills, the real service socket, native browser runtime and the agent command. The synthetic fixture advances its saved attempt time between rounds. The product's retry interval is unchanged. Real carrier delivery, personal Harel email and a personal authenticator transfer are still unverified.

## First setup and repair

The [first-run checks](../tests/test_signin_first_run.py) start with empty agent homes and existing user preferences. The native helper and portable setup both install Account Access and Account Sign-in. No separate installer runs in those tests. The script for earlier releases still verified both existing copies on this Mac.

Independent review reproduced three problems. Repair now replaces a missing command exclusively after checking the remaining files. An interrupted second publication restores the first host. A failed final receipt restores both agents' prior instructions and rules. A concurrent user edit survives rollback. The independent migration retest retained the two previous connections and passed on retry.

On the revised source, 279 tests passed across first setup, automatic sessions, agent setup and upgrade, service installation, managed clients, duplicate previews, website sign-in and agent guard checks. The separate first-setup browser test also passed. A single simulated Chrome import led to eight authenticated sign-ins across the two clients after session loss. The broker refused the next request after revocation. These 280 checks overlap the larger release suite.

## Installed read-back

The original external 95-second timer expired during load. The approved service audit showed a blocked status check followed by completion. With time to return the result, both installed agents independently confirmed live authenticated Betterloop access again. No personal session was reset.

Build 130 still passes strict signature verification. The existing 132 installer matched the [accepted update](agent-sign-in-2026-12-15/build132.md#notarized-update) byte for byte. The installer signature, stapled ticket and Gatekeeper checks passed again. Neither signed build includes automatic installation of the new command. The packaged Python checks below cover the next source version.

## Clean wheel

The wheel from `dist/site-default-qa/ci/build` contained all four sign-in assets and matched the six reviewed modules for discovery, installation, repair and agent instructions. An empty temporary home received a new Python environment, the offline locked dependencies with hashes and that wheel. The dependency check passed for 67 installed packages. Python isolated mode confirmed the loaded skill belonged to the new environment. Only the fixture and [test module](../tests/test_signin_first_run.py) were copied into the empty directory.

All 21 tests passed in 23.64 seconds. The two installed commands completed the eight fresh controlled sign-ins and a denial after revocation. No prior client setup, separate sign-in installer or real account data was used. This exercises the packaged Python helper independently of macOS Installer.

## Local release checks

The first local run had 5,352 passes, five skips and one 10-second timeout in the Claude refusal check. [The QA command](../scripts/agent_verification_smoke.py) now defers browser and service imports until both agents' preflight rules are satisfied. In the focused rerun all 111 guard and evidence checks passed. The Claude refusal took 0.39 seconds with the original deadline.

The Mac stopped accepting writes during native compilation. [Local CI](../scripts/ci-local.sh) now releases the other architecture's temporary compiler modules before building for the host. Both Intel and Apple silicon type checks passed, along with 69 UI and 87 gateway checks, the desktop channel, browser bridge, mailbox callback and optimized startup. The last updater probe exited 120 under renewed disk pressure. It passed in isolation with more space. All three updater reports recorded `PASSED`, `installed_reads: false` and `production_ready: false`. The gateway used test peers. The native results are in `dist/site-default-qa/native` and `dist/site-default-qa/owner-probe` on the build Mac. No hosted workflow was started.

Independent review found that an earlier version could misreport a resumed result, lose the task ID on interruption and infer a legacy connection after its configuration changed. Regression tests cover these fixes. Review also checked that the additive installer refuses conflicts, unsafe permissions and linked launchers.

## Coverage

The command only requests an approved browser status operation. On build 130, it checks known built-in account handles and exact public operation descriptions. [Updated service discovery](../account_access/account_context.py) also provides exact origins for approved status operations. That service change passed fixture tests and is outside the signed 132 image. Public installation and restart acceptance remain under D37.

Follow [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454.html) for origin comparison and [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) for permission checks. User input identifies a registered website. It never supplies a navigation target to the browser.

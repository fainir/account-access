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

Independent review found that an earlier version could misreport a resumed result, lose the task ID on interruption and infer a legacy connection after its configuration changed. Regression tests cover these fixes. Review also checked that the additive installer refuses conflicts, unsafe permissions and linked launchers.

## Coverage

The command only requests an approved browser status operation. On build 130, it checks known built-in account handles and exact public operation descriptions. [Updated service discovery](../account_access/account_context.py) also provides exact origins for approved status operations. That service change passed fixture tests and is outside the signed 132 image. Public installation and restart acceptance remain under D37.

Follow [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454.html) for origin comparison and [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) for permission checks. User input identifies a registered website. It never supplies a navigation target to the browser.

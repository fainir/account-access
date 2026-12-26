# Account Access 0.8.0 build 144 for a new Mac

December 24, 2026. The package was built from `d65e7ab` with the signed 144 program image that
[runs on the owner's Mac](website-signin-2026-12-22.md#installed-144). It is not signed.

| Check | Result |
| --- | --- |
| Unsigned package | `dist/agent-signin-release144/fresh-check-144/Account-Access-arm64-unsigned.pkg` |
| SHA-256 | `13e008d005c05802a8bbf62ffb708aaba1adce4ffcd7f55978302f405ab17eb6` |
| [Offline review](../scripts/review_first_installer.py) | all 27,581 entries match |
| [Empty-folder exercise](../scripts/check_clean_install.py), `--candidate-144` | one setup, 8 test sign-ins, 2 worker restarts, a repair with waiting tasks and a revocation, in under 3 minutes |

It is signed once a real website sign-in has completed on the installed build 144, so the owner signs one
installer for new Macs and not two.

## Not covered

- Registration by the macOS Installer and a repair on a separate clean Mac (F10).
- The production vault and real verification codes.

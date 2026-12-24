# Account Access 0.8.0 build 142 for a new Mac

December 24, 2026. The package was built from `cfaebf6` with the signed 142 program image that
[runs on the owner's Mac](website-signin-2026-12-22.md#installed-142). It is not signed.

| Check | Result |
| --- | --- |
| Unsigned package | `dist/agent-signin-release142/fresh-check-142/Account-Access-arm64-unsigned.pkg` |
| SHA-256 | `6fd9f215c4ceafc2ce13f0feb4c80e375a758b4393b7551cb25f313a710ad217` |
| [Offline review](../scripts/review_first_installer.py) | all 27,581 entries match |
| [Empty-folder exercise](../scripts/check_clean_install.py), `--candidate-142` | one setup, 8 test sign-ins, 2 worker restarts, a repair with waiting tasks and a revocation, in about 5 minutes |

It stays unsigned on purpose. The next Mac build carries
[D102](website-signin-2026-12-22.md#namecheap-refuses-automated-browsers), and its package replaces this
one. That way the owner signs the installer for new Macs once.

## Not covered

- Registration by the macOS Installer and a repair on a separate clean Mac (F10).
- The production vault and real verification codes.

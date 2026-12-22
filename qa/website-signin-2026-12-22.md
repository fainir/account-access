# Sign in to websites from a password export

Source checks on 22 December 2026. This is not in the installed build 138.

## What changed

A password export used to work only for a few built-in connections and for
websites with one fixed form address. Now the owner selects any public website
in the export and an agent can ask for its sign-in. The rules are in
[Import saved passwords](../docs/password-import.md#your-other-websites).

![Choose websites](website-signin/import.png)
![Review a stopped website](website-signin/review.png)
![Connect a verification method](website-signin/method.png)

## Security review

An independent reviewer read the first version and rejected it. Each finding was
fixed and has a test in [test_website_login.py](../tests/test_website_login.py) or
[test_website_rules.py](../tests/test_website_rules.py).

| Finding | Fix |
| --- | --- |
| A hostile script could keep a copy of the password in the website's storage and send it from the next page | The browser stays sealed for good after typing, and every browser that opens a saved session starts sealed |
| Two ways out while the password was on the page | Only approved addresses are reachable. Known files are replayed from memory |
| Shared workers skip the page rules | Every connection passes [one local gate](../account_access/website_gate.py), and shared workers are off |
| A page that never returns control could hold the shared worker | The browser is ended after five minutes |
| A lost answer could repeat a password every few minutes | It stops for the owner after the first attempt |
| A slow page or a "choose a method" page could count as signed in | The page must finish and answer differently from a stranger's visit |
| A suggested mail sender could be a public suffix such as `co.il` | Shared domains and public mail providers are refused |
| The page chooses the address the owner is asked to approve | The screen says when it is a different website |

The same reviewer read the fixed version, found no remaining way for a page to send
a password or code to an unapproved address, and named six smaller points. All six
are fixed: a sign-out link on a verification page no longer proves a sign-in, an
empty page without its scripts is not accepted, services that give every customer
their own host are treated as different websites, a page that never finishes stops
for the owner after two tries, an interrupted attempt is never repeated before its
owner has seen it, and the gate keeps fewer connections than the service's file limit.

The leak test was run with each protection removed. It failed every time, so it
does detect a leak. The one exception is expected: with shared workers on, the
gate alone still blocked them.

| Protection removed | Result |
| --- | --- |
| Sealed check of the new session | leak detected |
| Page rules and gate | leak detected |
| Gate and the shared worker switch | leak detected, also through Chromium prefetch |
| WebRTC restriction | leak detected |
| Shared worker switch only | still blocked by the gate |

The same finding shows why page rules are not enough on their own: Chromium
prefetch reached the outside server while every page rule was active.

## Results

- 33 sign-in cases against local websites: native and script-drawn forms, two-step
  names, six-box codes, authenticator, SMS, a separate login server, redirects,
  hostile scripts, frozen pages and interrupted sign-ins.
- 100 websites imported at once in under a second with 256 open files, the limit
  macOS gives a background service.
- Fingerprints of all ten built-in connections match build 138, so an update keeps
  existing permissions and sessions. Settings saved by the new code are readable by
  the 138 code until an extra address is approved, so an installer rollback is safe.
- 76 native screen groups and 93 signed-gateway checks.
- Twelve public login pages opened through the gate. Nothing was typed. Eight were
  recognized. WordPress.com, GitLab and Bitbucket refused automated browsers.
  Wikipedia moved its login to another address, which needs the owner's approval.

- The full local run passed all 28 stages on `1fa551f`: 5,977 tests, 6 skipped, and
  the native checks for both processor types with warnings as errors.

## Build 139

The Mac app and program file were built from `1fa551f`. The program file is the same
on a second build. The app has both processor types and its bundle check passes.
Nothing is signed for release yet.

- All 120 website checks passed with the Python 3.12, libraries and browser of the
  signed 138 image. The other tests run on Python 3.13, so this is a separate check.
- An unsigned rehearsal put the new app into a copy of the 138 image. The
  [update rules](../macos/direct_runtime_upgrade_plan.py) accept it: 27 changed files,
  5 of them new, all program files. The changed settings file needs no extra step.
- The installation folder on this Mac still has the identity recorded for 138.
- The [publisher](../scripts/build_signin_update_image.py) repeats the packaged browser,
  phone, standard website and added website checks before it shows the approval. An
  approval for another build, or an incomplete run, [cannot sign it](../tests/test_signin_release139.py).

Still open: the owner's signature, the installer, Apple's check and the installation.

## Defect found in build 138

A page that opens a live connection can freeze the shared browser worker in the
installed build. The cause is fixed in [browser.py](../account_access/browser.py) with a
regression test. It reaches the Mac with the next build.

## Not covered

No real account was used with this engine. A real Gmail code, SMS code and
authenticator sign-in, an expired real session and a clean second Mac remain open.

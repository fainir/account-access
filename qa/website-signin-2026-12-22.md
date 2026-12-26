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


- All 120 website checks passed with the Python 3.12, libraries and browser of the
  signed 138 image. The other tests run on Python 3.13, so this is a separate check.
- An unsigned rehearsal put the new app into a copy of the 138 image. The
  [update rules](../macos/direct_runtime_upgrade_plan.py) accept it: 27 changed files,
  5 of them new, all program files. The changed settings file needs no extra step.
- The installation folder on this Mac still has the identity recorded for 138.
- The [publisher](../scripts/build_signin_update_image.py) repeats the packaged browser,
  phone, standard website and added website checks before it shows the approval. An
  approval for another build, or an incomplete run, [cannot sign it](../tests/test_signin_release139.py).

## Signed 139 update

The owner approved the app at 00:02 on December 23 and the installer a few minutes
later, each in its own window. The publisher first repeated 180 checks inside the
packaged app: 15 phone recovery, 45 standard website and 120 added website checks,
next to the browser, restart and agent journeys. All used temporary accounts.

| File | Value |
| --- | --- |
| Update for a Mac on 138 | `Account-Access-0.8.0-build-139-update-from-138.pkg`, 6,452,449 bytes |
| SHA-256 | `ea5854cfcad398449485a557901cd3cfffc8184a51fc0b8b1855042064dd9eae` |
| Apple submission | `aa740f83-3543-4a93-8618-8ad4f8168199`, Accepted |
| Program image | `b517f4d10cf1eb9ada95134571487395fddc90d49c62b403fb15d1f05bdd6527` |
| Update plan | `793fe96be89631ce993ddbd42ff682ba5520d5822673a2409d4d02fa9f8c9c8a`, 12 operations, 28 files |
| Source | `3a4bd4d`, program from `1fa551f` |

- The delivered copy passed the signature, ticket and Gatekeeper checks.
- All three native probes passed, including 72 runtime checks. The native check of the
  package's own files passed against the 12 operations and 28 changes.
- The [pre-install check](../scripts/check_signin_upgrade.py) matched every public file,
  both signatures and the running service on this Mac to 138. The app was closed.
- Both agents have the helper that recognizes 139 and reported `READY` on 138.

The package, helper, baseline, plan and source are in the `release-139` delivery folder
outside the checkout. Do not sign or submit this update again. The installer for new
Macs waits until 139 has signed in to a real website on this Mac, so a fix found there
does not need a second approval.

## Installed 139

The owner installed the update on December 23. The package script finished at 11:09:19
with `"checkpoint":"complete"` and the Mac started again at 11:11:18.

| Check after the restart | Result |
| --- | --- |
| Installed build, every public file and signature against the signed release | 139, matched |
| Support folder and app link identity | same as before the update |
| Background service | expected program running |
| Codex and Claude Code helper | both `READY` |
| Live Betterloop check with the saved session, task `983df8bf666b3331e6103d5373404601` | completed, started by one agent copy and followed by the other |
| App | opens on 139; three saved passwords and the checked mailbox are still there; **Add a website** is shown |

The live check reused a saved session, so it does not show a fresh sign-in. No password
was entered and no account was changed.

The owner then opened a real Chrome export in the installed app. It listed 686 logins for
ordinary websites and left out 137 that cannot be added. Nothing was selected in advance.
One login was imported and both the app and the agent command showed it as ready to sign
in on request. It was the wrong site, so its sign-in was cancelled before it started. No
request was sent to that website. The intended site was Betterloop, which has its own
connection and completed another live check under heavy load.

Still open: a first real website with the new sign-in. Betterloop does not cover this.

## Defect found in build 138

A page that opens a live connection can freeze the shared browser worker in the
build 138. The cause is fixed in [browser.py](../account_access/browser.py) with a
regression test. Build 139 brought the fix to this Mac.

## Removing a website

The owner asked to remove the mistaken import from installed 139. **Forget saved login**
deleted the login and session. Both agent commands then refused the website with
`connection_unavailable`. An empty entry with its name stayed in the app, and 139 has no
button that removes it.

The next build adds **Remove this website** to every added website. It deletes the login,
session, code connections, agent permission and entry in one step, after a screen that
names the website. The older confirmation now names its account too. Two records stay:
the time of the last attempt, so adding the website again cannot skip the wait between
sign-ins, and the number of removals, so an older task cannot sign in to a website that
was added again.

An independent check of the first version failed it. All of these are fixed and tested:

- An older task waiting to retry signed in after the website was removed and imported
  again. Tasks from before the removal are now refused. Schedules that use it stop.
- Diagnostics, attempt markers and an opened export preview with the password remained.
- A password or permission change that waited behind a removal could leave an orphan.

The check also led to an older fault, present in 139: an export that was opened but not
imported stayed encrypted in the vault after its time ended, until the next preview. The
service now deletes expired previews by itself, within about 30 seconds.

Each of six protections was switched off in a copy, and a test failed every time.

A second round by the same reviewer found no serious break, only small edges. Closed and
tested: a changed Mac clock could revive an old task or block a new one, so a removal
count replaced the comparison of times; a task or schedule accepted at the same moment as
a removal is now refused; a damaged preview record cannot stop the worker. The app now
explains an import that expired. Kept on purpose: an export opened during a removal stays
available, and is deleted when its time ends like any other.

| Check | Result |
| --- | --- |
| Removal, refusals, interruption, old tasks, races, re-adding and expired previews, `tests/test_website_rules.py` | passed |
| Related import, owner, worker and site tests | 453 passed |
| Screens, 76 groups, including review, cancel, confirm and the exact request | passed |
| Native gateway with the new route, 94 checks | passed |

## One import for every website

On 139 one import takes at most 100 websites and lists 60. The owner's export has 686, so
"import once" meant seven exports and seven approvals. Measuring a full export also showed
that the owner screens would stop loading: the accounts screen needed over 60 seconds for
700 websites and the app waits 35.

The next build changes this:

- **Select all websites** takes every website in the export, or every one a search finds.
  Nothing is preselected, and the screen says that banks and private services are included.
- One import saves up to 2,000 websites together. If saving fails, nothing stays behind.
  Only a Mac that loses power in the last instant can keep names without logins. Importing
  the same file again completes them.
- A website with several logins gets one. Importing again keeps the login already in use
  and its session. **Select all** never replaces it. A row that would says so.
- An opened export stays open for 30 minutes instead of 10, to leave time for a review.
- More than five websites share one searchable list. A website that stopped keeps a card.
- The website sign-in command lists exact website names by state, not one entry each.

Measured on this Mac while other work kept it very busy, with made-up websites:

| Step | Before | Now |
| --- | --- | --- |
| Accounts screen data, 700 websites | over 60 s | about 0.5 s for 400 under a profiler |
| Save 700 websites | not possible | 0.6 s |
| Save 2,000 websites | not possible | 2.1 s |
| Agent website list, 700 websites | 362 KB | under 20 KB |

An independent check failed the first version. All of its points are fixed and tested:

- An older password link stopped the whole app from loading. It is completed first now.
- The agent command that shipped with 138 and 139 was not recognized, so it could not be
  upgraded, and it would have lost every imported website. Both are fixed.
- An import with hundreds of authenticator keys ran out of open files.
- **Select all** replaced a saved login when the export held only a different one.
- A failed save left websites without logins. The earlier settings now return.
- Website names with an underscore could not be used by name.

## One mailbox for every website

"Connect Gmail once" was also not true for ordinary websites: each one that emails a code
needed its own approval. The next build asks once. After that, a website that asks for an
emailed code gets the chosen mailbox by itself, and still accepts only a sign-in code from
its own domain. The choice can be stopped at any time without another approval.

A second independent check failed the first version of this too. Fixed and tested:

- **Stop using this mailbox** stopped only new websites. Every website that uses the choice
  now checks it each time it reads mail, so stopping it stops all of them at once.
- The choice followed the mailbox slot, not the address. Another address, server or Google
  authorization now needs a new choice.
- A website on a domain that unrelated owners share could accept mail for its neighbours. An
  unreviewed website now reads only from its exact host. Usual page names such as `www`,
  `login` and `accounts` also give their parent domain. A page name registered directly under
  a regional ending such as `tokyo.jp` is a known remainder.
- Many waiting websites could outlast the app's time limit. The app now gets its answer after
  about 5 seconds and the service connects the rest.
- A lock conflict of a few seconds stopped a website until its owner acted. The service now
  tries again by itself.
- A stop, or the owner's own mailbox for one website, now wins over a connection in progress.
- An old request could outlive the other way to remove a website. Both ways now end it.

A third check found two more, on ordinary paths:

- A database error while the service connected a mailbox could disable that website for the
  agents until it was imported again. The settings and the records are now saved together,
  and an error in either leaves both as they were.
- After a change to another mailbox, websites that used the earlier one stayed disconnected.
  The service now moves them, a few seconds of work at a time.

The fourth check accepted it. Its one remaining point is fixed too: going back after an error
no longer needs free disk space.

| Check of this version | Result |
|---|---|
| Website rules, imports, removal and the mailbox choice | 138 passed |
| Mac app screens | 77 passed, with 700 websites |
| Owner gateway, compiled and run | 96 passed |

| Full local check of `796ebc8` | Every build and native stage passed. About 6,040 tests passed and 7 ran out of time on a busy Mac |
| Those 7 tests, run by themselves | 7 passed. Their waits are longer now |
| Dry run of the update from 139 | Accepted. 23 program files change |

Real mail, a real website sign-in and the packaged update are separate checks and still open.

This work found one more gap. When the owner connected what a sign-in waited for, the
agent's waiting request was refused with `owner_configuration_changed`. The same request
now continues, only through changes the owner approved for that website.

SMS still needs its own setup for each website, because the phone app forwards one exact
message pattern at a time.

## Signed 140 update

The owner approved the app at 19:05 on December 23 and the installer at about 19:13, each
in its own window. The publisher first repeated 231 checks inside the packaged app: 15 phone
recovery, 45 standard website and 171 added website checks, next to the browser, restart and
agent journeys. All used temporary accounts.

| File | Value |
| --- | --- |
| Update for a Mac on 139 | `Account-Access-0.8.0-build-140-update-from-139.pkg`, 6,502,565 bytes |
| SHA-256 | `36ac0cbc47416241d7c918c6631b4673eb41b860790b0c51cb665ff3929b2542` |
| Apple submission | `8dd82cbd-f8ef-4d2b-ab5a-b036f82d2fa5`, Accepted |
| Program image | `50e34c5feb6a9c52342b7405cb459ee7e1e397f4ad3f00df4457fa02710a5cdf` |
| Update plan | `14717d4150d1fe7f1012fbd0903ec8c198bba32ea67bb2f27efb196394e75337`, 12 operations, 24 files |
| Source | `1b8881d`, program from `2090031` |

- The delivered copy passed the signature, ticket and Gatekeeper checks.
- All three native probes passed, including 72 runtime checks. The native check of the
  package's own files passed against the 12 operations and 24 changes.
- The [pre-install check](../scripts/check_signin_upgrade.py) matched every public file,
  both signatures and the running service on this Mac to 139. The app was closed.
- After the restart, run the same check with
  `--after 64fdaa51-cdb0-425a-ab60-e46c12c06242 928234084 556369026`.
- Both agents have the startup helper and the sign-in command files of 140, and reported
  `READY` on 139. The helper alone was not enough: 140 changes the command files too, so
  the helper refused the 139 files until it was run once. The [guide](../docs/mac-agent-setup.md)
  now says so.
- This exact package has not run on a copy of the Mac. The native probes test update and
  rollback with synthetic files.

The package, helper, baseline, plan and source are in the `release-140` delivery folder
outside the checkout. Do not sign or submit this update again.

## Installed 140

The owner installed the update on December 23. The package script finished at 19:56:16
with `"checkpoint":"complete"` and the Mac started again at 19:57:45.

| Check after the restart | Result |
| --- | --- |
| Installed build, every public file and signature against the signed release | 140, matched |
| Support folder and app link identity | same as before the update |
| Background service | expected program running |
| Codex and Claude Code | both `READY` at 20:21, after the slow start below |
| Live Betterloop sign-in | `COMPLETED`, one task followed by both agents |
| Accounts screen | opens on 140, saved accounts and both AI tools shown |
| **Remove this website**, on the leftover entry | **refused**, the entry is still there |

**Defect: the installed service refuses the new website actions.** The service program checks
every request of the app against its own built-in list. The installed copy was signed on
December 14, before these actions existed, and the updates to 136 through 140 replaced the app
and the Python runtime but kept that program. On an installed Mac it refuses:

- removing a website,
- choosing one mailbox for every website,
- connecting a code method to an imported website, or allowing its new address,
- adding a website by its address, and
- an import of 624 or more websites at once: its limit is 65,536 bytes, and 686 need 72,102.

Signing in, reading the list, importing up to 623 websites and forgetting a login still work.
The tests missed it because they compile the service from the current source. No check compared
the program inside the signed image with the app. The app also had no words for this refusal.
Build 141 has to replace the program, and its image check has to refuse a service that does not
know every action of the app.

The service needed a second start. Other programs kept the Mac at a load above 300, and
the first start gave up at 20:13:18 in the phase `broker_domain`: it gives macOS 15
seconds to answer one question. macOS then started the service again by itself. This code
is the same in 139, so the update did not cause it.

## Build 141

Signed, accepted by Apple and [installed](#installed-141) on December 24. It replaces the three service
programs together with the app, so the installed service will know the website actions that
140 refuses.

| File | Value |
| --- | --- |
| Update for a Mac on 140 | `Account-Access-0.8.0-build-141-update-from-140.pkg`, 6,557,345 bytes |
| SHA-256 | `91263cfe92b4cbd79c95fdec54b1dc116fca7c0c1fd7dacdeda67a69878aa1ee` |
| Apple submission | `475d8d24-bc57-40ca-9522-5cf91bb459f1`, Accepted |
| Program image | `ef3b212f75709b74622fa9c69002063574bc4666c0c207a40a16fe6212442288` |
| Update plan | `1fab36d3291fd30e33a92c0ace10c7f578f2eee022ef170a6f2271df0d380ab2`, 15 operations, 26 files |
| Source | `7dc0672`, program from `2593bc7` |

| Check | Result |
| --- | --- |
| Whole test suite on `2593bc7` | 6,510 tests, in parts because the Mac ran out of disk space twice. Three failed while other programs kept the load above 100, and passed when their files ran again: `test_processes.py`, `test_setup_late_reply_ui.py` and `test_supervisor.py`. All three wait a fixed time for a process or a page |
| Lint, package build, Mac screens, gateway and launch stages | passed |
| Packaged app and service, before the signature | 635 checks: 15 phone recovery, 45 standard website, 575 website and code checks, next to the browser, restart and agent journeys. Repeated by the signing step |
| Service programs | two separate builds were identical, and each starts and refuses an ordinary user |
| Update, rollback and recovery | the four native checks passed on the final sources, with the 15 operations and 26 files of this plan |
| Installer and release tests | 1,286 passed, 2 skipped |
| Independent reviews | three rounds on the text message rules and one on the clean-up fix. The last ones found nothing that should hold 141 |

- The delivered copy passed the signature, ticket and Gatekeeper checks, and its files match the plan.
- The [pre-install check](../scripts/check_signin_upgrade.py) matched this Mac to 140, with the app closed.
  After the restart, run it with `--target 141 --after 2f1d187b-d3e1-4f6b-af95-038804163a18 928234084 556369026`.
- Both agents have the 141 startup helper and reported `READY` on 140.
- This exact package has not run on a copy of the Mac.

- **Text messages.** A code is used only when every sentence around it is about signing in, or
  is an ordinary warning. A payment, a reset or an account change in any sentence refuses it.
- **Slow first start.** The one question to macOS that gave up after 15 seconds on a very busy
  Mac now waits longer, counted without the time the Mac sleeps.
- **Password manager import.** The first full run failed two Bitwarden tests. macOS answers
  "not permitted" for a helper that is just shutting down, and the app took that for a failed
  clean-up. With real processes 72 of 135 good commands were refused before the fix and none of
  144 after it.

## Installed 141

The owner installed the update on December 24. The package script finished at 12:15:35 with
`"checkpoint":"complete"` and the Mac started again at 12:17:51.

| Check after the restart | Result |
| --- | --- |
| Installed build, every public file and signature against the signed release | 141, matched |
| Support folder and app link identity | same as before the update |
| Background service | expected program, still on its first start, at a load of up to 890 |
| Codex and Claude Code | both `READY` at 12:26 |
| Accounts screen | saved accounts and both AI tools shown |
| **Remove this website**, on the leftover entry that 140 refused | accepted. The entry is gone from the app and from both agents |
| **Verification** | offers the connected mailbox for every website |
| Live Betterloop sign-in | `COMPLETED`, one task started by one agent and followed by the other |

The app was opened before the worker was up and said that the protected app did not respond.
**Try again** worked as soon as the agents were ready, about 8 minutes after the restart.

### One import and the first real websites

| Check on installed 141 | Result |
| --- | --- |
| One import of a real export, by the owner | 482 websites saved with one approval. Both agents list all of them |
| Password file | moved out of its folder after the import |
| One mailbox for all websites, by the owner | **On for all your websites** |
| Accounts screen with 485 connections | opens, and lists a stopped website first |
| First ordinary website | stopped with `website_sign_in_unconfirmed` after about 60 seconds, with the login form still on the page |
| Second ordinary website | the website refused the saved login: `website_sign_in_rejected`. One try, and the login is kept |

No ordinary website has been signed in to yet. The second result is the expected answer to an old
password. The first is a gap. On a local copy of that public form, with invented logins, a saved
username that is not an email address gave the same stop: the field wants an email address, so the
browser never sent the form. A wrong password and a good login both ended correctly on the same
copy. The real saved username was not read, so this cause is the likely one, not a proven one.

Fixed in the source, for the next build:

- When the browser refuses the form because of its username field, the sign-in now stops within
  seconds with `website_username_not_accepted`. Importing the right login ends that stop. The first
  version predicted the refusal. An independent review showed that pages which send their form with
  their own code would then stop too, so the app now listens for the browser's own answer. The
  second review found pages that ask for that answer and send the login anyway, so the username is
  named only when no request at all left the page. Tests cover each of these pages.
- Both agents only said `existing_challenge`. The sign-in command now adds the service's own
  reason as `stopped_because`, also for a task that is read again later.

## Too slow on a busy Mac

Found on December 24 with the owner's Pixel. The phone read the pairing code and Android confirmed
the Mac, but the phone then said "Your Mac did not answer". The port was open and a request without
a token was refused in 0.2 seconds. At the same time the app's own screen gave up after 35 seconds,
and a plain list of accounts took both agents 11 to 33 seconds. The Mac's load was 23 to 40.

| Question | Measured |
| --- | --- |
| Is it the number of websites? | No. With 480 invented websites the list needs 0.2 seconds of processor time, the app's screen 0.7 and the phone's first answer 0.1 |
| How does macOS run the service? | Launchd job type `Background`: priority 4, the lowest. The worker inherits it |
| Does that explain it? | The same work, at normal and at background priority, under the same load: the phone's answer took 0.18 and 1.15 seconds, with the same processor time |
| What does the worker do when nothing is asked? | About 10% of one processor. It read and checked the whole list of websites again every second |

Fixed in the source, for the next build:

- **Priority.** The service replaces itself once, under the same process number, as an interactive
  service, and the worker inherits that. The installed job file stays the same, because every update
  checks it. A throwaway job with the same kind of launch file went from priority 4 to 37. It kept
  its process number and one start, and its socket and named service answered. If macOS refuses,
  the service continues as before.
- **Reading the list of websites.** The same bytes are now checked only once: 84 milliseconds
  before, 9 after, with 480 websites. Every caller still gets its own copy, and a changed or
  damaged file is never answered from memory.

## Namecheap

The owner chose Namecheap for the first real sign-in. Its earlier fixed connection runs without
JavaScript, cannot enter the code Namecheap emails for a new device, and had stopped on a
page outside its reviewed addresses. An anonymous look with the website sign-in found the
username, the password and the button, no bot check and status 200. Nothing was typed.

In the source, for the next build: Namecheap leaves the fixed list, so a new import adds it like any
other website. On a Mac that has the earlier connection its card offers **Use website sign-in**. After
the owner confirms, the saved login moves over with one permission, to sign in and confirm it, and the
earlier entry is erased. If saving fails, nothing changes. No real Namecheap sign-in was tried yet.

An independent review found no way to widen a permission or to reach a password. Its three points are
fixed and tested: the button appears only when a saved login can move, so a login that a password
manager keeps current keeps its old buttons. Adding the address by hand never moves a login. After a
power cut in the middle of the move, the service finishes it by itself and the owner reviews the AI's
access again. A second check by the same reviewer found nothing left that has to change.

## Build 142

Signed, accepted by Apple and [installed](#installed-142) on December 24. It replaces the app, the Python code and the three service programs. It answers in time on a busy Mac and signs in to [Namecheap](#namecheap) like any website.

| File | Value |
| --- | --- |
| Update for a Mac on 141 | `Account-Access-0.8.0-build-142-update-from-141.pkg`, 6,573,242 bytes |
| SHA-256 | `61e28802d0519410f0af9bd967410f5c129f2fa4d0c76e3ea4b110d97d9dc252` |
| Apple submission | `1f9307a8-6ead-4bc3-bd62-4654731acc15`, Accepted |
| Program image | `f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2` |
| Update plan | `c2ecaf1335e885807a6d8e973b84f68f69613d54d1223525adba65b140d31d10`, 15 operations, 24 files |
| Source | `5d87752`, program from `7a5188f` |

| Check | Result |
| --- | --- |
| Whole test suite on `7a5188f` | 6,545 passed and 6 skipped. One helper test needed more than its 5 seconds to start Node on the overloaded Mac, passed when run again and now has a longer limit. Lint, package build, 77 Mac screen groups, gateway and launch stages passed |
| Packaged app and service, before the signature | 642 checks: 15 phone recovery, 45 standard website, 582 website and code checks, next to the browser, restart and agent journeys. Repeated by the signing step |
| Service programs | two separate builds were identical |
| Update, rollback and recovery | the four native checks passed on the final sources, with the 15 operations and 24 files of this plan |
| Installer and release tests | 1,512 passed, 2 skipped |
| Independent review | two rounds on the Namecheap move. The second found nothing that should hold 142 |
| New screens | the Namecheap card and its confirmation were drawn from the app source and looked at. The button and its request are in the Mac screen checks |

- The delivered copy passed the signature, ticket and Gatekeeper checks, and its files match the plan.
- The [pre-install check](../scripts/check_signin_upgrade.py) matched this Mac to 141, with the app closed.
  After the restart, run it with `--target 142 --after 11dafd6e-2878-426d-b84c-60d798c20eea 928234084 556369026`.
- Both agents have the 142 startup helper and reported `READY` on 141.
- The files are in `release-142`, next to the earlier releases. This exact package has not run on a copy of the Mac.

## Installed 142

The owner installed the update on December 24. The package script finished at 14:50:15 with
`"checkpoint":"complete"` and the Mac started again at about 14:52.

| Check after the restart | Result |
| --- | --- |
| Installed build, every public file and signature against the signed release | 142, matched |
| Support folder and app link identity | same as before the update |
| Background service | expected program, still on its first start, at a load of up to 901 |
| Service priority | 31 to 37. Build 141 ran at 4 |
| Codex and Claude Code | both `READY` about 5 minutes after the start, 141 needed about 8 |
| Account list for an agent | 0.9 to 2.0 seconds at a load of 364, 486 entries. Build 141 took 11 to 33 seconds |
| Accounts screen | the Namecheap card offers **Use website sign-in**, and its confirmation reads as designed |

## Namecheap refuses automated browsers

On December 24 the owner confirmed **Use website sign-in** in the installed app. The saved login moved,
the earlier entry was gone and both agents saw Namecheap as an ordinary website. One agent then signed
in once. It stopped after 22 seconds with `website_sign_in_unconfirmed`. There was no second try.

The public login page, opened without an account and cut off from the network before invented text was
typed, gave the same stop:

1. The page keeps its **Sign in** button off until a background request brings a session key.
2. Cloudflare answers that request with a check for humans (`cf-mitigated: challenge`) in this browser.
3. The button stays off, so nothing is sent. The password did not leave the Mac and Namecheap saw no
   failed login.

Account Access does not work around a check for humans. The owner signs in to Namecheap in a browser.

Two defects came out of this. The fixes are in the source for the next build:

| Case | Build 142 | Now |
| --- | --- | --- |
| The check answers something the page waits for, such as a key or the whole form | "The website answered, but ...", or no form found | the website refuses automatic sign-in |
| The check answers the login, the name or the code itself | blames the password or the code | the website refuses automatic sign-in |
| A check and an answer both follow, and neither shows it is about the login | blames the password | not confirmed, without blame |
| The username is longer than its field | the form changed | the page does not accept the saved username |

The website's own answer always counts more than a check. A good login still completes, also when the
page first runs into the check and then sends its form normally, and an old password is still named.

An independent review of the first two versions found six shapes they judged wrongly, among them a login
that succeeded on the page's own second attempt. One rule now covers the name, the password and the
code, and each shape is a test. On the final code all 56 sign-in tests and 581 rule, phone and code
tests passed. The real Namecheap page, offline again, now gives `website_refused_automatic_login`.

## Codes for a login page with its own name

Checked before choosing the next website, without signing in. When a login page is on
`cloud.example.com`, build 142 accepts an emailed or texted code only for that exact name, although such
a code normally comes from `example.com`. The narrow rule protects services where each customer has a
name of their own. `www`, `login`, `account` and similar names already counted as the website's own.

The next build adds other names that websites reserve for themselves, such as `cloud`, `users`,
`myaccount`, `profile` and `manage`. Customer names, shared hosting and country endings keep the exact
rule. Until then a sign-in to such a page ends with `login_code_not_received`.

## GitHub asks for something else first

The owner asked for one GitHub sign-in on build 142 (December 24, task `4c2947daf4d1318d0598c3dd408cd6d2`).
The name and password step passed. GitHub then showed a second step that build 142 could not name, and the
sign-in stopped with `website_code_method_unknown`. Nothing was repeated.

The page itself was not saved, so its exact form is not known. The older GitHub connector in this
repository already names the addresses of that step: a passkey or security key page first, with
"Authenticator app" and "SMS" behind links and a "More options" button. On local copies, build 142 gives
exactly this stop for a security key page with such links, and for an authenticator page whose links name
other methods. A page that says "passkey" gives a different stop. All of them are handled now:

| Page after the password | Build 142 | Now |
| --- | --- | --- |
| Passkey, security key or phone approval first, codes offered as another way | stops | uses the page's own control for the connected authenticator, phone or mailbox |
| The same, with those ways behind "More options" | stops | opens them once |
| The phone is connected, but not yet for this website | stops | connects it, then continues, before any text is requested |
| A code page whose links name other methods | "without saying where it was sent" | links no longer count as the page's own words |
| Two phones, another website's link, account recovery, security settings, a check for humans | stops | still stops, and nothing is pressed |

The app presses only a control whose whole label names the way, such as "Authenticator app" or "Text me a
code". Nothing is pressed on account settings, next to a message box, or when a check for humans is shown.
One sign-in asks for at most one message, except that a plain link to the text message page may be
followed by that page's one send button when the page does not say that a text was already sent.

An independent reviewer went through four rounds and found 16 problems, all reproduced on local pages.
Among them: the first version could press "Disable authenticator app", ask for several texts, or read the
wrong kind of code from a link. Each is fixed and is now a case in the tests. The last round approved it.
On the final code all 85 sign-in tests and 174 page rule and diagnostics tests passed.

The page details that the app keeps for a stopped sign-in were also missing. The service skipped them for
`github.com`, a rule meant only for the older connector. Websites now keep them, including which ways the
page offered, and never its text.

## Not covered

No real account has completed a sign-in with this engine. A real Gmail code, SMS code and
authenticator sign-in, an expired real session and a clean second Mac remain open.

## Less work while nothing happens

On December 24 the installed 142 worker used about 14% of one processor over ten mostly idle minutes on a
busy Mac. An earlier note put it at about 2%. That reading had no stopped sign-ins, so it missed the cause:
every task that waits for the owner was locked, opened and decrypted each second, and each linked password
was written back each second.

A stopped task now rests until any stop is settled, and is looked at again at least once a minute. Linked
passwords are read in one look and nothing is written while none is due.

| One pass each second, 485 invented websites, processor time | Before | Now |
| --- | --- | --- |
| Nothing waiting | 21 ms | 14 ms |
| 20 stopped tasks | 209 ms | 23 ms |
| 20 stopped tasks and 20 linked passwords | 307 ms | 14 ms |

The tests show that the right task continues on the next pass after its stop is settled, also from another
connection, that a new task is not held up by 45 stopped ones, and that a due password link past the first
forty gets its turn. Removed links were first read wrongly. The existing password tests caught that before
the change was used. An independent reviewer approved the final version. The installed worker is measured
again after the next Mac update.

## Build 143

Build 143 brings the changes above to the Mac: a connected code when a website first asks for a passkey
(D104), the page details of every stopped website (D105), a named check for humans (D102), codes for the
whole website (D103) and a quiet background service (D106).

| Check on program commit `0e46745` | Result |
| --- | --- |
| Packaged build with its own Python and browser | sign-in, restart and both launchers; 15 SMS recovery, 45 setup and 638 website checks passed |
| Full local test run | 6,638 passed, 2 failed at a load of up to 198 with the disk almost full |
| Native checks | app screens, 97 gateway checks, both processor types and the three installer update probes passed |

Neither failed test found a wrong answer. One expected a second password read to succeed at once, where the
app correctly answers "busy" and tries again. The test now does the same, and passes with a deliberately
slow first read. In the other the browser could not start and the app answered "try again". It passed each
time alone and in the packaged run.

Installed build 142 was measured again on a calm Mac before the update: 5.8 seconds of processor time in
40 seconds, about 14% of one processor. Build 143 is compared with that number.

The owner signed the app and the three service programs on December 24 at 18:54. Before that, one signing
run stopped by itself: one website check failed at a load of 185. The next run passed all 638 checks and
the builder now names a failed check. The update from 142 changes 19 files in 15 steps. Its 122 installer
tests and the four native update and rollback probes passed on the signed files.

Apple accepted the update at 19:08. `Account-Access-0.8.0-build-143-update-from-142.pkg`, 6,589,045 bytes,
SHA-256 `c2eb4e3289df3311608579ce2180a87feafa173d8e52879d79cf9c937ab9e36c`, is stapled, trusted by
Gatekeeper and its expanded files passed the native update probe. Two builds of the agent helper were
identical. The installed build 142 matched its signed release right before the update. The after-restart
command with its values is in `release-143/baseline-142.txt`, next to the package.

## Installed 143

The owner installed the update on December 24 at 19:14 and restarted the Mac at 19:25.

| Check on the installed Mac | Result |
|---|---|
| Installer | its own script ended with `UPDATED_GUI_UNVERIFIED`, checkpoint complete; one run |
| Files | every file and signature matches the signed 143 release, the expected broker runs, a new boot session |
| After the restart | the worker started by itself and both agents were ready 4 minutes later, at a load above 500 |
| Agent helper | replaced with the 143 one; its command files are verified for Codex and Claude Code |
| Accounts | 485 connections and 479 websites on request, as before the update |
| Mailbox and phone | both still say "On for all your websites" |
| Work while idle | 1.20 s of processor time in 45 s and 1.12 s in 41 s, 2.7% of one processor. Build 142 used 14% |
| Stop reasons | the app names a different, fitting reason for each stopped website, and an agent gets the same one for GitHub |

One mistake was found on the screen. "Set up automatic sign-in" still offered "Connect my Android phone" while
the phone was connected for all websites, because it knew only phones paired for one account. On a Mac without a
phone that button led to a test pairing, not to the single one for all websites. The screen now shows the same
cards for the mailbox and the phone as Verification, and stays open after a choice (D107). The screen checks cover
no phone, a waiting phone, a phone away from its Wi-Fi and a connected one. They fail with the earlier screen.
This is in the source and not on the Mac yet.

## The owner's check never started

On December 24 the owner pressed **Check this sign-in now** for GitHub on installed 143. The app answered "This
account needs a sign-in check" and the page kept the reason from the earlier build.

| Question | Answer |
|---|---|
| Did GitHub get another password? | No. After a typed password the service waits until the owner has reviewed how it ended. The button did not count as that review, so the check stopped before the browser opened a page |
| Shown by a test? | Yes. With the 143 code the same press ends in `website_sign_in_unconfirmed` and the test website counts one login, not two |
| Only GitHub? | No. It affects every added website that stopped after its password. The first sign-in of a website does not use this button |
| Why was the message vague? | The app dropped the reason of an owner's check and showed a general sentence |

Now one press reviews exactly the stops that are on the screen and allows one more try. Its result replaces them. A
newer stop that the owner has not seen stays, and then nothing is typed. The check also keeps the page details and uses the connected phone or mailbox,
as a request from an agent does, and the app opens the website's page with the new reason (D108). GitHub's
second step is still unproven on a real sign-in.

An independent review of the first version found three problems, all fixed: a press on an old screen also approved
a newer stop, a check that failed without a stop looked like a success, and a press during another sign-in to the
same website was lost. Each case is a test now.

## The fifth real website asks for a human

On December 24 the owner approved one sign-in to a hosting website on installed 143. Its public login page had shown
no check for humans, and offline it sent the login only to its own address.

| Step | Result |
|---|---|
| Name and password | typed once. The website moved on to another page |
| Next page | no password, email or code field. The service saw a check for humans and stopped with `browser_captcha_required` |
| Time | 11 seconds from the request to the stop |
| Second try | none. The saved login is kept, and the app says to sign in in a browser |

The saved details do not say which sign of a check was seen, so a wrong detection cannot be ruled out here (D109).

**Real result so far:** five ordinary websites were tried once each and none completed. One had an old password, one did
not take the saved username, one refuses automated browsers, one asked for an unrecognised second step and one asked
for a human. The controlled websites pass. A login page without a check does not show that the next page has none.

## A login that worked was not recognised

On December 24 the owner approved one sign-in to a website of their own on installed 143. It stopped after 95 seconds
on a busy Mac with `website_sign_in_unconfirmed`. The public script of that website explains it:

| After a login there | What build 143 needs as proof |
|---|---|
| The address stays the same | another address than a visitor gets, or |
| **Sign out** is added to the page only while the account menu is open | a way to sign out somewhere in the page |

A wrong password would have been named as such, so the login very likely worked. This is not proven for the real
account: nobody looked inside it. A controlled website built the same way stops with the same reason in build 143.

The fix (D110) opens that menu, as a member would, and looks for a way to sign out. It opens a menu only when the page
marks it as one, names it after the account and has no second one like it. Without a way to sign out inside, the
answer stays unconfirmed.

The same look showed a second weakness. The signed-in page had to stay quiet for up to 12 seconds, within the same 15
seconds that it needs to load. A page that a visitor sees after more than about 5.5 seconds could therefore never
pass, and a check of a working session would have caused a needless new login. The quiet time now comes on top of the
time to load. On a calm Mac the public page of that website was quiet after 1.8 seconds, so the closed menu is the
main cause.

The first version of the fix was wrong. It accepted a full page that stopped asking for a login. The independent
review showed that a locked account, an error page, a "confirm your email" step and an expired session then counted
as signed in. Each of these is now a test.

One narrow limit stays, as before: a page that draws its account menu from saved data, while its server needs more
than four seconds to refuse an old session, can still read as signed in until the next check.

## Build 144

Build 144 brings three fixes to the Mac: the setup screen shows the connected phone and mailbox (D107), the
owner's **Check this sign-in now** really tries a stopped website again (D108), and a finished sign-in is
recognised through the page's own account menu (D110).

| Check on program commit `07522a8` | Result |
| --- | --- |
| Packaged build with its own Python and browser | sign-in, restart and both launchers; 15 SMS recovery, 45 setup and 649 website checks passed |
| Full local test run | 6,669 passed, none failed |
| Independent review of D110 | the first version was rejected; the fourth round approved the current one |

The owner signed the app and the three service programs on December 24 at 22:50. The signed copy matches the
tested one: its signature is valid, and the program, app and service hashes are the pinned ones. The update from
143 changes 19 files in 15 steps. Its installer tests and the four native update and rollback probes passed on the
signed files.

Apple accepted the update at 22:59. `Account-Access-0.8.0-build-144-update-from-143.pkg`, 6,596,239 bytes,
SHA-256 `bd001b498fd35302813e870be0f2ed5a394a6b92ea834f59e74146a7089f670b`, is stapled, trusted by
Gatekeeper and its expanded files passed the native update probe. Two builds of the agent helper were
identical. The installed build 143 matched its signed release right before the update. The after-restart
command with its values is in `release-144/baseline-143.txt`, next to the package.

## Installed 144

The owner installed the update on December 24 at 23:09 and restarted the Mac at 23:20.

| Check on the installed Mac | Result |
|---|---|
| Installer | its own script ended at 23:11 with `UPDATED_GUI_UNVERIFIED`, checkpoint complete; one run |
| Files | every file and signature matches the signed 144 release, the expected broker runs, a new boot session |
| After the restart | the worker started by itself and both agents were ready within 4 minutes |
| Agent helper | replaced with the 144 one; its command files are verified for Codex and Claude Code |
| Setup screen (D107) | the mailbox and the phone both say "On for all your websites"; it no longer offers to connect a phone |
| Accounts | 485 connections; the waiting sign-ins kept their tasks and reasons |
| Work while idle | 1.17 s of processor time in 40 s, about 3% of one processor, as in build 143 |

The owner's check (D108) and the account menu as proof (D110) still need one real sign-in each on this build.

## One authenticator import for every website

On December 25 the owner asked why anything has to be done for a single website. Passwords, the mailbox and the
phone are connected once. The authenticator was not, although this file and the ledger said so:

| Question | Answer before this change |
|---|---|
| Which websites did an authenticator import offer? | Only accounts whose authenticator was prepared one by one. An imported website was never on the list |
| Could the owner's phone deliver the export? | No. [Android blocks screenshots of it](https://github.com/jamie-mh/AuthenticatorPro/wiki/Importing-from-Google-Authenticator), and the app accepted only image files |
| What did one unusual key do? | It refused the whole export |
| What continued a website that had asked for a code? | A click on that website |

Now one review offers every website with a saved login (D111). A key whose own label names exactly one of them is
preselected. With several logins the saved username decides, and without one clear answer the owner chooses.
Nothing is saved before the approval, which saves everything or nothing. The export is read with the Mac's camera
(D112). A request that waited for a code finishes by itself. D109 is part of the same change: the saved details name
where a check for humans was seen.

| Check | Result |
|---|---|
| Imported websites in a real browser | a request stops at the code page, one import follows, and the same request completes. One password and one code are used, and no website is opened or prepared by hand. Also when the page does not say which code it wants |
| Changes during the review | a changed login, a removed website, a new address, another key or an expired review save nothing |
| A failure while saving | every website, key and permission stays as it was |
| 484 websites and 100 keys | review and approval take under half a second in the service; the review screen opens in under 3 seconds |
| Camera | a rendered phone screen with ten keys, turned, blurred and darker, is read from a 1920 x 1080 picture. Three QR codes are collected in any order, and a second export never mixes with the first |

An independent review tried to break the change and confirmed five defects. It found no way to type a password with
an unknown outcome again, no new agent access and no deadlock. All five are fixed and have a test:

| Defect | Now |
|---|---|
| A website that already had a working key was preselected for another key of the same service | it is only preselected for its own key. Another key is marked "replaces its key" and needs the owner's choice |
| A website that was signing in at that moment, or a declined approval, cost the whole scan | the same review comes back with every choice |
| The camera stayed on while the window was hidden | it stops when the window is minimised, hidden or closed, when the Mac sleeps, and after three minutes |
| The camera could open on another page after a late answer to the macOS question | only the page that asked can open it |
| A key of an unusual length refused the whole export | it is named and left out |

The same reviewer then confirmed all five fixes and found two smaller problems in them. A similar website could be
preselected for the key of a connected one, and a lost answer after a successful save looked like nothing was saved.
Both are fixed: connected websites still count when names are compared, and the scan is only kept after an answer
that proves nothing was saved.

The full local run on `262885b` passed 6,739 tests, every native check and both Mac processor types. One test failed: it
looks for an explanation next to every refusal, and two of them had moved into shared texts. The app was right. The
test now follows a shared text and still fails when one is missing.

Not proven yet: a real phone in front of the camera of a signed app, and a real website that asks for the
owner's authenticator. Both need build 145.

## One repeat after an unclear answer

On December 25 the owner allowed one automatic repeat, so that an unclear answer needs no click for one website.
The request itself waits a minute and signs in once more. The second unclear end waits for the owner.

A repeat can only do harm when the website refused the password. So it needs a sign that the website did not:

| What happened to the first try | Second try by itself |
|---|---|
| The website never answered the login: the connection dropped, a gateway said so (502, 504), or the same form is still there | one |
| The page offers to sign out, and the check after it found the sign-in form again or did not finish loading | one |
| The website asked for a code, and the code could not be fetched | one |
| The service ended before it saved how the try ended | one |
| Any other page or answer, also in words that nobody here knows, and other server errors | none |
| Words such as locked, wrong or "we emailed you", a status that says no, or a check for humans | none |
| An unclear stop from an earlier version, which cannot say why it stopped | none |

The service never types a password more than twice by itself. The count starts again only with a confirmed sign-in or a
step of the owner: a new login, an approved address, a method the owner connects for this website, or
**Check this sign-in now**. A phone or mailbox that connects by itself does not start it again. So a website that asks for
two kinds of codes, while neither is connected yet, can need one press of the owner.

Three rounds of independent review tried to break this, each on the version before it:

1. A third password after a phone connected by itself, a second one after a refusal the page rules did not know, and a
   repeat of earlier stops without a known reason. The first version listed what looks like a no. The next one lists what
   is known to be harmless.
2. An answer that was missed when its page hung at once, and server errors that can say no.
3. Up to four passwords, because the fix for the second round took a code page as proof of the password. A login sent
   in a header was not counted as answered. Ordinary help on a code page, such as "try again", stopped a harmless repeat.

All are fixed with tests. Known and accepted: if the service ends after a refusal and before it is saved, one repeat still
follows. A page that says "locked" in another language and also offers to sign out gets one repeat, because it already
accepted the password.

## A busy Mac gets more time

One of about 6,800 tests failed in the full check of December 25, while other work kept the Mac busy (load about 130). A finished
sign-in was reported as not confirmed. The test did not say why, so sign-ins ran on the slow cores next to other work, with
every limited browser call timed. 15 of 16 stopped, and none of them for a reason that needs the owner:

| Limit | What the owner would have seen |
|---|---|
| 3 seconds for the click on "Log in" | the sign-in form was not recognised, although no password was typed |
| 2 seconds before the click on the account menu | the sign-in could not be confirmed |
| 15 seconds for a page to show its form | the sign-in form was not recognised |

One click or field now has 10 seconds, and 5 to find out whether it can be pressed. The waits for a page also count how
often the program could look at it. A Mac that gets few looks waits up to four times as long. Other Macs wait as before,
except that a covered button is given up after 5 seconds instead of 2. The limit of two passwords does not change.

A page that hangs for four seconds under each click stops the earlier version and completes now. The same kind of load
could not be made again for a direct comparison: in two milder rounds both versions completed every sign-in.

An independent review of the change found that some pages send a password as soon as it is typed. The program then also
pressed their button, so the website got the same wrong password twice from one try. Earlier builds do that too. The answer
to the password's own request now decides:

| Answer to a password the page sent by itself | The button |
|---|---|
| A status that says no, or an error (4xx, 5xx), or none after 5 seconds | not pressed |
| Accepted, and the page then says no in words or shows something else | not pressed |
| Accepted, and the same form waits, as after a check that the password is fine so far | pressed |
| From a protection service, or cancelled by the page | pressed, as before |

An error of the website or its gateway no longer blames the saved password there. The sign-in is unclear, and a gateway
error gets the one repeat. Eleven such pages are tested. The earlier version fails seven of them. The first version of this
fix stopped four pages that worked, which a second look by the same reviewer found.

The same check found a test of the authenticator review that waited 0.05 seconds for the next screen. It now waits until the
screen changes, for at most 5 seconds. The app did not change.

## Build 145

Build 145 connects one authenticator export to every imported website (D111), reads it with the Mac's camera (D112),
saves where a check for humans was seen (D109) and tries an unclear sign-in once more by itself (D113).
It is built from `35220ad`. The owner signed it on December 26 at 08:34.

| Check | Result |
|---|---|
| Packaged build with its own Python and browser | sign-in, restart and both launchers; 15 SMS recovery, 45 setup and 807 website and authenticator checks passed |
| Permissions of the app | the camera only, with its reason. The background helper has none |
| Full local run on `bf6e689` | 6,811 tests and all other stages passed. 2 tests failed, a sign-in and a first setup with time limits. The Mac slept with its lid closed for an hour in that run. Both complete test files passed again on the same commit, the complete run was not repeated |
| Signed copy | matches the tested one, manifest `17ad7d71905b`. 11 programs have the publisher's signature |
| Changed files since 144 | 22, in 15 steps |
| Update from 144, rehearsed on copies with temporary accounts | 152 installer tests and four native update probes passed |
| Update package | approved by the owner and accepted by Apple on December 26 at 08:42, stapled, accepted by Gatekeeper, SHA-256 `f7e103f028ee`. Its contents passed the update check once more |
| Installed build 144 before the update | files, signatures and running service match the release |
| Not tested | a real phone in front of the camera, and a real website with the owner's authenticator |

## Installed 145

The owner installed the update on December 26 at 08:54 and restarted the Mac at 09:04.

| Check on the installed Mac | Result |
|---|---|
| Installer | its own script ended at 09:00 with `UPDATED_GUI_UNVERIFIED`, checkpoint complete; one run |
| Files | every file and signature matches the signed 145 release, the expected broker runs, a new boot session |
| After the restart | the Mac was very busy (load above 800). The worker started by itself and both agents were ready within 13 minutes |
| Accounts | 485 connections; GitHub's waiting request kept its task and reason |
| Work while idle | 1.38 s of processor time in 40 s, about 3% of one processor, as in build 144 |
| Setup screen | both AI tools connected, the mailbox and the phone "On for all your websites", one authenticator import for all websites with the camera button |

The agent helper of this release did not work at first. Build 145 changed one sentence of the sign-in instructions for
agents, and the helper did not know the version that builds 142 to 144 had installed. It left the files unchanged and said
so. No test had started from the files of those builds. The helper now knows that version, and a test installs the
files of every released build and updates them. It fails for 142, 143 and 144 without the fix. The corrected helper from
`8aa367b` updated Codex and Claude Code on this Mac. The app itself needs no new build, because its files are now current.

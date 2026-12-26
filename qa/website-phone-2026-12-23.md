# One phone pairing for the text message codes of every website (D96)

Not in build 140. It is part of [Mac build 141](website-signin-2026-12-22.md#build-141). It needs version 4 of the phone app, [signed on December 24](#phone-app-version-4) and not installed yet.

## What it does

- One pairing serves every website the owner added, and any exact message the owner approved.
- The phone sends only messages that look like a sign-in code. The Mac uses one only while a sign-in waits and only if it names that website.
- Every other word must be ordinary sign-in wording. A word that could be another company's name means no.
- The pairing counts as connected only after the phone itself answered. Stop ends it for every website, also for a sign-in that already waits.

## Checks on 23 December 2026

| Check | Result |
|---|---|
| `tests/test_website_phone.py` and `tests/test_standard_site.py`, final code | 250 passed |
| 19 related test files (phone recovery, SMS, Harel, factors, codes, owner state, website rules, journeys), final code | 607 passed |
| Full local CI on `ad5016a`, the final code | 28 stages passed, none failed. 6,274 tests passed, 6 skipped |
| Earlier: whole suite, on the copy before the last fixes to the message rule, certificate check and phone status | 6,169 passed, 27 failed |
| The 27 failures | 25 fail the same way without this work when tests use that temporary folder. 2 need the project history and committed code. In the default folder the 25 pass, and with the history one of the 2 passes. The other needs a commit |
| Phone app and its checks | compile |
| Message rules on Java | 39 passed. The Python tests also read the Java patterns and compare both |
| Mac app screens | 77 passed. The phone card was viewed in its normal and "another network" states |
| Native owner gateway, final code | 97 checks passed |
| Independent review | four rounds. The last one found nothing critical or high. Its three medium and five low findings were then fixed, and its own probes were run again. Nobody else has reviewed those last fixes |

## Phone app version 4

The owner approved the signature on December 24. Version 0.8.2 (4) updates the signed 0.8.1 file and is built from `2593bc7`.

| Check | Result |
|---|---|
| Android's `apksigner` and `aapt2` | same publisher certificate as 0.8.1, version code 4, no debug or test flag |
| File | 307,697 bytes, SHA-256 `eae1f7319301f2dfc4530cb33aebd1f302fa81de74483ba542b2ac41768f55d6` |
| Signing step with a throwaway key | versions 2, 3 and 4 in a row, 19 tests passed |
| Independent review of the signing step | three low points, all fixed before the signature |

It is not published.

### On the owner's phone

December 24, Pixel 10 with Android 17 (API 37), over USB:

| Check | Result |
|---|---|
| Update from version 3 | installed over it. The file on the phone equals the signed release, and notification access stayed on |
| Pairing | the owner scanned the Mac's code once. Android asked for the device confirmation, and the app then showed "Sign-in codes for all your websites" |
| First answer from the Mac | failed: "Your Mac did not answer". The Mac was [too slow while busy](website-signin-2026-12-22.md#too-slow-on-a-busy-mac) |
| A real text message | not tried yet |

## Known limits

- A bank that texts only "your verification code for" the waiting website, without naming itself, cannot be told apart.
- Unusual wording and most languages other than English and Hebrew supply nothing. Of the reviewer's 58 common wordings from a plain number, 40 work. For the rest the owner approves the exact message or types the code in the phone app.
- A company whose name is only ordinary sign-in words can still pass, for example a text that says "your Access code" beside the website's name.
- The pairing holds the Mac's network address. On another network the Mac says so, and the owner returns or pairs again.
- While the Mac is on another network, a waiting request opens the login page again about every four minutes. It types no password.

## Not tested

- That Android shows the full code to the app, sender names, delivery while locked, and that version 3 refuses the new QR.
- A real website and a real text message.

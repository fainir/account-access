# One phone pairing for the text message codes of every website (D96)

Source only. Not in build 140. It needs a new Mac build and version 4 of the phone app.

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

## Known limits

- A bank that texts only "your verification code for" the waiting website, without naming itself, cannot be told apart.
- Unusual wording and most languages other than English and Hebrew supply nothing. Of the reviewer's 58 common wordings from a plain number, 40 work. For the rest the owner approves the exact message or types the code in the phone app.
- A company whose name is only ordinary sign-in words can still pass, for example a text that says "your Access code" beside the website's name.
- The pairing holds the Mac's network address. On another network the Mac says so, and the owner returns or pairs again.
- While the Mac is on another network, a waiting request opens the login page again about every four minutes. It types no password.

## Not tested

- Any emulator or physical phone. Only a phone can prove Android 15 device confirmation, that Android shows the full code to the app, sender names, delivery while locked, and that version 3 refuses the new QR.
- A real website and a real text message.

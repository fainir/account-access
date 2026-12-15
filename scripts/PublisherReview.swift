// Local publisher UI. This program cannot sign, install or read keychain data.
import AppKit
import Darwin

let app = NSApplication.shared
guard app.setActivationPolicy(.accessory) else { exit(1) }
app.finishLaunching()

let review = NSAlert()
review.messageText = "Sign Account Access build 132?"
review.informativeText = """
Use your Developer ID for team WBULD6N4NQ to sign the Mac app and its background helper.

The sign-in checks passed on test accounts. Signing leaves your installed app unchanged and does not submit this build for notarization.
"""
let cancel = review.addButton(withTitle: "Cancel")
let approve = review.addButton(withTitle: "Sign Build 132")
cancel.keyEquivalent = "\r"
approve.keyEquivalent = ""
review.window.title = "Account Access Publisher"
review.window.defaultButtonCell = cancel.cell as? NSButtonCell
app.activate(ignoringOtherApps: true)
guard review.runModal() == .alertSecondButtonReturn else { exit(2) }
print("APPROVED_ACCOUNT_ACCESS_132")

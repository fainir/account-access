// Local publisher UI. This program cannot sign, install or read keychain data.
import AppKit
import Darwin

let app = NSApplication.shared
guard app.setActivationPolicy(.accessory) else { exit(1) }
app.finishLaunching()

let review = NSAlert()
let action: String
let response: String
switch Array(CommandLine.arguments.dropFirst()) {
case ["--phone-4"]:
    review.messageText = "Sign phone app version 0.8.2?"
    review.informativeText = """
    Use your existing Android publisher identity on this Mac to sign one local file. It updates the phone app 0.8.1 that you signed before.

    This version connects SMS codes once for all your websites. With that connection the phone sends your Mac every text that looks like a sign-in code, from any sender. Your Mac uses only a code for a website that is waiting. This costs $0. Nothing will be uploaded, published or installed.
    """
    action = "Sign Phone Update"
    response = "APPROVED_PHONE_UPDATE_4"
case ["--phone-3"]:
    review.messageText = "Sign the Account Access phone update?"
    review.informativeText = """
    Use your existing Android publisher identity on this Mac to sign two local files. The first recreates the October test build so the update can be checked. The second is the new phone app, version 0.8.1.

    This costs $0. Nothing will be uploaded, published or installed. Your accounts and phone pairing stay unchanged.
    """
    action = "Sign Phone Update"
    response = "APPROVED_PHONE_REFERENCE_2_AND_UPDATE_3"
case []:
    review.messageText = "Sign Account Access build 132?"
    review.informativeText = """
    Use your Developer ID for team WBULD6N4NQ to sign the Mac app and its background helper.

    The sign-in checks passed on test accounts. Signing leaves your installed app unchanged and does not submit this build for notarization.
    """
    action = "Sign Build 132"
    response = "APPROVED_ACCOUNT_ACCESS_132"
case ["--app-136"]:
    review.messageText = "Sign Account Access build 136?"
    review.informativeText = """
    Use your Developer ID for team WBULD6N4NQ to sign the Mac app and its background helper.

    This app was tested for an update from build 130 only. The browser and sign-in checks passed on test accounts. Signing leaves the installed app unchanged. Installer signing and submission to Apple require a separate review.
    """
    action = "Sign Build 136"
    response = "APPROVED_ACCOUNT_ACCESS_136"
case ["--app-137"]:
    review.messageText = "Sign Account Access build 137?"
    review.informativeText = """
    Sign the Mac app and its background helper with your Developer ID for team WBULD6N4NQ.

    The app now waits for the paired SMS connection to recover before requesting a code. The checks passed with test accounts and a simulated phone.

    This costs $0. It does not upload, install or publish the update.
    """
    action = "Sign Build 137"
    response = "APPROVED_ACCOUNT_ACCESS_137"
case ["--app-138"]:
    review.messageText = "Sign Account Access build 138?"
    review.informativeText = """
    Sign the Mac app and its background helper with your existing Developer ID for team WBULD6N4NQ.

    This build separates phone pairing and authenticator transfer from website setup. Two agents used approved test logins after a restart. Carrier SMS and personal authenticator sign-in still need first setup.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 138"
    response = "APPROVED_ACCOUNT_ACCESS_138"
case ["--app-139"]:
    review.messageText = "Sign Account Access build 139?"
    review.informativeText = """
    Sign the Mac app and its background helper with your existing Developer ID for team WBULD6N4NQ.

    This build signs in to ordinary websites from your password export and stops a live page from freezing the shared browser. The checks used test websites and temporary accounts. Your own websites still need their first sign-in.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 139"
    response = "APPROVED_ACCOUNT_ACCESS_139"
case ["--app-140"]:
    review.messageText = "Sign Account Access build 140?"
    review.informativeText = """
    Sign the Mac app and its background helper with your existing Developer ID for team WBULD6N4NQ.

    This build imports every website of a password export in one step, can use one mailbox for their emailed codes, and can remove a website completely. The checks used test websites and temporary accounts. Your own websites still need their first sign-in.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 140"
    response = "APPROVED_ACCOUNT_ACCESS_140"
case ["--app-141"]:
    review.messageText = "Sign Account Access build 141?"
    review.informativeText = """
    Sign the Mac app, its background helper and the new background service with your existing Developer ID for team WBULD6N4NQ.

    The service in build 140 was too old for the new website actions. This build replaces it, so you can import every website at once, choose one mailbox for their codes and remove a website. It also prepares one phone connection for SMS codes. The checks used test websites and temporary accounts.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 141"
    response = "APPROVED_ACCOUNT_ACCESS_141"
case ["--app-142"]:
    review.messageText = "Sign Account Access build 142?"
    review.informativeText = """
    Sign the Mac app, its background helper and the background service with your existing Developer ID for team WBULD6N4NQ.

    Build 141 answered too slowly while the Mac was busy, so your phone could not finish connecting. This build answers in time. It also signs in to Namecheap like any other website, with the login you already saved, and says clearly why a sign-in stopped. The checks used test websites and temporary accounts.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 142"
    response = "APPROVED_ACCOUNT_ACCESS_142"
case ["--app-143"]:
    review.messageText = "Sign Account Access build 143?"
    review.informativeText = """
    Sign the Mac app, its background helper and the background service with your existing Developer ID for team WBULD6N4NQ.

    Some websites first ask for a passkey or an approval on a phone. This build then uses the code you connected instead. It names a website's check for humans instead of blaming your password, accepts codes sent for the whole website, keeps the details of every stopped website and uses less power while nothing happens. The checks used test websites and temporary accounts.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 143"
    response = "APPROVED_ACCOUNT_ACCESS_143"
case ["--app-144"]:
    review.messageText = "Sign Account Access build 144?"
    review.informativeText = """
    Sign the Mac app, its background helper and the background service with your existing Developer ID for team WBULD6N4NQ.

    When you press "Check this sign-in now", this build really tries a stopped website once more and shows how it ended. The setup screen shows your connected phone and mailbox. The checks used test websites and temporary accounts.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 144"
    response = "APPROVED_ACCOUNT_ACCESS_144"
case ["--app-145"]:
    review.messageText = "Sign Account Access build 145?"
    review.informativeText = """
    Sign the Mac app, its background helper and the background service with your existing Developer ID for team WBULD6N4NQ.

    This build connects Google Authenticator once for all your imported websites. It reads the export with this Mac's camera, so the app now has the camera permission. macOS asks you before the first use, and no picture is saved.

    When a sign-in ends unclearly, the service can now try the saved password once more by itself. It does so only when the website never answered or had already accepted the password, and only once. The checks used test websites and temporary accounts.

    Signing costs $0. This step leaves your installed app and accounts unchanged. It does not submit an installer to Apple or publish anything.
    """
    action = "Sign Build 145"
    response = "APPROVED_ACCOUNT_ACCESS_145"
case ["--installer-130-to-132"]:
    review.messageText = "Sign and notarize the Account Access update?"
    review.informativeText = """
    Sign the updater and installer for build 130 to 132 with your Developer ID, then send the installer to Apple for notarization.

    The package contains program files only. This does not install or publicly release the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_130_TO_132"
case ["--installer-130-to-136"]:
    review.messageText = "Sign and notarize the update from build 130 to 136?"
    review.informativeText = """
    Sign the updater and installer with your Developer ID for team WBULD6N4NQ. Send the installer to Apple for notarization.

    The package contains program files only. This leaves your installed app unchanged and does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_130_TO_136"
case ["--installer-136-to-137"]:
    review.messageText = "Sign and notarize the update from build 136 to 137?"
    review.informativeText = """
    Sign the SMS recovery updater and installer with your Developer ID for team WBULD6N4NQ. Send the installer to Apple for notarization.

    The package contains only program files. This costs $0 and leaves your installed app and accounts unchanged. It does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_136_TO_137"
case ["--installer-137-to-138"]:
    review.messageText = "Sign the build 138 installer with the new file check?"
    review.informativeText = """
    The last update stopped while checking the files it had staged. This installer reopens the package folder, confirms its identity and checks the files again before updating your Mac. The app itself is unchanged.

    Sign the 137 to 138 updater and installer for team WBULD6N4NQ and submit only the program files to Apple for notarization. This costs $0 and does not install or publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_137_TO_138"
case ["--installer-138-to-139"]:
    review.messageText = "Sign and notarize the update from build 138 to 139?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_138_TO_139"
case ["--installer-139-to-140"]:
    review.messageText = "Sign and notarize the update from build 139 to 140?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_139_TO_140"
case ["--installer-140-to-141"]:
    review.messageText = "Sign and notarize the update from build 140 to 141?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_140_TO_141"
case ["--installer-141-to-142"]:
    review.messageText = "Sign and notarize the update from build 141 to 142?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_141_TO_142"
case ["--installer-142-to-143"]:
    review.messageText = "Sign and notarize the update from build 142 to 143?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_142_TO_143"
case ["--installer-143-to-144"]:
    review.messageText = "Sign and notarize the update from build 143 to 144?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_143_TO_144"
case ["--installer-144-to-145"]:
    review.messageText = "Sign and notarize the update from build 144 to 145?"
    review.informativeText = """
    Sign the Account Access updater and installer with your Developer ID for team WBULD6N4NQ and submit the package to Apple for notarization.

    Only program files go to Apple. This costs $0. Your installed app and accounts stay unchanged. This does not publish the update.
    """
    action = "Sign and Submit to Apple"
    response = "APPROVED_INSTALLER_144_TO_145"
case ["--fresh-136"]:
    review.messageText = "Sign the installer for new Macs?"
    review.informativeText = """
    Sign the Account Access 0.8.0 build 136 first-install package with your Developer ID for team WBULD6N4NQ and send it to Apple for notarization.

    Only program files are included. This costs $0, leaves your installed app unchanged and does not publish the package.
    """
    action = "Sign First Installer"
    response = "APPROVED_FRESH_INSTALLER_136"
case ["--fresh-137"]:
    review.messageText = "Sign build 137 for new Macs?"
    review.informativeText = """
    Sign the Account Access 0.8.0 build 137 first installer with your Developer ID for team WBULD6N4NQ and submit it to Apple for notarization.

    This costs $0. Only program files go to Apple. Your installed app and accounts stay unchanged. This does not publish the installer.
    """
    action = "Sign First Installer"
    response = "APPROVED_FRESH_INSTALLER_137"
case ["--fresh-138"]:
    review.messageText = "Sign build 138 for new Macs?"
    review.informativeText = """
    Sign the Account Access 0.8.0 build 138 first installer with your Developer ID for team WBULD6N4NQ and submit it to Apple for notarization. It holds the same program files as the build on this Mac.

    This costs $0. Only program files go to Apple. Your installed app and accounts stay unchanged. This does not publish the installer.
    """
    action = "Sign First Installer"
    response = "APPROVED_FRESH_INSTALLER_138"
case ["--fresh-142"]:
    review.messageText = "Sign build 142 for new Macs?"
    review.informativeText = """
    Sign the Account Access 0.8.0 build 142 first installer with your Developer ID for team WBULD6N4NQ and submit it to Apple for notarization. It holds the same program files as the build on this Mac.

    This costs $0. Only program files go to Apple. Your installed app and accounts stay unchanged. This does not publish the installer.
    """
    action = "Sign First Installer"
    response = "APPROVED_FRESH_INSTALLER_142"
case ["--fresh-144"]:
    review.messageText = "Sign build 144 for new Macs?"
    review.informativeText = """
    Sign the Account Access 0.8.0 build 144 first installer with your Developer ID for team WBULD6N4NQ and submit it to Apple for notarization. It holds the same program files as the build on this Mac.

    This costs $0. Only program files go to Apple. Your installed app and accounts stay unchanged. This does not publish the installer.
    """
    action = "Sign First Installer"
    response = "APPROVED_FRESH_INSTALLER_144"
default:
    exit(1)
}
let cancel = review.addButton(withTitle: "Cancel")
let approve = review.addButton(withTitle: action)
cancel.keyEquivalent = "\r"
approve.keyEquivalent = ""
review.window.title = "Account Access Publisher"
review.window.defaultButtonCell = cancel.cell as? NSButtonCell
app.activate(ignoringOtherApps: true)
guard review.runModal() == .alertSecondButtonReturn else { exit(2) }
print(response)

// Native owner-only transport for the separately managed broker. This component
// does not install a privileged service or migrate an existing owner's vault.
import Foundation
import Security
import Darwin

@objc(AccountAccessOwnerGatewayV1) protocol OwnerGatewayRPC {
    func authorizeSetup(_ externalForm: Data, withReply reply: @escaping (Bool) -> Void)
    func request(_ route: String, body: Data?, withReply reply: @escaping (Int, Data) -> Void)
    func endSetup(withReply reply: @escaping () -> Void)
}

enum OwnerGatewayError: Error { case invalidPolicy, unavailable, invalidResponse }

struct OwnerGatewayPeer {
    let uid: uid_t
    let requirement: String

    init(uid: uid_t, team: String, identifier: String, codeHashes: [String]) throws {
        guard team.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil,
              identifier.range(of: "^[A-Za-z0-9][A-Za-z0-9.-]{1,199}$", options: .regularExpression) != nil,
              !codeHashes.isEmpty, codeHashes.count <= 8,
              codeHashes.allSatisfy({ $0.range(of: "^[a-fA-F0-9]{40}$", options: .regularExpression) != nil }) else {
            throw OwnerGatewayError.invalidPolicy
        }
        let hashes = codeHashes.map { "cdhash H\"" + $0.lowercased() + "\"" }.joined(separator: " or ")
        let text = "anchor apple generic and identifier \"" + identifier +
            "\" and certificate leaf[subject.OU] = \"" + team + "\" and (" + hashes +
            ") and !(entitlement[\"com.apple.security.get-task-allow\"] exists)"
        try Self.validate(text)
        self.uid = uid
        self.requirement = text
    }

    private static func validate(_ text: String) throws {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              requirement != nil else { throw OwnerGatewayError.invalidPolicy }
    }

    #if ACCOUNT_ACCESS_GATEWAY_CHECKS || ACCOUNT_ACCESS_UI_CHECKS
    // Ad-hoc CI fixtures exercise kernel CDHash enforcement, not publisher trust.
    static func fixture(uid: uid_t, codeHash: String) throws -> OwnerGatewayPeer {
        guard codeHash.range(of: "^[a-fA-F0-9]{40}$", options: .regularExpression) != nil else {
            throw OwnerGatewayError.invalidPolicy
        }
        let text = "cdhash H\"" + codeHash + "\""
        try validate(text)
        return OwnerGatewayPeer(uid: uid, requirement: text)
    }
    private init(uid: uid_t, requirement: String) { self.uid = uid; self.requirement = requirement }
    #endif
}

enum OwnerSetupAuthorization {
    #if ACCOUNT_ACCESS_GATEWAY_CHECKS
    static let right = "com.fainir.accountaccess.owner-enrollment.qa"
    #else
    static let right = "com.fainir.accountaccess.owner-enrollment.v1"
    #endif
    // Provisioning must install this exact rule before enabling the UI.
    // No caller-supplied right, default unknown-right rule or allow rule is used.
    // The canned session-owner delegation has a very long credential lifetime.
    // Use a fresh, unshared authorization and only a short IPC handoff window.
    static let definition: [String: Any] = ["class": "user", "session-owner": true,
        "authenticate-user": true, "allow-root": false, "shared": false, "timeout": 30, "tries": 3]

    static func validDefinition(_ value: [String: Any]) -> Bool {
        // authd emits registrar identity and localized prompt metadata. These
        // do not replace authentication settings. The root host separately
        // pins the registrar before accepting any setup proof.
        let metadata: Set<String> = ["comment", "created", "modified", "version", "description",
                                     "default-prompt", "identifier", "requirement"]
        if value["identifier"] != nil || value["requirement"] != nil {
            guard let identifier = value["identifier"] as? String,
                  identifier.range(of: "^[A-Za-z0-9][A-Za-z0-9.-]{1,199}$", options: .regularExpression) != nil,
                  let text = value["requirement"] as? String, text.utf8.count <= 8192 else { return false }
            var requirement: SecRequirement?
            guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, requirement != nil else { return false }
        }
        if let prompt = value["default-prompt"] {
            guard let localized = prompt as? [String: String], localized.count <= 32,
                  localized.allSatisfy({ $0.key.utf8.count <= 128 && $0.value.utf8.count <= 4096 }) else { return false }
        }
        let security = value.filter { !metadata.contains($0.key) }
        guard Set(security.keys) == Set(definition.keys), security["class"] as? String == "user" else { return false }
        for name in ["session-owner", "authenticate-user", "allow-root", "shared"] {
            guard let number = security[name] as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID(),
                  number.boolValue == (definition[name] as! Bool) else { return false }
        }
        for name in ["timeout", "tries"] {
            guard let number = security[name] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
                  number.doubleValue == Double(definition[name] as! Int) else { return false }
        }
        return true
    }

    static func installed() -> Bool {
        var value: CFDictionary?
        guard AuthorizationRightGet(right, &value) == errAuthorizationSuccess,
              let value = value as? [String: Any] else { return false }
        return validDefinition(value)
    }

    static func check(_ data: Data) -> Bool {
        guard data.count == MemoryLayout<AuthorizationExternalForm>.size, installed() else { return false }
        var form = AuthorizationExternalForm()
        _ = withUnsafeMutableBytes(of: &form) { data.copyBytes(to: $0) }
        defer { _ = withUnsafeMutableBytes(of: &form) { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        var reference: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &reference) == errAuthorizationSuccess,
              let reference else { return false }
        defer { AuthorizationFree(reference, []) }
        // The service never prompts, extends rights or accepts partial
        // authorization. Only the signed UI may ask the owner first.
        return granted(reference, flags: [])
    }

    static func granted(_ reference: AuthorizationRef, flags: AuthorizationFlags) -> Bool {
        // Never let an undefined right inherit the host's default policy, even
        // if another internal caller uses this lower-level helper directly.
        guard installed() else { return false }
        return right.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                var returned: UnsafeMutablePointer<AuthorizationRights>?
                let status = AuthorizationCopyRights(reference, &rights, nil, flags, &returned)
                defer { if let returned { AuthorizationFreeItemSet(returned) } }
                guard status == errAuthorizationSuccess, let returned, returned.pointee.count == 1,
                      let items = returned.pointee.items,
                      String(cString: items.pointee.name) == right, items.pointee.flags == 0 else { return false }
                return true
            }
        }
    }
}

final class OwnerSetupApproval {
    private var reference: AuthorizationRef?
    private let lock = NSRecursiveLock()

    // Call only in response to an explicit owner setup action, off the UI thread.
    // This method is not used during agent account operations.
    func acquire() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        close()
        guard OwnerSetupAuthorization.installed() else { throw OwnerGatewayError.unavailable }
        guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess else {
            throw OwnerGatewayError.unavailable
        }
        guard let reference else { throw OwnerGatewayError.unavailable }
        let accepted = OwnerSetupAuthorization.granted(reference, flags: [.interactionAllowed, .extendRights])
        guard accepted else { throw OwnerGatewayError.unavailable }
        var form = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(reference, &form) == errAuthorizationSuccess else {
            throw OwnerGatewayError.unavailable
        }
        defer { _ = withUnsafeMutableBytes(of: &form) { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        return withUnsafeBytes(of: &form) { Data($0) }
    }

    func close() {
        lock.lock(); defer { lock.unlock() }
        if let reference { AuthorizationFree(reference, [.destroyRights]) }
        reference = nil
    }
    deinit { close() }
}

struct OwnerGatewayRoute {
    let path: String
    let body: Data?
    let requiresSetup: Bool
    // A whole browser export takes about a second, or most of a minute on a very busy Mac.
    static let slow: Set<String> = ["/owner/bitwarden/connect", "/owner/import/preview", "/owner/import/apply"]
    var requestTimeout: TimeInterval { Self.slow.contains(path) ? 70 : 35 }

    static let writes: Set<String> = [
        "owner/credential", "owner/grant", "owner/revoke", "owner/add", "owner/verify",
        "owner/standard-site", "owner/standard-site/remove",
        "owner/website", "owner/website/method", "owner/website/address", "owner/website/remove", "owner/website/mailbox",
        "owner/website/phone",
        "owner/import/preview", "owner/import/apply", "owner/authenticator/preview",
        "owner/authenticator/apply", "owner/authenticator/batch-preview", "owner/authenticator/batch-apply",
        "owner/authenticator/discard", "owner/source",
        "owner/source/check", "owner/source/revoke", "owner/mailbox/connect", "owner/mailbox/check",
        "owner/mailbox/password", "owner/mailbox/remove", "owner/password-sync", "owner/bitwarden/connect", "owner/bitwarden/disconnect",
        "owner/mailbox/oauth/begin", "owner/mailbox/oauth/finish", "owner/mailbox/oauth/cancel", "owner/mailbox/oauth/check",
        "owner/device-email/preview", "owner/device-email/apply", "owner/device-email/discard", "owner/device-email/remove",
        "owner/password-sync/reconnect", "owner/password-sync/disconnect", "owner/phone/pair", "owner/stop", "owner/vault/enroll", "owner/client/enroll", "owner/client/installed", "owner/browser-message",
        "owner/account/export", "owner/account/forget", "owner/browser-update",
        "owner/phone/test/configure", "owner/phone/test/start", "owner/phone/test/check", "owner/phone/test/cancel",
        "owner/harel/start", "owner/harel/code", "owner/harel/check", "owner/harel/approve", "owner/harel/cancel",
        "owner/harel/sms/prepare", "owner/harel/sms/start", "owner/harel/sms/check", "owner/harel/sms/cancel"
    ]
    static let restrictions: Set<String> = ["owner/stop", "owner/revoke", "owner/source/revoke",
        "owner/mailbox/remove", "owner/mailbox/oauth/cancel", "owner/password-sync/disconnect", "owner/authenticator/discard",
        "owner/device-email/discard", "owner/device-email/remove", "owner/bitwarden/disconnect", "owner/account/forget",
        "owner/website/remove", "owner/website/phone", "owner/phone/test/cancel", "owner/harel/cancel", "owner/harel/sms/cancel"]

    private static func approved(_ value: [String: Any]) -> Bool {
        guard let consent = value["consent"] as? NSNumber else { return false }
        return CFGetTypeID(consent) == CFBooleanGetTypeID() && consent.boolValue
    }

    private static func loginMessage(_ value: [String: Any]) -> Bool {
        guard let sender = value["sender"] as? String, (1...100).contains(sender.unicodeScalars.count),
              let template = value["template"] as? String, (10...500).contains(template.unicodeScalars.count) else { return false }
        return [sender, template].allSatisfy({ $0 == $0.trimmingCharacters(in: .whitespacesAndNewlines)
                && $0.rangeOfCharacter(from: .controlCharacters) == nil })
            && template.components(separatedBy: "{code}").count == 2
            && template.replacingOccurrences(of: "{code}", with: "")
                .range(of: #"[{}]|\d{4}"#, options: .regularExpression) == nil
    }

    // One public HTTPS address, one website, and only the fields its step needs.
    private static func website(_ route: String, _ value: [String: Any]) -> Bool {
        func matches(_ field: String, _ pattern: String) -> Bool {
            guard let text = value[field] as? String, text.utf8.count <= 600 else { return false }
            return text.range(of: "^" + pattern + "\\z", options: .regularExpression) != nil
        }
        let host = #"(?:(?!xn--)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}"#
        guard approved(value) else { return false }
        if route == "owner/website" {
            // Only an earlier fixed connection named here may bring its saved login.
            let earlier = value["earlier"] == nil || value["earlier"] as? String == "personal-namecheap"
            return earlier && Set(value.keys).subtracting(["earlier"]) == ["login_url", "consent"]
                && matches("login_url", "https://" + host + "/[A-Za-z0-9/._~%:+-]{0,300}")
        }
        if route == "owner/website/mailbox" {
            return Set(value.keys) == ["mailbox", "consent"]
                && (value["mailbox"] is NSNull || matches("mailbox", "(?:gmail-)?mailbox-[a-f0-9]{24}"))
        }
        if route == "owner/website/phone" { // It can only end the phone's access. Pairing has its own route.
            guard Set(value.keys) == ["stop", "consent"], let stop = value["stop"] as? NSNumber else { return false }
            return CFGetTypeID(stop) == CFBooleanGetTypeID() && stop.boolValue
        }
        guard matches("account", "website-[a-f0-9]{24}") else { return false }
        if route == "owner/website/remove" { return Set(value.keys) == ["account", "consent"] }
        if route == "owner/website/address" {
            return Set(value.keys) == ["account", "address", "consent"] && matches("address", "https://" + host)
        }
        switch value["method"] as? String {
        case "totp": return Set(value.keys) == ["account", "method", "consent"]
        case "sms": return Set(value.keys) == ["account", "method", "consent", "sender", "template"] && loginMessage(value)
        case "email": return Set(value.keys) == ["account", "method", "consent", "sender", "mailbox"]
            && matches("sender", host) && matches("mailbox", "(?:gmail-)?mailbox-[a-f0-9]{24}")
        default: return false
        }
    }

    init(_ route: String, body: Data?) throws {
        var browserNeedsSetup: Bool?
        if body == nil {
            guard ["owner/state", "owner/health"].contains(route) else { throw OwnerGatewayError.invalidPolicy }
        } else {
            guard Self.writes.contains(route), let body,
                  body.count <= (["owner/import/preview": 8_000_000, "owner/import/apply": 1_000_000][route] ?? 65536),
                  let value = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw OwnerGatewayError.invalidPolicy
            }
            if route == "owner/verify", (value["visible"] as? Bool) == true {
                throw OwnerGatewayError.invalidPolicy // Requires a future trusted host handoff.
            }
            if route == "owner/standard-site/remove" {
                guard Set(value.keys) == ["account", "consent"],
                      let account = value["account"] as? String,
                      account.range(of: #"^(?:standard|website)-[a-f0-9]{24}\z"#, options: .regularExpression) != nil,
                      let consent = value["consent"] as? NSNumber,
                      CFGetTypeID(consent) == CFBooleanGetTypeID(), consent.boolValue else {
                    throw OwnerGatewayError.invalidPolicy
                }
            }
            if route == "owner/website" || route.hasPrefix("owner/website/") {
                guard Self.website(route, value) else { throw OwnerGatewayError.invalidPolicy }
                // Turning the shared mailbox off only reduces access.
                if route == "owner/website/mailbox" && value["mailbox"] is NSNull { browserNeedsSetup = false }
            }
            if route == "owner/standard-site" {
                guard let method = value["method"] as? String, ["password", "sms", "totp"].contains(method),
                      let website = value["website"] as? String, website.utf8.count <= 108,
                      website.range(of: #"^https://(?:(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z"#,
                                    options: .regularExpression) != nil,
                      Self.approved(value) else {
                    throw OwnerGatewayError.invalidPolicy
                }
                if method == "sms" {
                    guard Set(value.keys) == ["website", "method", "consent", "sender", "template"],
                          Self.loginMessage(value) else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                } else if Set(value.keys) != ["website", "method", "consent"] {
                    throw OwnerGatewayError.invalidPolicy
                }
            }
            if route.hasPrefix("owner/harel/") {
                guard let id = value["id"] as? String,
                      id.range(of: "^[a-f0-9]{32}\\z", options: .regularExpression) != nil else {
                    throw OwnerGatewayError.invalidPolicy
                }
                if route == "owner/harel/sms/prepare" {
                    guard Set(value.keys) == ["id", "sender", "template", "consent"],
                          let sender = value["sender"] as? String, !sender.isEmpty, sender.utf8.count <= 200,
                          sender.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }),
                          let template = value["template"] as? String, !template.isEmpty, template.utf8.count <= 2000,
                          template.components(separatedBy: "{code}").count == 2,
                          let consent = value["consent"] as? NSNumber,
                          CFGetTypeID(consent) == CFBooleanGetTypeID(), consent.boolValue else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                } else if route == "owner/harel/start" {
                    guard Set(value.keys) == ["id", "mailbox", "identity", "phone", "consent"],
                          let mailbox = value["mailbox"] as? String,
                          mailbox.range(of: "^mailbox-[a-f0-9]{24}\\z", options: .regularExpression) != nil,
                          let identity = value["identity"] as? String,
                          identity.range(of: "^[0-9]{5,9}\\z", options: .regularExpression) != nil,
                          let phone = value["phone"] as? String,
                          phone.range(of: "^05[0-9]{8}\\z", options: .regularExpression) != nil,
                          let consent = value["consent"] as? NSNumber,
                          CFGetTypeID(consent) == CFBooleanGetTypeID(), consent.boolValue else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                } else if route == "owner/harel/code" {
                    guard Set(value.keys) == ["id", "code"], let code = value["code"] as? String,
                          code.range(of: "^[0-9]{6}\\z", options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                } else if route == "owner/harel/approve" {
                    guard Set(value.keys) == ["id", "candidate"], let candidate = value["candidate"] as? String,
                          candidate.range(of: "^[a-f0-9]{32}\\z", options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                } else if Set(value.keys) != ["id"] {
                    throw OwnerGatewayError.invalidPolicy
                }
                // Only start can create a request or new authority. Later
                // steps consume that exact native, owner-approved attempt.
                browserNeedsSetup = ["owner/harel/start", "owner/harel/sms/prepare", "owner/harel/sms/start"].contains(route)
            }
            if route == "owner/vault/enroll", !value.isEmpty { throw OwnerGatewayError.invalidPolicy }
            if route == "owner/browser-update" {
                guard Set(value.keys) == ["account", "fingerprint"],
                      let account = value["account"] as? String,
                      account.range(of: "^[a-z][a-z0-9_-]{0,63}$", options: .regularExpression) != nil,
                      let fingerprint = value["fingerprint"] as? String,
                      fingerprint.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
                    throw OwnerGatewayError.invalidPolicy
                }
            }
            if route == "owner/phone/test/configure" {
                guard Set(value.keys) == ["sender"], let sender = value["sender"] as? String,
                      (1...200).contains(sender.unicodeScalars.count),
                      sender == sender.trimmingCharacters(in: .whitespacesAndNewlines),
                      sender.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 }) else {
                    throw OwnerGatewayError.invalidPolicy
                }
            }
            if ["owner/phone/test/start", "owner/phone/test/check", "owner/phone/test/cancel"].contains(route) {
                guard value.isEmpty else { throw OwnerGatewayError.invalidPolicy }
                // Polling an already approved test can consume/discard a local
                // test value but never starts a window or returns its contents.
                if route == "owner/phone/test/check" { browserNeedsSetup = false }
            }
            if route == "owner/account/export" || route == "owner/account/forget" {
                guard Set(value.keys) == ["account"], let account = value["account"] as? String,
                      account.range(of: "^[a-z][a-z0-9_-]{0,63}$", options: .regularExpression) != nil else {
                    throw OwnerGatewayError.invalidPolicy
                }
            }
            if route == "owner/bitwarden/connect" {
                guard Set(value.keys) == ["region", "client_id", "client_secret", "master_password", "consent_vault_access"],
                      let region = value["region"] as? String, ["us", "eu"].contains(region),
                      let identity = value["client_id"] as? String, identity.utf8.count == 41,
                      identity.hasPrefix("user."), Self.bitwardenUUID(String(identity.dropFirst(5))),
                      let secret = value["client_secret"] as? String, (1...8192).contains(secret.utf8.count),
                      !secret.contains("\0"), !secret.contains("\r"), !secret.contains("\n"),
                      let master = value["master_password"] as? String, (1...4096).contains(master.utf8.count), !master.contains("\0"),
                      let consent = value["consent_vault_access"] as? NSNumber,
                      CFGetTypeID(consent) == CFBooleanGetTypeID(), consent.boolValue else { throw OwnerGatewayError.invalidPolicy }
            }
            if route == "owner/bitwarden/disconnect" {
                guard Set(value.keys) == ["id", "generation"], Self.bitwardenHex(value["id"]), Self.bitwardenHex(value["generation"]) else {
                    throw OwnerGatewayError.invalidPolicy
                }
            }
            if route == "owner/password-sync", let connection = value["connection"] as? [String: Any],
               connection["provider"] as? String == "bitwarden" {
                guard Set(value.keys) == ["account", "connection"], let account = value["account"] as? String,
                      (1...64).contains(account.utf8.count), account.range(of: "^[a-z][a-z0-9_-]{0,63}$", options: .regularExpression) != nil,
                      Set(connection.keys) == ["provider", "connection", "connection_generation", "item"],
                      Self.bitwardenHex(connection["connection"]), Self.bitwardenHex(connection["connection_generation"]),
                      let item = connection["item"] as? String, Self.bitwardenUUID(item) else { throw OwnerGatewayError.invalidPolicy }
            }
            if route.hasPrefix("owner/device-email/") {
                let preview = route.hasSuffix("/preview"), remove = route.hasSuffix("/remove")
                let expected: Set<String> = preview ? ["account", "fingerprint", "mailbox"] : remove ? ["account", "fingerprint"] : ["id"]
                guard Set(value.keys) == expected else { throw OwnerGatewayError.invalidPolicy }
                let patterns = preview || remove ? ["account": "^[a-z][a-z0-9_-]{0,63}$", "fingerprint": "^[a-f0-9]{64}$"] : ["id": "^[a-f0-9]{32}$"]
                for (key, pattern) in patterns {
                    guard let text = value[key] as? String, text.range(of: pattern, options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                }
                if preview {
                    guard let mailbox = value["mailbox"] as? String,
                          mailbox.range(of: "^(?:mailbox-|gmail-mailbox-)[a-f0-9]{24}$", options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                }
            }
            if route.hasPrefix("owner/mailbox/oauth/") {
                let checking = route.hasSuffix("/check")
                let expected: Set<String> = route.hasSuffix("/begin") ? ["account", "fingerprint", "redirect_uri"]
                    : route.hasSuffix("/finish") ? ["account", "attempt", "callback"]
                    : checking ? ["account", "fingerprint"] : ["account", "attempt"]
                guard Set(value.keys) == expected, let account = value["account"] as? String,
                      account.range(of: "^[a-z][a-z0-9_-]{0,63}$", options: .regularExpression) != nil else {
                    throw OwnerGatewayError.invalidPolicy
                }
                if checking {
                    guard let fingerprint = value["fingerprint"] as? String,
                          fingerprint.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                } else if route.hasSuffix("/begin") {
                    guard let fingerprint = value["fingerprint"] as? String,
                          fingerprint.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                          let redirect = value["redirect_uri"] as? String, redirect.utf8.count <= 300,
                          let parts = URLComponents(string: redirect), parts.scheme == "http", parts.host == "127.0.0.1",
                          let port = parts.port, (1024...65535).contains(port),
                          parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
                          parts.path == "/callback/" + account,
                          redirect == "http://127.0.0.1:\(port)/callback/" + account else { throw OwnerGatewayError.invalidPolicy }
                } else {
                    guard let attempt = value["attempt"] as? String,
                          attempt.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                    if route.hasSuffix("/finish") {
                        guard let callback = value["callback"] as? String, callback.utf8.count <= 8192,
                              let parts = URLComponents(string: callback), parts.scheme == "http", parts.host == "127.0.0.1",
                              let port = parts.port, (1024...65535).contains(port),
                              parts.user == nil, parts.password == nil, parts.fragment == nil,
                              parts.path == "/callback/" + account else { throw OwnerGatewayError.invalidPolicy }
                    }
                }
            }
            if route == "owner/browser-message" {
                guard Set(value.keys) == ["message"], let message = value["message"] as? [String: Any],
                      let method = message["method"] as? String else { throw OwnerGatewayError.invalidPolicy }
                let keys: Set<String>
                switch method {
                case "accounts", "pending": keys = ["method"]
                case "connect": keys = ["method", "account", "fingerprint"]
                case "armed", "lost": keys = ["method", "source", "window"]
                case "deliver": keys = ["method", "source", "window", "messages"]
                default: throw OwnerGatewayError.invalidPolicy
                }
                guard Set(message.keys) == keys else { throw OwnerGatewayError.invalidPolicy }
                for (key, pattern) in [("account", "^[a-z][a-z0-9_-]{0,63}$"),
                                       ("source", "^[a-z][a-z0-9_-]{0,63}$"),
                                       ("fingerprint", "^[a-f0-9]{64}$"), ("window", "^[a-f0-9]{32}$")] where keys.contains(key) {
                    guard let text = message[key] as? String, text.range(of: pattern, options: .regularExpression) != nil else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                }
                if method == "deliver" {
                    guard let batch = message["messages"] as? [[String: Any]], (1...8).contains(batch.count) else {
                        throw OwnerGatewayError.invalidPolicy
                    }
                    for item in batch {
                        guard Set(item.keys) == ["id", "code", "observed_at"],
                              let id = item["id"] as? String, id.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                              let code = item["code"] as? String, code.range(of: "^[0-9]{6}$", options: .regularExpression) != nil,
                              let at = item["observed_at"] as? NSNumber, CFGetTypeID(at) != CFBooleanGetTypeID(),
                              at.doubleValue.isFinite, at.doubleValue >= 0 else { throw OwnerGatewayError.invalidPolicy }
                    }
                }
                // Polls and replies concern an already-enrolled, active login
                // window. Adding/enabling a source still requires OS approval.
                browserNeedsSetup = method == "connect"
            }
            if route == "owner/client/enroll" {
                guard Set(value.keys) == ["token"], let token = value["token"] as? String,
                      token.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else { throw OwnerGatewayError.invalidPolicy }
            }
            if route == "owner/client/installed" {
                guard Set(value.keys) == ["client_id", "hosts"], let identity = value["client_id"] as? String,
                      identity.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                      let hosts = value["hosts"] as? [String], hosts.count <= 2, Set(hosts).count == hosts.count,
                      hosts.allSatisfy({ ["codex", "claude"].contains($0) }) else { throw OwnerGatewayError.invalidPolicy }
            }

        }
        self.path = "/" + route
        self.body = body
        self.requiresSetup = browserNeedsSetup ?? (body != nil && !Self.restrictions.contains(route))
    }

    private static func bitwardenUUID(_ value: String) -> Bool {
        value.utf8.count == 36 && value.range(of: "^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$", options: .regularExpression) != nil
    }
    private static func bitwardenHex(_ value: Any?) -> Bool {
        guard let value = value as? String else { return false }
        return value.utf8.count == 32 && value.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil
    }
}

protocol OwnerGatewayBackend {
    func request(_ route: OwnerGatewayRoute) throws -> (Int, Data)
}

// Only a live, authenticated setup session can create this native authority.
// It has no serialized representation, secret bytes or caller-selected policy.
struct OwnerEnrollmentApproval { fileprivate init() {} }
protocol OwnerVaultEnrollmentBackend: OwnerGatewayBackend {
    func enroll(_ approval: OwnerEnrollmentApproval) throws -> (Int, Data)
}

protocol OwnerSetupProofVerifying {
    func check(_ data: Data) -> Bool
}

final class OwnerGatewaySession: NSObject, OwnerGatewayRPC {
    private let backend: OwnerGatewayBackend
    private let authorize: (Data) -> Bool
    private let clock: () -> TimeInterval
    private let lock = NSLock()
    private var expires: TimeInterval = 0
    private var generation = 0
    private var closed = false
    private var busy = false

    convenience init(backend: OwnerGatewayBackend) {
        self.init(backend: backend, authorize: OwnerSetupAuthorization.check,
                  clock: { ProcessInfo.processInfo.systemUptime })
    }
    convenience init(backend: OwnerGatewayBackend, verifier: OwnerSetupProofVerifying) {
        self.init(backend: backend, authorize: verifier.check,
                  clock: { ProcessInfo.processInfo.systemUptime })
    }
    private init(backend: OwnerGatewayBackend, authorize: @escaping (Data) -> Bool,
                 clock: @escaping () -> TimeInterval) {
        self.backend = backend; self.authorize = authorize; self.clock = clock
    }
    #if ACCOUNT_ACCESS_GATEWAY_CHECKS
    static func fixture(backend: OwnerGatewayBackend, authorize: @escaping (Data) -> Bool,
                        clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) -> OwnerGatewaySession {
        OwnerGatewaySession(backend: backend, authorize: authorize, clock: clock)
    }
    #endif

    func close() { lock.lock(); closed = true; expires = 0; generation += 1; lock.unlock() }
    func endSetup(withReply reply: @escaping () -> Void) {
        lock.lock(); expires = 0; generation += 1; lock.unlock(); reply()
    }
    func authorizeSetup(_ externalForm: Data, withReply reply: @escaping (Bool) -> Void) {
        lock.lock()
        guard !closed else { lock.unlock(); reply(false); return }
        generation += 1
        let attempt = generation
        expires = 0
        lock.unlock()
        let accepted = externalForm.count == 32 && authorize(externalForm)
        lock.lock()
        let current = !closed && generation == attempt && accepted
        if current { expires = clock() + 600 }
        lock.unlock()
        reply(current)
    }

    static func failure(_ reason: String) -> Data {
        // Reasons are fixed literals selected by this implementation.
        (try? JSONSerialization.data(withJSONObject: ["status": "NEEDS_USER", "reason": reason])) ?? Data()
    }

    func request(_ route: String, body: Data?, withReply reply: @escaping (Int, Data) -> Void) {
        guard let route = try? OwnerGatewayRoute(route, body: body) else {
            reply(403, Self.failure("trusted_owner_route_required")); return
        }
        lock.lock()
        guard !closed else { lock.unlock(); reply(403, Self.failure("owner_session_closed")); return }
        guard !busy else { lock.unlock(); reply(409, Self.failure("owner_request_in_progress")); return }
        guard !route.requiresSetup || clock() < expires else {
            lock.unlock(); reply(403, Self.failure("owner_setup_authorization_required")); return
        }
        busy = true
        lock.unlock()
        let result: (Int, Data)
        do {
            let response: (Int, Data)
            if route.path == "/owner/vault/enroll" {
                guard let enrollment = backend as? OwnerVaultEnrollmentBackend else {
                    throw OwnerGatewayError.invalidPolicy
                }
                response = try enrollment.enroll(OwnerEnrollmentApproval())
            } else {
                response = try backend.request(route)
            }
            let (status, data) = response
            guard (200...299).contains(status) || (400...599).contains(status), data.count <= 8_000_000,
                  (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else {
                throw OwnerGatewayError.invalidResponse
            }
            result = (status, data)
        } catch {
            // Never include an exception, body, socket path or capability.
            result = (503, Self.failure("owner_backend_unavailable"))
        }
        lock.lock(); busy = false; lock.unlock()
        reply(result.0, result.1)
    }
}

final class OwnerGatewayListener: NSObject, NSXPCListenerDelegate {
    private let peer: OwnerGatewayPeer
    private let makeSession: () -> OwnerGatewaySession
    private let lock = NSLock()
    private var stopped = false
    private var generation = 0
    private var connections: [UUID: (NSXPCConnection, OwnerGatewaySession)] = [:]
    init(peer: OwnerGatewayPeer, makeSession: @escaping () -> OwnerGatewaySession) {
        self.peer = peer; self.makeSession = makeSession
    }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == peer.uid else { return false }
        lock.lock(); let attempt = generation; let open = !stopped; lock.unlock()
        guard open else { return false }
        connection.setCodeSigningRequirement(peer.requirement)
        let session = makeSession()
        let identifier = UUID()
        connection.exportedInterface = NSXPCInterface(with: OwnerGatewayRPC.self)
        connection.exportedObject = session
        connection.invalidationHandler = { [weak self, weak session] in
            session?.close()
            guard let self else { return }
            self.lock.lock(); self.connections.removeValue(forKey: identifier); self.lock.unlock()
        }
        connection.interruptionHandler = { [weak session] in session?.close() }
        lock.lock()
        guard !stopped, generation == attempt, connections.count < 16 else {
            lock.unlock(); session.close(); return false
        }
        connections[identifier] = (connection, session)
        lock.unlock()
        connection.resume()
        return true
    }
    func stop() {
        lock.lock(); stopped = true
        lock.unlock()
        invalidateSessions()
    }
    func invalidateSessions() {
        lock.lock()
        generation += 1
        let active = Array(connections.values)
        connections.removeAll(); lock.unlock()
        for (connection, session) in active { session.close(); connection.invalidate() }
    }
    deinit { stop() }
}

// Production construction uses the system bootstrap namespace and a root peer;
// there is no loopback, owner-file capability or alternate transport fallback.
private final class OwnerGatewayReply<Value> {
    private let lock = NSLock()
    private var finished = false
    private let reply: (Value) -> Void
    init(_ reply: @escaping (Value) -> Void) { self.reply = reply }
    func finish(_ value: Value, before: () -> Void = {}) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        lock.unlock()
        before()
        reply(value)
    }
}

final class OwnerGatewayConnection {
    private let connection: NSXPCConnection
    private let peer: OwnerGatewayPeer
    private let lock = NSLock()
    private var ready = false
    private var closed = false

    init(service: String, peer: OwnerGatewayPeer) throws {
        guard peer.uid == 0, service == "com.fainir.accountaccess.broker.owner" else {
            throw OwnerGatewayError.invalidPolicy
        }
        self.connection = NSXPCConnection(machServiceName: service, options: [.privileged])
        self.peer = peer
        configure()
    }
    #if ACCOUNT_ACCESS_GATEWAY_CHECKS
    init(endpoint: NSXPCListenerEndpoint, peer: OwnerGatewayPeer) {
        self.connection = NSXPCConnection(listenerEndpoint: endpoint)
        self.peer = peer
        configure()
    }
    #endif
    private func configure() {
        connection.remoteObjectInterface = NSXPCInterface(with: OwnerGatewayRPC.self)
        connection.setCodeSigningRequirement(peer.requirement)
        connection.interruptionHandler = { [weak self] in self?.invalidate() }
        connection.invalidationHandler = { [weak self] in self?.invalidate() }
        connection.resume()
    }
    private func proxy(error: @escaping () -> Void) -> OwnerGatewayRPC? {
        connection.remoteObjectProxyWithErrorHandler { _ in error() } as? OwnerGatewayRPC
    }
    private var peerIdentityMatches: Bool { connection.effectiveUserIdentifier == peer.uid }
    private var isReady: Bool { lock.lock(); defer { lock.unlock() }; return ready }
    var isAvailable: Bool { lock.lock(); defer { lock.unlock() }; return ready && !closed }
    // The initial health request contains no enrollment data. Verify the peer's
    // kernel identity before releasing an external authorization or credentials.
    func prepare(reply: @escaping (Bool) -> Void) {
        let completion = OwnerGatewayReply(reply)
        let failed = { [weak self] in completion.finish(false, before: { self?.invalidate() }) }
        DispatchQueue.global().asyncAfter(deadline: .now() + 35, execute: failed)
        guard let proxy = proxy(error: failed) else { failed(); return }
        proxy.request("owner/health", body: nil) { [weak self] status, data in
            guard let self else { failed(); return }
            var accepted = self.peerIdentityMatches && status == 200 && data.count <= 65536
                && ((try? JSONSerialization.jsonObject(with: data)) is [String: Any])
            self.lock.lock(); accepted = accepted && !self.closed; self.lock.unlock()
            completion.finish(accepted, before: {
                self.lock.lock(); self.ready = accepted && !self.closed; self.lock.unlock()
                if !accepted { self.invalidate() }
            })
        }
    }
    func authorizeSetup(_ form: Data, reply: @escaping (Bool) -> Void) {
        let completion = OwnerGatewayReply(reply)
        let failed = { completion.finish(false) }
        DispatchQueue.global().asyncAfter(deadline: .now() + 35, execute: failed)
        guard isReady, form.count == 32, let proxy = proxy(error: failed) else { failed(); return }
        proxy.authorizeSetup(form) { [weak self] accepted in completion.finish(accepted && self?.peerIdentityMatches == true) }
    }
    func request(_ route: String, body: Data?, reply: @escaping (Int, Data) -> Void) {
        let completion = OwnerGatewayReply<(Int, Data)> { reply($0.0, $0.1) }
        let failed = { completion.finish((503, OwnerGatewaySession.failure("owner_channel_unavailable"))) }
        guard isReady else { failed(); return }
        guard let checked = try? OwnerGatewayRoute(route, body: body) else {
            completion.finish((403, OwnerGatewaySession.failure("trusted_owner_route_required")))
            return
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + checked.requestTimeout, execute: failed)
        guard let proxy = proxy(error: failed) else { failed(); return }
        proxy.request(route, body: body) { [weak self] status, data in
            guard self?.peerIdentityMatches == true, data.count <= 8_000_000,
                  (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else { failed(); return }
            completion.finish((status, data))
        }
    }
    func endSetup(reply: @escaping () -> Void) {
        let completion = OwnerGatewayReply<Void> { _ in reply() }
        let done = { completion.finish(()) }
        DispatchQueue.global().asyncAfter(deadline: .now() + 35, execute: done)
        guard isReady, let proxy = proxy(error: done) else { done(); return }
        proxy.endSetup(withReply: done)
    }
    func invalidate() {
        lock.lock(); let alreadyClosed = closed; ready = false; closed = true; lock.unlock()
        if !alreadyClosed { connection.invalidate() }
    }
    deinit { invalidate() }
}

// Root-only, single-request HTTP over the supervisor's private Unix listener.
// A route/body never chooses a socket, URL, capability, interpreter or command.
final class OwnerUnixBackend: OwnerGatewayBackend {
    private let path: String
    private let capability: String
    private let port: Int

    init(path: String, capability: String, port: Int) throws {
        guard getuid() == 0, geteuid() == 0 else { throw OwnerGatewayError.invalidPolicy }
        try Self.checkLocation(path, uid: 0, protectedAncestors: true)
        try Self.checkCapability(capability, port: port)
        self.path = path; self.capability = capability; self.port = port
    }
    private init(path: String, capability: String, port: Int, fixtureUID: uid_t) throws {
        try Self.checkLocation(path, uid: fixtureUID, protectedAncestors: false)
        try Self.checkCapability(capability, port: port)
        self.path = path; self.capability = capability; self.port = port
    }
    #if ACCOUNT_ACCESS_GATEWAY_CHECKS
    static func fixture(path: String, capability: String, port: Int) throws -> OwnerUnixBackend {
        try OwnerUnixBackend(path: path, capability: capability, port: port, fixtureUID: getuid())
    }
    #endif
    private static func checkCapability(_ value: String, port: Int) throws {
        guard value.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil,
              (1...65535).contains(port) else { throw OwnerGatewayError.invalidPolicy }
    }
    private static func checkLocation(_ value: String, uid: uid_t, protectedAncestors: Bool) throws {
        guard value.hasPrefix("/"), !value.utf8.contains(0), value.utf8.count < 104,
              !value.split(separator: "/").contains("..") else { throw OwnerGatewayError.invalidPolicy }
        let socketURL = URL(fileURLWithPath: value)
        var info = stat()
        guard lstat(value, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK,
              info.st_uid == uid, info.st_mode & 0o077 == 0 else { throw OwnerGatewayError.invalidPolicy }
        let directory = socketURL.deletingLastPathComponent()
        guard lstat(directory.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == uid, info.st_mode & 0o077 == 0 else { throw OwnerGatewayError.invalidPolicy }
        if protectedAncestors {
            var pending = [directory, directory.resolvingSymlinksInPath()]
            var checked: Set<String> = []
            while var item = pending.popLast() {
                if checked.contains(item.path) { continue }
                checked.insert(item.path)
                guard checked.count <= 64 else { throw OwnerGatewayError.invalidPolicy }
                while true {
                    guard lstat(item.path, &info) == 0, info.st_uid == 0 else { throw OwnerGatewayError.invalidPolicy }
                    if info.st_mode & S_IFMT == S_IFLNK {
                        let target = try FileManager.default.destinationOfSymbolicLink(atPath: item.path)
                        pending.append(target.hasPrefix("/") ? URL(fileURLWithPath: target)
                            : item.deletingLastPathComponent().appendingPathComponent(target))
                    } else if info.st_mode & 0o022 != 0 { throw OwnerGatewayError.invalidPolicy }
                    if item.path == "/" { break }
                    item.deleteLastPathComponent()
                }
            }
        }
    }

    func request(_ route: OwnerGatewayRoute) throws -> (Int, Data) {
        try request(route, timeout: route.requestTimeout)
    }
    func health(timeout: TimeInterval) throws -> (Int, Data) {
        guard timeout.isFinite, timeout > 0, timeout <= 35 else { throw OwnerGatewayError.invalidPolicy }
        return try request(OwnerGatewayRoute("owner/health", body: nil), timeout: timeout)
    }
    private func request(_ route: OwnerGatewayRoute, timeout: TimeInterval) throws -> (Int, Data) {
        try exchange(path: route.path, body: route.body, timeout: timeout)
    }
    // These fixed routes are deliberately absent from OwnerGatewayRoute and
    // XPC. Only the root host, holding this worker's private capability, uses
    // them. Never accept a caller-selected collector path.
    func nativeMessagesNext() throws -> (Int, Data) {
        guard getuid() == 0, geteuid() == 0 else { throw OwnerGatewayError.invalidPolicy }
        let value = try exchange(path: "/owner/native-messages/next", body: nil, timeout: 1)
        guard value.1.count <= 16384 else { throw OwnerGatewayError.invalidResponse }
        return value
    }
    func nativeMessagesRespond(_ body: Data) throws -> (Int, Data) {
        guard getuid() == 0, geteuid() == 0, body.count <= 8192 else { throw OwnerGatewayError.invalidPolicy }
        return try exchange(path: "/owner/native-messages/respond", body: body, timeout: 1)
    }
    private func exchange(path routePath: String, body routeBody: Data?, timeout: TimeInterval) throws -> (Int, Data) {
        guard timeout.isFinite, timeout > 0, timeout <= 70 else { throw OwnerGatewayError.invalidPolicy }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw OwnerGatewayError.unavailable }
        defer { Darwin.close(descriptor) }
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0,
              fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else { throw OwnerGatewayError.unavailable }
        func waitForIO(_ events: Int16) throws {
            while true {
                let remaining = deadline - ProcessInfo.processInfo.systemUptime
                guard remaining > 0 else { throw OwnerGatewayError.unavailable }
                var ready = pollfd(fd: descriptor, events: events, revents: 0)
                let count = Darwin.poll(&ready, 1, Int32((remaining * 1000).rounded(.up)))
                if count < 0 && errno == EINTR { continue }
                guard count > 0, ready.revents & Int16(POLLNVAL) == 0 else { throw OwnerGatewayError.unavailable }
                // POLLHUP can accompany unread response bytes. Let recv drain
                // them; changing SO_RCVTIMEO on a closed Darwin peer fails.
                return
            }
        }
        var enabled: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw OwnerGatewayError.unavailable
        }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = path.utf8CString.map { UInt8(bitPattern: $0) }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connected != 0 {
            guard [EINPROGRESS, EAGAIN, EWOULDBLOCK, EINTR].contains(errno) else { throw OwnerGatewayError.unavailable }
            try waitForIO(Int16(POLLOUT))
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &length) == 0, error == 0 else {
                throw OwnerGatewayError.unavailable
            }
        }
        let body = routeBody ?? Data()
        let host = "127.0.0.1:" + String(port)
        var header = (routeBody == nil ? "GET " : "POST ") + routePath + " HTTP/1.0\r\nHost: " + host
            + "\r\nAuthorization: Bearer " + capability + "\r\nConnection: close\r\n"
        if routeBody != nil { header += "Origin: http://" + host + "\r\nContent-Type: application/json\r\n" }
        header += "Content-Length: " + String(body.count) + "\r\n\r\n"
        var payload = Data(header.utf8); payload.append(body)
        try payload.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                try waitForIO(Int16(POLLOUT))
                let count = Darwin.send(descriptor, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if count < 0 && [EINTR, EAGAIN, EWOULDBLOCK].contains(errno) { continue }
                guard count > 0 else { throw OwnerGatewayError.unavailable }
                sent += count
            }
        }
        var received = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        var framing: (Int, Int, Int)?
        while true {
            try waitForIO(Int16(POLLIN))
            let count = Darwin.recv(descriptor, &buffer, buffer.count, 0)
            if count < 0 && [EINTR, EAGAIN, EWOULDBLOCK].contains(errno) { continue }
            guard count > 0 else { throw OwnerGatewayError.invalidResponse }
            received.append(contentsOf: buffer.prefix(count))
            if framing == nil {
                if let split = received.range(of: Data([13, 10, 13, 10])) {
                    guard split.upperBound <= 16384 else { throw OwnerGatewayError.invalidResponse }
                    let (status, length) = try Self.responseHeader(received[..<split.lowerBound])
                    framing = (status, length, split.upperBound)
                } else if received.count > 16384 { throw OwnerGatewayError.invalidResponse }
            }
            if let (status, length, offset) = framing {
                guard received.count <= offset + length else { throw OwnerGatewayError.invalidResponse }
                if received.count == offset + length { return (status, received.subdata(in: offset..<received.count)) }
            }
        }
    }

    static func responseHeader(_ data: Data) throws -> (Int, Int) {
        guard let header = String(data: data, encoding: .utf8) else { throw OwnerGatewayError.invalidResponse }
        let lines = header.components(separatedBy: "\r\n")
        let statusLine = (lines.first ?? "").split(separator: " ")
        guard statusLine.count >= 2, ["HTTP/1.0", "HTTP/1.1"].contains(String(statusLine[0])),
              let status = Int(statusLine[1]), (200...299).contains(status) || (400...599).contains(status) else {
            throw OwnerGatewayError.invalidResponse
        }
        var fields: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":"), colon != line.startIndex else { throw OwnerGatewayError.invalidResponse }
            let key = String(line[..<colon]).lowercased()
            guard fields[key] == nil else { throw OwnerGatewayError.invalidResponse }
            fields[key] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        guard fields["transfer-encoding"] == nil, let raw = fields["content-length"],
              !raw.isEmpty, raw.utf8.allSatisfy({ (48...57).contains($0) }),
              let length = Int(raw), (1...8_000_000).contains(length) else { throw OwnerGatewayError.invalidResponse }
        return (status, length)
    }
}

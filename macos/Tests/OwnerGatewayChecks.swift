import Foundation
import Security
import Darwin

final class CheckedOwnerBackend: OwnerGatewayBackend {
    let wrapped: OwnerGatewayBackend
    let capability: String
    private let lock = NSLock()
    private var count = 0
    private var mutations = 0
    private var routes: [String] = []
    private var exposed = false
    private var bufferedHealth = false
    var calls: Int { lock.lock(); defer { lock.unlock() }; return count }
    var writes: Int { lock.lock(); defer { lock.unlock() }; return mutations }
    var paths: [String] { lock.lock(); defer { lock.unlock() }; return routes }
    var leaked: Bool { lock.lock(); defer { lock.unlock() }; return exposed }
    var readMultiBufferHealth: Bool { lock.lock(); defer { lock.unlock() }; return bufferedHealth }
    init(_ wrapped: OwnerGatewayBackend, capability: String) { self.wrapped = wrapped; self.capability = capability }
    func request(_ route: OwnerGatewayRoute) throws -> (Int, Data) {
        lock.lock(); count += 1; mutations += route.body == nil ? 0 : 1; routes.append(route.path); lock.unlock()
        let result = try wrapped.request(route)
        if route.path == "/owner/health", result.0 == 200, result.1.count > 8192 {
            lock.lock(); bufferedHealth = true; lock.unlock()
        }
        let text = String(data: result.1, encoding: .utf8) ?? ""
        lock.lock(); exposed = exposed || text.contains(capability); lock.unlock()
        return result
    }
}

enum GatewayChecks {
    static var probePIDs: Set<pid_t> = []
    static func signing(_ url: URL) throws -> [String: Any] {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess else { throw OwnerGatewayError.invalidPolicy }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let value = info as? [String: Any], let hash = value[kSecCodeInfoUnique as String] as? Data,
              let identifier = value[kSecCodeInfoIdentifier as String] as? String else { throw OwnerGatewayError.invalidPolicy }
        var result: [String: Any] = ["uid": getuid(), "hash": hash.map { String(format: "%02x", $0) }.joined(), "identifier": identifier]
        let flags = (value[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        result["hardened_runtime"] = flags & SecCodeSignatureFlags.runtime.rawValue != 0
        if let team = value[kSecCodeInfoTeamIdentifier as String] as? String { result["team"] = team }
        return result
    }
    static func peer(_ value: [String: Any], uid: uid_t? = nil) throws -> OwnerGatewayPeer {
        let uid = uid ?? (value["uid"] as! NSNumber).uint32Value
        if let team = value["team"] as? String {
            return try OwnerGatewayPeer(uid: uid, team: team, identifier: value["identifier"] as! String,
                                        codeHashes: [value["hash"] as! String])
        }
        return try .fixture(uid: uid, codeHash: value["hash"] as! String)
    }

    static func invoke(_ service: String, endpoint: NSXPCListenerEndpoint, policy: [String: Any], mode: String) throws -> [String: Bool] {
        let connection = NSXPCConnection(serviceName: service)
        connection.remoteObjectInterface = NSXPCInterface(with: OwnerGatewayProbeRPC.self)
        connection.resume()
        defer { connection.invalidate() }
        let done = DispatchSemaphore(value: 0)
        var response: Data?
        var failed = false
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in failed = true; done.signal() }) as? OwnerGatewayProbeRPC else {
            throw OwnerGatewayError.unavailable
        }
        proxy.run(endpoint, peerPolicy: try JSONSerialization.data(withJSONObject: policy), mode: mode) {
            response = $0; done.signal()
        }
        guard done.wait(timeout: .now() + 100) == .success, !failed, let response,
              let value = try JSONSerialization.jsonObject(with: response) as? [String: Any],
              let checks = value["checks"] as? [String: Bool] else { throw OwnerGatewayError.invalidResponse }
        if let pid = value["pid"] as? NSNumber, pid.int32Value > 0, pid.int32Value != getpid() {
            probePIDs.insert(pid.int32Value)
        }
        return checks
    }
    static func quit(_ service: String) {
        let connection = NSXPCConnection(serviceName: service)
        connection.remoteObjectInterface = NSXPCInterface(with: OwnerGatewayProbeRPC.self)
        connection.resume()
        let done = DispatchSemaphore(value: 0)
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in done.signal() } as? OwnerGatewayProbeRPC
        proxy?.quit { done.signal() }
        _ = done.wait(timeout: .now() + 5)
        connection.invalidate()
    }

    static func retireSession(_ service: String, endpoint: NSXPCListenerEndpoint, policy: [String: Any],
                              retire: () -> Void) throws -> Bool {
        // Keep the helper's control connection and exported probe object alive
        // while the gateway changes generation. An exited helper cannot make
        // an old-session invalidation test pass accidentally.
        let connection = NSXPCConnection(serviceName: service)
        connection.remoteObjectInterface = NSXPCInterface(with: OwnerGatewayProbeRPC.self)
        connection.resume()
        defer { connection.invalidate() }
        var failed = false
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in failed = true }) as? OwnerGatewayProbeRPC else {
            throw OwnerGatewayError.unavailable
        }
        func run(_ mode: String) throws -> (pid_t, [String: Bool]) {
            let done = DispatchSemaphore(value: 0)
            var response: Data?
            proxy.run(endpoint, peerPolicy: try JSONSerialization.data(withJSONObject: policy), mode: mode) {
                response = $0; done.signal()
            }
            guard done.wait(timeout: .now() + 45) == .success, !failed, let response,
                  let value = try JSONSerialization.jsonObject(with: response) as? [String: Any],
                  let pid = value["pid"] as? Int32, pid > 0,
                  let checks = value["checks"] as? [String: Bool], checks["unexpected_error"] != true else {
                throw OwnerGatewayError.invalidResponse
            }
            probePIDs.insert(pid)
            return (pid, checks)
        }
        let before = try run("hold")
        guard before.1["prepared"] == true, before.1["held_channel_authorized"] == true else { return false }
        retire()
        let after = try run("retired")
        return before.0 == after.0 && after.1["retired_channel_refuses_setup_input"] == true
    }

    static func pureChecks() throws -> [String: Bool] {
        let definition = OwnerSetupAuthorization.definition
        var result = ["dedicated_owner_rule_validated": OwnerSetupAuthorization.validDefinition(definition)]
        let peer = try OwnerGatewayPeer(uid: getuid(), team: "WBULD6N4NQ", identifier: "com.fainir.accountaccess",
                                        codeHashes: [String(repeating: "0", count: 40)])
        result["production_peer_requirement_compiles"] = !peer.requirement.isEmpty
        result["code_identity_injection_rejected"] = (try? OwnerGatewayPeer(uid: getuid(), team: "BAD\" or true",
            identifier: "com.fainir.accountaccess", codeHashes: [String(repeating: "0", count: 40)])) == nil
        for (label, field, value) in [("root_shortcut", "allow-root", true as Any),
            ("shared_credentials", "shared", true), ("no_user_auth", "authenticate-user", false),
            ("non_owner_auth", "session-owner", false), ("indefinite_auth", "timeout", 2147483647),
            ("numeric_boolean", "authenticate-user", 1), ("boolean_timeout", "timeout", true),
            ("fractional_timeout", "timeout", 30.1), ("unlimited_tries", "tries", 10000)] {
            var changed = definition; changed[field] = value
            result["reject_" + label] = !OwnerSetupAuthorization.validDefinition(changed)
        }
        var changed = definition; changed["class"] = "allow"
        result["allow_authorization_rule_rejected"] = !OwnerSetupAuthorization.validDefinition(changed)
        result["legacy_long_lived_delegation_rejected"] = !OwnerSetupAuthorization.validDefinition([
            "class": "rule", "rule": [kAuthorizationRuleAuthenticateAsSessionUser]])
        result["short_os_authorization_rejected"] = !OwnerSetupAuthorization.check(Data(repeating: 0, count: 31))
        var reference: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess, let reference else {
            throw OwnerGatewayError.unavailable
        }
        defer { AuthorizationFree(reference, [.destroyRights]) }
        var form = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(reference, &form) == errAuthorizationSuccess else { throw OwnerGatewayError.unavailable }
        let external = withUnsafeBytes(of: &form) { Data($0) }
        var imported: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&form, &imported) == errAuthorizationSuccess, let imported else {
            throw OwnerGatewayError.unavailable
        }
        defer { AuthorizationFree(imported, []) }
        // An undefined right can inherit an allow rule on a CI host. Importing
        // an OS reference is not proof of owner approval. The dedicated rule
        // and exact returned right are checked by the production verifier.
        var exportedAgain = AuthorizationExternalForm()
        result["os_authorization_reference_round_trip"] = AuthorizationMakeExternalForm(imported, &exportedAgain) == errAuthorizationSuccess
        result["host_default_cannot_replace_dedicated_rule"] = !OwnerSetupAuthorization.granted(imported, flags: [])
        result["unconfigured_or_ungranted_setup_rejected"] = !OwnerSetupAuthorization.check(external)
        let grant = try JSONSerialization.data(withJSONObject: ["account": "demo-web"])
        for (name, route) in [("query_route", "owner/grant?x=1"), ("traversal_route", "owner/../grant"),
            ("external_route", "https://example.test"), ("local_install_route", "owner/install"),
            ("browser_handoff_route", "owner/browser-session/start")] {
            result["reject_" + name] = (try? OwnerGatewayRoute(route, body: grant)) == nil
        }
        let standard: [String: Any] = ["website": "https://app.example.org", "method": "totp", "consent": true]
        let standardSMS: [String: Any] = ["method": "sms", "sender": "Example", "template": "Example sign-in: {code}"]
        func standardRoute(_ changes: [String: Any]) -> OwnerGatewayRoute? {
            try? OwnerGatewayRoute("owner/standard-site", body: JSONSerialization.data(
                withJSONObject: standard.merging(changes) { _, new in new }))
        }
        result["standard_site_requires_owner_setup"] = [[:], ["method": "password"], standardSMS].allSatisfy {
            standardRoute($0)?.requiresSetup == true
        }
        let invalidSites: [[String: Any]] = [["method": "sms"], ["consent": false], ["consent": 1],
            ["website": "https://app.example.org/logout"], ["website": "http://app.example.org"],
            ["website": "https://a@app.example.org"], ["website": "https://app.example.org:80"],
            ["website": "https://127.0.0.1"], ["website": "https://xn--example.org"],
            ["agents": ["all"]], ["sender": "Example"], ["method": "custom"], ["selector": "form"],
            standardSMS.merging(["template": "Example sign-in: 000000 {code}"]) { _, new in new }]
        result["standard_site_rejects_extra_authority_and_unsafe_origins"] = invalidSites.allSatisfy {
            standardRoute($0) == nil
        }
        let unusedSite: [String: Any] = ["account": "standard-" + String(repeating: "a", count: 24), "consent": true]
        result["unused_standard_site_removal_requires_owner_consent"] = try OwnerGatewayRoute(
            "owner/standard-site/remove", body: JSONSerialization.data(withJSONObject: unusedSite)).requiresSetup
        result["unused_standard_site_removal_rejects_other_accounts_or_extra_fields"] = [
            ["account": "demo-web"], ["consent": false], ["consent": 1], ["force": true]
        ].allSatisfy { (change: [String: Any]) in
            (try? OwnerGatewayRoute("owner/standard-site/remove",
                body: JSONSerialization.data(withJSONObject: unusedSite.merging(change) { _, new in new }))) == nil
        }
        let site = "website-" + String(repeating: "a", count: 24)
        func websiteRoute(_ route: String, _ body: [String: Any]) -> OwnerGatewayRoute? {
            try? OwnerGatewayRoute(route, body: JSONSerialization.data(withJSONObject: body))
        }
        func importRoute(_ count: Int, padding: Int = 0) -> OwnerGatewayRoute? {
            websiteRoute("owner/import/apply", ["id": String(repeating: "c", count: 48) + String(repeating: "x", count: padding),
                "selections": (0..<count).map { ["row": String($0), "account": site, "operations": ["session"], "include_authenticator": false] as [String: Any] }])
        }
        result["one_import_takes_thousands_of_websites_with_owner_authorization"] =
            importRoute(2000)?.requiresSetup == true && importRoute(2000)?.requestTimeout == 70 && importRoute(1, padding: 1_000_000) == nil
        let address: [String: Any] = ["login_url": "https://shop.example.org/users/sign_in", "consent": true]
        let textMethod: [String: Any] = ["account": site, "method": "sms", "consent": true, "sender": "Example",
                                         "template": "Your Example code is {code}"]
        let mailMethod: [String: Any] = ["account": site, "method": "email", "consent": true, "sender": "example.org",
                                         "mailbox": "mailbox-" + String(repeating: "b", count: 24)]
        let extra: [String: Any] = ["account": site, "address": "https://login.example.org", "consent": true]
        let removal: [String: Any] = ["account": site, "consent": true]
        let everyWebsite: [String: Any] = ["mailbox": "gmail-mailbox-" + String(repeating: "b", count: 24), "consent": true]
        result["one_mailbox_for_every_website_needs_owner_authorization_and_can_be_stopped_without_it"] =
            websiteRoute("owner/website/mailbox", everyWebsite)?.requiresSetup == true
            && websiteRoute("owner/website/mailbox", ["mailbox": NSNull(), "consent": true])?.requiresSetup == false
            && [["mailbox": "other", "consent": true], ["mailbox": NSNull(), "consent": 1], ["mailbox": NSNull()],
                everyWebsite.merging(["sender": "example.org"]) { _, new in new }].allSatisfy { websiteRoute("owner/website/mailbox", $0) == nil }
        result["stopping_the_phone_for_every_website_only_reduces_access"] =
            websiteRoute("owner/website/phone", ["stop": true, "consent": true])?.requiresSetup == false
            && [["stop": false, "consent": true], ["stop": 1, "consent": true], ["stop": true], ["consent": true],
                ["stop": true, "consent": true, "account": site]].allSatisfy { websiteRoute("owner/website/phone", $0) == nil }
        result["website_removal_only_reduces_access"] = websiteRoute("owner/website/remove", removal)?.requiresSetup == false
        result["website_setup_requires_owner_authorization"] = [
            ("owner/website", address), ("owner/website", address.merging(["earlier": "personal-namecheap"]) { _, new in new }),
            ("owner/website/method", textMethod), ("owner/website/method", mailMethod),
            ("owner/website/method", ["account": site, "method": "totp", "consent": true]), ("owner/website/address", extra),
            ("owner/standard-site/remove", ["account": site, "consent": true])
        ].allSatisfy { (route: String, body: [String: Any]) in websiteRoute(route, body)?.requiresSetup == true }
        let unsafeWebsites: [(String, [String: Any], [String: Any])] = [
            ("owner/website", address, ["login_url": "http://shop.example.org/login"]),
            ("owner/website", address, ["login_url": "https://shop.example.org/login?token=private"]),
            ("owner/website", address, ["login_url": "https://shop.example.org:8443/login"]),
            ("owner/website", address, ["login_url": "https://127.0.0.1/login"]),
            ("owner/website", address, ["login_url": "https://a@shop.example.org/login"]),
            ("owner/website", address, ["login_url": "https://shop.example.org"]),
            ("owner/website", address, ["consent": 1]), ("owner/website", address, ["agents": ["all"]]),
            ("owner/website", address, ["earlier": "personal-pypi"]), ("owner/website", address, ["earlier": NSNull()]),
            ("owner/website/method", textMethod, ["template": "Your code is 482913 {code}"]),
            ("owner/website/method", textMethod, ["account": "demo-web"]), ("owner/website/method", textMethod, ["method": "email"]),
            ("owner/website/method", mailMethod, ["sender": "*.example.org"]), ("owner/website/method", mailMethod, ["mailbox": "all"]),
            ("owner/website/method", mailMethod, ["consent": false]), ("owner/website/method", mailMethod, ["method": "passkey"]),
            ("owner/website/address", extra, ["address": "https://login.example.org/path"]),
            ("owner/website/address", extra, ["address": "http://login.example.org"]),
            ("owner/website/address", extra, ["account": "standard-" + String(repeating: "a", count: 24)]),
            ("owner/website/address", extra, ["consent": false]),
            ("owner/website/remove", removal, ["consent": 1]), ("owner/website/remove", removal, ["account": "demo-web"]),
            ("owner/website/remove", removal, ["account": "standard-" + String(repeating: "a", count: 24)]),
            ("owner/website/remove", removal, ["all": true])]
        result["website_setup_rejects_unsafe_addresses_and_extra_authority"] = unsafeWebsites.allSatisfy {
            websiteRoute($0.0, $0.1.merging($0.2) { _, new in new }) == nil
        }
        let loginExportBody = try JSONSerialization.data(withJSONObject: ["account": "demo-web"])
        let loginExport = try OwnerGatewayRoute("owner/account/export", body: loginExportBody)
        let loginForget = try OwnerGatewayRoute("owner/account/forget", body: loginExportBody)
        result["saved_login_export_requires_owner_authorization"] = loginExport.requiresSetup
        result["saved_login_forget_is_explicit_restricted_action"] = !loginForget.requiresSetup
        let exampleUpdate: [String: Any] = ["account": "personal-store", "fingerprint": String(repeating: "a", count: 64)]
        result["browser_update_requires_exact_binding_and_owner_setup"] = try OwnerGatewayRoute("owner/browser-update",
            body: JSONSerialization.data(withJSONObject: exampleUpdate)).requiresSetup
        result["browser_update_rejects_missing_or_extra_authority"] = [
            [:], ["account": "../bad", "fingerprint": String(repeating: "a", count: 64)],
            ["account": "personal-store", "fingerprint": "bad"],
            exampleUpdate.merging(["url": "https://unreviewed.example"]) { _, new in new }
        ].allSatisfy { (try? OwnerGatewayRoute("owner/browser-update", body: JSONSerialization.data(withJSONObject: $0))) == nil }
        let phoneSetup = try OwnerGatewayRoute("owner/phone/test/configure", body: JSONSerialization.data(withJSONObject: ["sender": "Fixture sender"]))
        let emptyTest = try JSONSerialization.data(withJSONObject: [:] as [String: Any])
        let phoneStart = try OwnerGatewayRoute("owner/phone/test/start", body: emptyTest)
        let phoneCheck = try OwnerGatewayRoute("owner/phone/test/check", body: emptyTest)
        let phoneCancel = try OwnerGatewayRoute("owner/phone/test/cancel", body: emptyTest)
        result["phone_test_start_and_configuration_require_owner_setup"] = phoneSetup.requiresSetup
            && phoneStart.requiresSetup
        result["phone_test_poll_and_cancel_keep_existing_owner_channel_without_new_approval"] =
            !phoneCheck.requiresSetup && !phoneCancel.requiresSetup
        result["phone_test_rejects_arbitrary_window_or_code_arguments"] = ["start", "check", "cancel"].allSatisfy { action in
            (try? OwnerGatewayRoute("owner/phone/test/" + action,
                body: JSONSerialization.data(withJSONObject: ["code": "123456"]))) == nil
        }
        result["phone_test_sender_rejects_empty_controls_and_oversize"] = ["", " ", "sender\n", "x" + String(UnicodeScalar(0)!), String(repeating: "x", count: 201)].allSatisfy {
            (try? OwnerGatewayRoute("owner/phone/test/configure", body: JSONSerialization.data(withJSONObject: ["sender": $0]))) == nil
        }
        let harelID = String(repeating: "a", count: 32)
        let harelStart: [String: Any] = ["id": harelID, "mailbox": "mailbox-" + String(repeating: "b", count: 24),
            "identity": "000000000", "phone": "0500000000", "consent": true]
        result["harel_start_requires_native_setup"] = try OwnerGatewayRoute("owner/harel/start", body: JSONSerialization.data(withJSONObject: harelStart)).requiresSetup
        let smsPrepare: [String: Any] = ["id": harelID, "sender": "Harel Fixture",
                                        "template": "Harel login: {code}", "consent": true]
        result["harel_sms_prepare_and_start_require_native_setup"] =
            try OwnerGatewayRoute("owner/harel/sms/prepare", body: JSONSerialization.data(withJSONObject: smsPrepare)).requiresSetup
            && OwnerGatewayRoute("owner/harel/sms/start", body: JSONSerialization.data(withJSONObject: ["id": harelID])).requiresSetup
        result["harel_sms_poll_cancel_consume_only_current_attempt"] = try ["check", "cancel"].allSatisfy {
            !(try OwnerGatewayRoute("owner/harel/sms/" + $0, body: JSONSerialization.data(withJSONObject: ["id": harelID]))).requiresSetup
        }
        result["harel_sms_rejects_unapproved_filters_and_extra_authority"] = [
            smsPrepare.merging(["consent": 1], uniquingKeysWith: { _, new in new }),
            smsPrepare.merging(["sender": "Harel\n"], uniquingKeysWith: { _, new in new }),
            smsPrepare.merging(["template": "Harel {code} {code}"], uniquingKeysWith: { _, new in new }),
            smsPrepare.merging(["identity": "000000000"], uniquingKeysWith: { _, new in new })
        ].allSatisfy { (try? OwnerGatewayRoute("owner/harel/sms/prepare", body: JSONSerialization.data(withJSONObject: $0))) == nil }
        result["harel_continuations_consume_only_existing_attempt"] = try [
            ("code", ["id": harelID, "code": "654321"]), ("approve", ["id": harelID, "candidate": harelID]),
            ("check", ["id": harelID]), ("cancel", ["id": harelID])
        ].allSatisfy { !((try OwnerGatewayRoute("owner/harel/" + $0.0, body: JSONSerialization.data(withJSONObject: $0.1))).requiresSetup) }
        result["harel_rejects_extra_targets_and_unapproved_start"] = [
            harelStart.merging(["url": "https://unreviewed.invalid"], uniquingKeysWith: { _, new in new }),
            harelStart.merging(["consent": 1], uniquingKeysWith: { _, new in new }),
            harelStart.merging(["mailbox": "gmail-mailbox-" + String(repeating: "b", count: 24)], uniquingKeysWith: { _, new in new })
        ].allSatisfy { (try? OwnerGatewayRoute("owner/harel/start", body: JSONSerialization.data(withJSONObject: $0))) == nil }
        result["harel_rejects_code_or_filter_in_check_and_approval"] = [
            ("check", ["id": harelID, "code": "654321"]),
            ("approve", ["id": harelID, "candidate": harelID, "sender": "unreviewed@example.test"]),
            ("code", ["id": harelID, "code": "654321\n"])
        ].allSatisfy { (try? OwnerGatewayRoute("owner/harel/" + $0.0, body: JSONSerialization.data(withJSONObject: $0.1))) == nil }
        result["saved_login_routes_require_exact_account_handle"] = [
            ["account": "../etc"], ["account": "Demo"], ["account": "demo-web", "path": "unsafe"], [:]
        ].allSatisfy {
            let body = (try? JSONSerialization.data(withJSONObject: $0)) ?? Data()
            return (try? OwnerGatewayRoute("owner/account/export", body: body)) == nil
                && (try? OwnerGatewayRoute("owner/account/forget", body: body)) == nil
        }
        let bitwardenUUID = "12345678-1234-1234-1234-123456789abc"
        let bitwardenConnect: [String: Any] = ["region": "us", "client_id": "user." + bitwardenUUID,
            "client_secret": "synthetic-api-secret", "master_password": "  synthetic 🔐 master  ", "consent_vault_access": true]
        let bitwardenBody = try JSONSerialization.data(withJSONObject: bitwardenConnect)
        let bitwardenRoute = try OwnerGatewayRoute("owner/bitwarden/connect", body: bitwardenBody)
        result["bitwarden_connect_requires_setup_and_bounded_budget"] = bitwardenRoute.requiresSetup && bitwardenRoute.requestTimeout == 70
        var bitwardenInvalid = [[String: Any]]()
        for (key, invalid) in [("region", "self-hosted" as Any), ("client_id", "user." + bitwardenUUID.uppercased()),
                               ("client_secret", "bad\nsecret"), ("client_secret", String(repeating: "x", count: 8193)),
                               ("master_password", "bad\0password"), ("master_password", String(repeating: "x", count: 4097)),
                               ("consent_vault_access", false), ("consent_vault_access", 1), ("command", "caller-selected")] {
            var body = bitwardenConnect; body[key] = invalid; bitwardenInvalid.append(body)
        }
        var missingConsent = bitwardenConnect; missingConsent.removeValue(forKey: "consent_vault_access")
        bitwardenInvalid.append(missingConsent)
        result["bitwarden_connect_rejects_invalid_scope_credentials_and_numeric_consent"] = bitwardenInvalid.allSatisfy {
            (try? OwnerGatewayRoute("owner/bitwarden/connect", body: JSONSerialization.data(withJSONObject: $0))) == nil
        }
        let bitwardenIdentity = ["id": String(repeating: "b", count: 32), "generation": String(repeating: "a", count: 32)]
        let disconnectBitwarden = try OwnerGatewayRoute("owner/bitwarden/disconnect", body: JSONSerialization.data(withJSONObject: bitwardenIdentity))
        let bitwardenStateBudget = try OwnerGatewayRoute("owner/state", body: nil).requestTimeout
        result["bitwarden_disconnect_is_restriction_with_normal_budget"] = !disconnectBitwarden.requiresSetup && disconnectBitwarden.requestTimeout == 35
            && bitwardenStateBudget == 35
        var badBitwardenIdentity = bitwardenIdentity; badBitwardenIdentity["generation"]! += "\n"
        let bitwardenLink: [String: Any] = ["account": "fixture", "connection": ["provider": "bitwarden",
            "connection": bitwardenIdentity["id"]!, "connection_generation": bitwardenIdentity["generation"]!, "item": bitwardenUUID]]
        let linkedBitwarden = try OwnerGatewayRoute("owner/password-sync", body: JSONSerialization.data(withJSONObject: bitwardenLink))
        var badBitwardenLink = bitwardenLink
        var badConnection = bitwardenLink["connection"] as! [String: String]; badConnection["item"] = "arbitrary-name"
        badBitwardenLink["connection"] = badConnection
        result["bitwarden_exact_item_and_generation_are_validated"] = linkedBitwarden.requiresSetup && linkedBitwarden.requestTimeout == 35
            && (try? OwnerGatewayRoute("owner/password-sync", body: JSONSerialization.data(withJSONObject: badBitwardenLink))) == nil
            && (try? OwnerGatewayRoute("owner/bitwarden/disconnect", body: JSONSerialization.data(withJSONObject: badBitwardenIdentity))) == nil
        for (name, header) in [("duplicate_http_length", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\ncontent-length: 2"),
            ("chunked_http", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2"),
            ("http_redirect", "HTTP/1.1 302 Found\r\nContent-Length: 2"),
            ("oversized_http", "HTTP/1.0 200 OK\r\nContent-Length: 8000001")] {
            result["reject_" + name] = (try? OwnerUnixBackend.responseHeader(Data(header.utf8))) == nil
        }
        let good = try OwnerUnixBackend.responseHeader(Data("HTTP/1.0 200 OK\r\nContent-Length: 2".utf8))
        result["bounded_http_framing"] = good.0 == 200 && good.1 == 2
        final class Echo: OwnerGatewayBackend {
            func request(_ route: OwnerGatewayRoute) throws -> (Int, Data) { (200, Data("{}".utf8)) }
        }
        final class EnrollmentProbe: OwnerVaultEnrollmentBackend {
            var enrolled = 0, ordinary = 0
            func request(_ route: OwnerGatewayRoute) throws -> (Int, Data) { ordinary += 1; return (200, Data("{}".utf8)) }
            func enroll(_ approval: OwnerEnrollmentApproval) throws -> (Int, Data) { enrolled += 1; return (202, Data("{}".utf8)) }
        }
        let enrollmentBody = Data("{}".utf8)
        result["vault_enrollment_requires_setup"] = try OwnerGatewayRoute("owner/vault/enroll", body: enrollmentBody).requiresSetup
        result["vault_enrollment_rejects_caller_configuration"] = ["vault_id", "path", "owner_uid", "password", "command"].allSatisfy {
            (try? OwnerGatewayRoute("owner/vault/enroll", body: JSONSerialization.data(withJSONObject: [$0: "untrusted"]))) == nil
        }
        let probe = EnrollmentProbe()
        var enrollmentTime: TimeInterval = 100
        let enrolling = OwnerGatewaySession.fixture(backend: probe, authorize: { $0 == Data(repeating: 0x45, count: 32) }, clock: { enrollmentTime })
        enrolling.request("owner/vault/enroll", body: enrollmentBody) { status, _ in result["unapproved_vault_enrollment_refused"] = status == 403 && probe.enrolled == 0 }
        enrolling.authorizeSetup(Data(repeating: 0x00, count: 32)) { result["invalid_vault_enrollment_proof_refused"] = !$0 }
        enrolling.request("owner/vault/enroll", body: enrollmentBody) { status, _ in result["invalid_vault_enrollment_proof_refused"] = result["invalid_vault_enrollment_proof_refused"] == true && status == 403 && probe.enrolled == 0 }
        enrolling.authorizeSetup(Data(repeating: 0x45, count: 32)) { accepted in
            if !accepted { result["approved_vault_enrollment_uses_typed_authority"] = false }
        }
        enrolling.request("owner/vault/enroll", body: enrollmentBody) { status, _ in result["approved_vault_enrollment_uses_typed_authority"] = status == 202 && probe.enrolled == 1 && probe.ordinary == 0 }
        enrollmentTime = 701
        enrolling.request("owner/vault/enroll", body: enrollmentBody) { status, _ in result["expired_vault_enrollment_refused"] = status == 403 && probe.enrolled == 1 }
        enrolling.close()
        enrolling.request("owner/vault/enroll", body: enrollmentBody) { status, _ in result["closed_vault_enrollment_refused"] = status == 403 && probe.enrolled == 1 }
        let legacy = OwnerGatewaySession.fixture(backend: Echo(), authorize: { _ in true })
        legacy.authorizeSetup(Data(repeating: 0x45, count: 32)) { _ in }
        legacy.request("owner/vault/enroll", body: enrollmentBody) { status, _ in result["vault_enrollment_not_forwarded_to_legacy_backend"] = status == 503 }
        legacy.close()
        var now: TimeInterval = 100
        let session = OwnerGatewaySession.fixture(backend: Echo(), authorize: { $0 == Data(repeating: 0x41, count: 32) }, clock: { now })
        var accepted = false
        session.authorizeSetup(Data(repeating: 0x41, count: 32)) { accepted = $0 }
        result["fixture_setup_session_authorizes"] = accepted
        now = 701
        session.request("owner/grant", body: grant) { result["setup_session_expires"] = $0 == 403 && !$1.isEmpty }
        session.close()
        session.authorizeSetup(Data(repeating: 0x41, count: 32)) { result["closed_session_cannot_reauthorize"] = !$0 }
        let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
        let racing = OwnerGatewaySession.fixture(backend: Echo(), authorize: { _ in
            entered.signal(); return release.wait(timeout: .now() + 5) == .success
        })
        final class Outcome: @unchecked Sendable {
            private let lock = NSLock()
            private var value = true
            func save(_ value: Bool) { lock.lock(); self.value = value; lock.unlock() }
            var reopened: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let outcome = Outcome()
        DispatchQueue.global().async {
            racing.authorizeSetup(Data(repeating: 0x41, count: 32)) { outcome.save($0); finished.signal() }
        }
        guard entered.wait(timeout: .now() + 5) == .success else { throw OwnerGatewayError.unavailable }
        racing.close(); release.signal()
        guard finished.wait(timeout: .now() + 5) == .success else { throw OwnerGatewayError.unavailable }
        result["authorization_cannot_survive_disconnect"] = !outcome.reopened
        return result
    }
}

@main struct OwnerGatewayChecksMain {
    static func main() {
        var stage = "initial"
        var trusted = "", denied = ""
        var helpersStopped = false
        func stopHelpers() {
            guard !helpersStopped else { return }
            helpersStopped = true
            if !trusted.isEmpty { GatewayChecks.quit(trusted) }
            if !denied.isEmpty { GatewayChecks.quit(denied) }
        }
        defer { stopHelpers() }
        do {
            let input = FileHandle.standardInput.readDataToEndOfFile()
            guard input.count <= 4096, let values = try JSONSerialization.jsonObject(with: input) as? [String: Any],
                  let path = values["socket"] as? String, let healthPath = values["health_socket"] as? String,
                  let capability = values["capability"] as? String,
                  let trustedID = values["trusted_service"] as? String, let deniedID = values["denied_service"] as? String else {
                throw OwnerGatewayError.invalidPolicy
            }
            trusted = trustedID; denied = deniedID
            stage = "pure_policy"
            var checks = try GatewayChecks.pureChecks()
            stage = "bounded_readiness_health"
            let stalled = try OwnerUnixBackend.fixture(path: healthPath, capability: capability, port: 8765)
            let began = ProcessInfo.processInfo.systemUptime
            do { _ = try stalled.health(timeout: 0.15); throw OwnerGatewayError.invalidPolicy }
            catch OwnerGatewayError.invalidResponse { }
            catch OwnerGatewayError.unavailable { }
            let elapsed = ProcessInfo.processInfo.systemUptime - began
            checks["health_readiness_deadline_enforced"] = elapsed >= 0.1 && elapsed < 2
            var invalid = 0
            for limit: TimeInterval in [0, -1, 36, .infinity, .nan] {
                do { _ = try stalled.health(timeout: limit); throw OwnerGatewayError.invalidResponse }
                catch OwnerGatewayError.invalidPolicy { invalid += 1 }
            }
            checks["invalid_health_timeouts_rejected"] = invalid == 5
            stage = "private_unix_backend"
            let backend = CheckedOwnerBackend(try OwnerUnixBackend.fixture(path: path, capability: capability, port: 8765), capability: capability)
            let bundle = Bundle.main.bundleURL
            let trustedURL = bundle.appendingPathComponent("Contents/XPCServices/TrustedProbe.xpc")
            let deniedURL = bundle.appendingPathComponent("Contents/XPCServices/DeniedProbe.xpc")
            stage = "trusted_signature"
            let trustedSignature = try GatewayChecks.signing(trustedURL)
            stage = "denied_signature"
            let deniedSignature = try GatewayChecks.signing(deniedURL)
            checks["test_clients_have_distinct_code_hashes"] = trustedSignature["hash"] as? String != deniedSignature["hash"] as? String
            stage = "host_signature"
            let ownSignature = try GatewayChecks.signing(bundle)
            checks["hardened_test_peers"] = [ownSignature, trustedSignature, deniedSignature]
                .allSatisfy { $0["hardened_runtime"] as? Bool == true }
            var serverPolicy = ownSignature
            serverPolicy["login_url"] = values["login_url"]
            stage = "construct_peer_requirement"
            let delegate = OwnerGatewayListener(peer: try GatewayChecks.peer(trustedSignature), makeSession: {
                .fixture(backend: backend, authorize: { $0 == Data(repeating: 0x41, count: 32) })
            })
            let listener = NSXPCListener.anonymous()
            listener.delegate = delegate
            listener.resume()
            defer { listener.invalidate() }
            stage = "trusted_xpc_journey"
            let journey = try GatewayChecks.invoke(trustedID, endpoint: listener.endpoint, policy: serverPolicy, mode: "journey")
            guard journey["unexpected_error"] != true else { throw OwnerGatewayError.unavailable }
            checks.merge(journey) { _, current in current }
            stage = "retire_live_owner_generation"
            let writesBeforeRetirement = backend.writes
            checks["worker_generation_retires_live_owner_session"] = try GatewayChecks.retireSession(trustedID,
                endpoint: listener.endpoint, policy: serverPolicy, retire: { delegate.invalidateSessions() })
                && backend.writes == writesBeforeRetirement
            let fresh = try GatewayChecks.invoke(trustedID, endpoint: listener.endpoint, policy: serverPolicy, mode: "fresh")
            checks["worker_generation_accepts_new_owner_connection"] = fresh["prepared"] == true
                && fresh["fresh_channel_needs_setup_authorization"] == true && backend.writes == writesBeforeRetirement
            let before = backend.calls
            stage = "untrusted_xpc_peer"
            let untrusted = try GatewayChecks.invoke(deniedID, endpoint: listener.endpoint, policy: serverPolicy, mode: "denied")
            checks["untrusted_helper_ran"] = untrusted["helper_ran"] == true
            checks["untrusted_code_cannot_reach_gateway"] = untrusted["prepared"] == false && backend.calls == before
            stage = "wrong_server_signature"
            let beforeWrites = backend.writes
            var wrong = serverPolicy; wrong["hash"] = String(repeating: "0", count: 40)
            let spoofed = try GatewayChecks.invoke(trustedID, endpoint: listener.endpoint, policy: wrong, mode: "denied")
            checks["client_rejects_wrong_server_code"] = spoofed["helper_ran"] == true && spoofed["prepared"] == false
                && spoofed["failed_prepare_refuses_setup_form"] == true && spoofed["failed_prepare_refuses_credential_request"] == true
                && backend.writes == beforeWrites && backend.paths.dropFirst(before).allSatisfy { $0 == "/owner/health" }
            stage = "wrong_owner_uid"
            let beforeUID = backend.calls
            let other = OwnerGatewayListener(peer: try GatewayChecks.peer(trustedSignature, uid: getuid() + 1), makeSession: {
                .fixture(backend: backend, authorize: { _ in true })
            })
            let otherListener = NSXPCListener.anonymous(); otherListener.delegate = other; otherListener.resume()
            defer { otherListener.invalidate() }
            let wrongUID = try GatewayChecks.invoke(trustedID, endpoint: otherListener.endpoint, policy: serverPolicy, mode: "denied")
            checks["different_owner_uid_rejected"] = wrongUID["helper_ran"] == true && wrongUID["prepared"] == false && backend.calls == beforeUID
            checks["owner_capability_never_returned"] = !backend.leaked
            checks["actual_python_owner_api_reached"] = backend.calls >= 7 && backend.readMultiBufferHealth
            stopHelpers()
            let deadline = Date().addingTimeInterval(5)
            while Date() < deadline && GatewayChecks.probePIDs.contains(where: { kill($0, 0) == 0 }) {
                Thread.sleep(forTimeInterval: 0.05)
            }
            checks["test_helpers_exited"] = !GatewayChecks.probePIDs.isEmpty
                && GatewayChecks.probePIDs.allSatisfy { kill($0, 0) != 0 && errno == ESRCH }
            guard checks.values.allSatisfy({ $0 }) else {
                print(String(data: try JSONSerialization.data(withJSONObject: ["status": "FAILED", "stage": stage,
                    "failed_checks": checks.filter { !$0.value }.keys.sorted()]), encoding: .utf8)!)
                exit(1)
            }
            let output: [String: Any] = ["status": "PASSED", "environment": "controlled-demo", "platform": "macos",
                "production_ready": false, "private_signins": 0, "checks": checks,
                "publisher_signed_peers": ownSignature["team"] != nil
                    && ownSignature["team"] as? String == trustedSignature["team"] as? String
                    && ownSignature["team"] as? String == deniedSignature["team"] as? String,
                "real_owner_auth_approval_tested": false, "root_service_installed": false]
            print(String(data: try JSONSerialization.data(withJSONObject: output, options: [.prettyPrinted, .sortedKeys]), encoding: .utf8)!)
        } catch {
            stopHelpers()
            print("{\"status\":\"FAILED\",\"stage\":\"" + stage + "\",\"production_ready\":false}")
            exit(1)
        }
    }
}

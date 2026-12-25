import AppKit
import Foundation
import CryptoKit
import Vision

final class VerificationRetryFixture: URLProtocol {
    static var verificationRequests = 0
    static var retriedVisible = false
    static var retried = false
    static var stopped = false
    static var ownerPort = 1
    static var ownerToken = "synthetic-ui-session"
    static var invalidProof = false
    static var loseNextSetupResponse = false
    static var ownerRequests = 0
    static var pauseRequests = 0
    static let instanceKey = Data(repeating: 0xaa, count: 32)
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let payload: [String: Any]
        precondition(request.url?.port == Self.ownerPort)
        precondition(request.value(forHTTPHeaderField: "Authorization") == "Bearer " + Self.ownerToken)
        if request.url?.path == "/owner/ready" {
            let challenge = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)!
                .queryItems!.first(where: { $0.name == "challenge" })!.value!
            let proof = HMAC<SHA256>.authenticationCode(for: Data(challenge.utf8), using: SymmetricKey(data: Self.instanceKey))
                .map { String(format: "%02x", $0) }.joined()
            payload = ["proof": Self.invalidProof ? "unverified" : proof]
        } else if request.url?.path == "/owner/stop" {
            Self.ownerRequests += 1
            Self.pauseRequests += 1
            payload = ["status": "STOPPED"]
        } else if Self.stopped {
            Self.ownerRequests += 1
            payload = ["connection_jobs": ["first": ["status": "NEEDS_USER", "attention": ["reason": "browser_action_required"]]]]
        } else if request.url?.path == "/owner/verify" {
            Self.ownerRequests += 1
            Self.verificationRequests += 1
            if Self.loseNextSetupResponse {
                Self.loseNextSetupResponse = false
                client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
                return
            }
            var body = request.httpBody
            if body == nil, let stream = request.httpBodyStream {
                stream.open(); defer { stream.close() }
                var bytes = [UInt8](repeating: 0, count: 1024)
                let count = stream.read(&bytes, maxLength: bytes.count)
                if count > 0 { body = Data(bytes.prefix(count)) }
            }
            let input = body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
            Self.retriedVisible = input?["visible"] as? Bool == true && input?["account"] as? String == "fixture"
            Self.retried = true
            payload = ["id": "second"]
        } else {
            Self.ownerRequests += 1
            payload = ["connection_jobs": Self.retried
                ? ["second": ["status": "CONNECTED"]] : ["first": ["status": "RETRYABLE"]]]
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil,
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: payload))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class OwnerApprovalWindowFixture: NSWindow {
    var approvalFrontRequests = 0
    override func makeKeyAndOrderFront(_ sender: Any?) { approvalFrontRequests += 1 }
}

final class NativeOwnerScreenFixture: DesktopOwnerChannel {
    var isAvailable = false
    private let harelLock = NSLock()
    private var harelLog: [(String, [String: Any])] = []
    private var harelPhase = "WAITING_CODE"
    private var harelRevision = 0
    private var harelDone = false
    private var harelHoldRoute: String?
    private var harelHeldReply: (() -> Void)?
    private var harelPairFailure = false
    var harelRequests: [(String, [String: Any])] { harelLock.withLock { harelLog } }
    func completeHarel() { harelLock.withLock { harelDone = true } }
    func holdHarel(_ route: String) { harelLock.withLock { harelHoldRoute = route } }
    func failNextHarelPair() { harelLock.withLock { harelPairFailure = true } }
    var harelReplyPending: Bool { harelLock.withLock { harelHeldReply != nil } }
    func releaseHarelReply() {
        let reply = harelLock.withLock { () -> (() -> Void)? in
            defer { harelHeldReply = nil }
            return harelHeldReply
        }
        reply?()
    }
    var enrollments = 0
    var lostNextEnrollment = false
    var clientEnrollments = 0
    private let deviceEmailLock = NSLock()
    private var deviceEmailRequestLog: [String] = []
    var deviceEmailRequests: [String] { deviceEmailLock.withLock { deviceEmailRequestLog } }
    private let verificationRequestLock = NSLock()
    private var verificationRequests = 0
    var verificationRequestCount: Int { verificationRequestLock.withLock { verificationRequests } }
    var deviceEmailApplyFailure = false
    var deviceEmailPreview: [String: Any] = [:]
    var googleRequests: [String] = []
    private let sourceRequestLock = NSLock()
    private var sourceRequestLog: [[String: Any]] = []
    var sourceRequests: [[String: Any]] { sourceRequestLock.withLock { sourceRequestLog } }
    private var websiteRequestLog: [[String: Any]] = []
    var websiteRequests: [[String: Any]] { sourceRequestLock.withLock { websiteRequestLog } }
    private var removalLog: [[String: Any]] = []
    var removals: [[String: Any]] { sourceRequestLock.withLock { removalLog } }
    var omitNewWebsite = false
    var androidDelivery = false
    private let mailboxLock = NSLock()
    private var mailboxPosts = 0
    private var mailboxReply: ((Int, Data) -> Void)?
    var mailboxPostCount: Int { mailboxLock.withLock { mailboxPosts } }
    var mailboxResponsePending: Bool { mailboxLock.withLock { mailboxReply != nil } }
    func rejectMailboxResponse() {
        let reply = mailboxLock.withLock { () -> ((Int, Data) -> Void)? in
            defer { mailboxReply = nil }
            return mailboxReply
        }
        reply?(401, OwnerGatewaySession.failure("mailbox_connection_failed"))
    }
    let clientToken = String(repeating: "F", count: 43)
    var websiteChecks: [(String, String)] = []  // How the next website checks end.
    var clientID: String { SHA256.hash(data: Data(clientToken.utf8)).map { String(format: "%02x", $0) }.joined() }
    var state: [String: Any] = ["accounts": [], "catalog": []]
    func prepare(reply: @escaping (Bool) -> Void) { isAvailable = true; reply(true) }
    func authorizeSetup(_ form: Data, reply: @escaping (Bool) -> Void) { reply(form.count == 32) }
    func request(_ route: String, body: Data?, reply: @escaping (Int, Data) -> Void) {
        if route == "owner/standard-site/remove" {
            let input = try! JSONSerialization.jsonObject(with: body!) as! [String: Any]
            sourceRequestLock.withLock { removalLog.append(input) }
            let catalog = state["catalog"] as? [[String: Any]] ?? []
            state["catalog"] = catalog.filter { $0["id"] as? String != input["account"] as? String }
            reply(200, Data("{\"status\":\"REMOVED\"}".utf8))
            return
        }
        if route.hasPrefix("owner/website") {
            let input = try! JSONSerialization.jsonObject(with: body!) as! [String: Any]
            sourceRequestLock.withLock { websiteRequestLog.append(input) }
            let id = "website-" + String(repeating: "f", count: 24)
            var status = "ADDED"
            if route == "owner/website" {
                if !omitNewWebsite { state["catalog"] = [["id": id, "standard_site": true, "website": true, "label": "Fixture website"]] }
            } else {
                if route == "owner/website/mailbox" { state["website_mailbox"] = input["mailbox"] as? String ?? NSNull() }
                if route == "owner/website/phone" { state["website_phone"] = ["prepared": false, "connected": false] }
                status = route == "owner/website/phone" ? "DISCONNECTED" : route == "owner/website/mailbox" ? (input["mailbox"] is String ? "CONNECTED" : "DISCONNECTED")
                    : route == "owner/website/remove" ? "REMOVED" : route == "owner/website/address" ? "APPROVED" : input["method"] as? String == "email" ? "CONNECTED" : "SAVED"
                state["catalog"] = (state["catalog"] as? [[String: Any]] ?? []).map { $0.filter { $0.key != "address_to_review" } }
                state["accounts"] = (state["accounts"] as? [[String: Any]] ?? []).map { $0.merging(["challenges": [[String: Any]]()]) { _, new in new } }
                if status == "REMOVED" {
                    for (list, key) in [("catalog", "id"), ("accounts", "account")] {
                        state[list] = (state[list] as? [[String: Any]] ?? []).filter { $0[key] as? String != input["account"] as? String }
                    }
                }
            }
            reply(200, try! JSONSerialization.data(withJSONObject: ["status": status, "account": id]))
            return
        }
        if route.hasPrefix("owner/harel/") {
            let input = body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
            let response: [String: Any] = harelLock.withLock {
                harelLog.append((route, input))
                if route == "owner/harel/sms/prepare" { harelPhase = "PREPARED"; harelDone = false }
                if route.hasSuffix("/start") {
                    harelPhase = route.contains("/sms/") ? "TESTING" : "WAITING_CODE"
                    harelDone = false
                }
                if route.hasSuffix("/code") { harelPhase = "REVIEW" }
                if route.hasSuffix("/approve") { harelPhase = "TESTING" }
                if route.hasSuffix("/cancel") { harelPhase = "CANCELLED" }
                if harelDone && harelPhase == "TESTING" {
                    harelPhase = "COMPLETED"
                    let account = route.contains("/sms/") ? "personal-harel-sms-login" : "personal-harel"
                    var accounts = state["accounts"] as? [[String: Any]] ?? []
                    accounts.removeAll { $0["account"] as? String == account }
                    accounts.append(["account": account, "label": "Fictional Harel", "route": "browser",
                        "environment": "controlled-demo", "connected": true, "portable_ready": true,
                        "operations": [["name": "status", "description": "Confirm sign-in status"]]])
                    state["accounts"] = accounts
                    if account == "personal-harel-sms-login" { state["harel_sms_setup"] = ["available": false, "connected": true] }
                }
                harelRevision += 1
                var value: [String: Any] = ["id": input["id"] ?? "", "status": harelPhase, "revision": harelRevision]
                if harelPhase == "REVIEW" {
                    value["candidate"] = String(repeating: "c", count: 32)
                    value["review"] = ["sender": "login@example.test", "recipient": "fixture@example.test",
                        "subject": "Fictional Harel sign-in", "template": "Fictional Harel sign-in: {code}"]
                }
                return value
            }
            let encoded = try! JSONSerialization.data(withJSONObject: response)
            let held = harelLock.withLock { () -> Bool in
                guard harelHoldRoute == route else { return false }
                harelHoldRoute = nil
                harelHeldReply = { reply(200, encoded) }
                return true
            }
            if !held { reply(200, encoded) }
            return
        }
        if route == "owner/phone/test/start" {
            reply(200, Data("{\"status\":\"WAITING\"}".utf8))
            return
        }
        if route == "owner/phone/test/check" {
            if androidDelivery {
                state["android_connection_test"] = ["available": true, "configured": true, "pairing_prepared": true,
                                                     "sender": "Fixture sender", "delivery_verified": true]
                reply(200, Data("{\"status\":\"COMPLETED\"}".utf8))
            } else {
                reply(200, Data("{\"status\":\"EXPIRED\"}".utf8))
            }
            return
        }
        if route == "owner/phone/pair" {
            let held = harelLock.withLock { () -> Bool in
                harelLog.append((route, [:]))
                let failure = harelPairFailure
                harelPairFailure = false
                let respond = {
                    reply(failure ? 401 : 200, failure ? OwnerGatewaySession.failure("phone_pairing_failed")
                          : Data("{\"source\":\"personal-harel-sms\",\"status\":\"PAIRED\"}".utf8))
                }
                guard harelHoldRoute == route else { respond(); return false }
                harelHoldRoute = nil
                harelHeldReply = respond
                return true
            }
            _ = held
            return
        }
        let checked = body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        if route == "owner/verify", !websiteChecks.isEmpty, let id = checked["account"] as? String {
            sourceRequestLock.withLock { websiteRequestLog.append(checked) }
            let (status, reason) = websiteChecks.removeFirst()
            state["connection_jobs"] = ["check": ["account": id, "status": status, "reason": reason]]
            state["accounts"] = (state["accounts"] as? [[String: Any]] ?? []).map {
                $0.merging(["challenges": reason.hasPrefix("browser_") ? [["id": "newer", "reason": reason, "kind": "device"]] : []]) { _, new in new }
            }
            reply(200, Data("{\"status\":\"CONNECTING\",\"id\":\"check\"}".utf8)); return
        }
        if route == "owner/verify" { verificationRequestLock.withLock { verificationRequests += 1 } }
        if route == "owner/source" {
            let request = body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
            sourceRequestLock.withLock { sourceRequestLog.append(request) }
            reply(200, Data("{\"status\":\"ENROLLED\"}".utf8)); return
        }
        if route == "owner/source/check" {
            reply(200, Data("{\"status\":\"VERIFIED\"}".utf8)); return
        }
        if ["owner/mailbox/connect", "owner/mailbox/password"].contains(route) {
            mailboxLock.withLock {
                mailboxPosts += 1
                precondition(mailboxReply == nil)
                mailboxReply = reply
            }
            return
        }
        if route.hasPrefix("owner/mailbox/oauth/") {
            googleRequests.append(route)
            if route.hasSuffix("/check") {
                let item = ["id": "gmail-mailbox-" + String(repeating: "a", count: 24),
                    "recipient": "fictional@example.test", "label": "Google mailbox", "kind": "gmail"]
                var connections = state["mailbox_oauth"] as? [[String: Any]] ?? []
                if !connections.isEmpty {
                    connections[0]["reusable_mailbox"] = item
                    connections[0]["mailbox_identity_verified"] = true
                }
                state["mailbox_oauth"] = connections
                reply(200, try! JSONSerialization.data(withJSONObject: ["status": "VERIFIED", "mailbox_identity_verified": true])); return
            }
        }
        if route.hasPrefix("owner/device-email/") {
            deviceEmailLock.withLock { deviceEmailRequestLog.append(route) }
            if route.hasSuffix("/preview") {
                reply(200, try! JSONSerialization.data(withJSONObject: deviceEmailPreview)); return
            }
            if route.hasSuffix("/apply") && deviceEmailApplyFailure {
                reply(409, OwnerGatewaySession.failure("device_email_setup_changed")); return
            }
            if route.hasSuffix("/apply") || route.hasSuffix("/remove") {
                var setups = state["device_email_setups"] as? [[String: Any]] ?? []
                if !setups.isEmpty { setups[0]["connected"] = route.hasSuffix("/apply") }
                state["device_email_setups"] = setups
            }
            reply(200, Data("{\"status\":\"ENROLLED\"}".utf8)); return
        }
        if route == "owner/vault/enroll" {
            enrollments += 1
            if lostNextEnrollment {
                lostNextEnrollment = false
                reply(503, OwnerGatewaySession.failure("owner_channel_unavailable")); return
            }
            reply(202, Data("{\"vault_setup\":{\"status\":\"initializing\"}}".utf8)); return
        }
        if route == "owner/client/enroll" {
            clientEnrollments += 1
            reply(200, try! JSONSerialization.data(withJSONObject: ["status": "ENROLLED", "client_id": clientID, "principal": "generic"]))
            return
        }
        if route == "owner/client/installed" {
            state["managed_client"] = ["status": "INSTALLED", "client_id": clientID, "principal": "generic"]
            state["principals"] = ["generic"]
            reply(200, try! JSONSerialization.data(withJSONObject: ["status": "INSTALLED", "client_id": clientID, "principal": "generic"]))
            return
        }
        reply(200, try! JSONSerialization.data(withJSONObject: state))
    }
    func invalidate() { isAvailable = false }
}

final class AuthenticatorBatchPreviewAction: NSObject {
    let owner: AccountAccess
    init(_ owner: AccountAccess) { self.owner = owner }
    @objc func openReview() {
        owner.chooseAuthenticatorBatch([
            "id": String(repeating: "a", count: 48),
            "accounts": [["index": 0, "label": "Fictional first account"],
                         ["index": 1, "label": "Fictional second account"]],
            "sources": [["id": "first-totp", "label": "Fictional website A", "accounts": ["fixture"]],
                        ["id": "second-totp", "label": "Fictional website B", "accounts": ["fixture"]]]])
    }
}

@main struct OwnerScreenChecks {
    static func waitForHarel(_ condition: () -> Bool) {
        let deadline = Date().addingTimeInterval(5)
        while !condition() && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(condition())
    }

    static func checkHarel(_ owner: AccountAccess, _ channel: NativeOwnerScreenFixture) {
        func harelViews(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(harelViews) }
        owner.fixtureSystemOwnerSelected = true
        owner.systemOwner = DesktopOwnerConnection(makeChannel: { channel }, acquire: { Data(repeating: 0x46, count: 32) })
        owner.systemOwnerReady = true
        let checked: [String: Any] = ["available": true, "mailboxes": [[
            "id": "mailbox-" + String(repeating: "b", count: 24), "label": "Checked fixture mailbox", "recipient": "fixture@example.test"]]]
        owner.harelEmailSetup = checked
        owner.busy = false
        owner.window.setContentSize(NSSize(width: 880, height: 740))
        owner.showHarelEmailSetup()
        owner.window.contentView?.layoutSubtreeIfNeeded()
        precondition(owner.window.contentView!.bounds.width == 880)
        precondition(owner.harelConsent!.frame.width <= owner.stack.bounds.width)
        precondition(owner.harelFields.count == 2 && owner.harelStart?.isEnabled == false)
        owner.harelFields["identity"]!.stringValue = "000000000"
        owner.harelFields["phone"]!.stringValue = "0500000000"
        owner.harelConsent!.state = .on
        owner.harelInputChanged()
        precondition(owner.harelStart?.isEnabled == true)
        let oldFields = owner.harelFields
        let mailboxWrites = channel.mailboxPostCount
        owner.startHarelEmail()
        precondition(oldFields.values.allSatisfy { $0.stringValue.isEmpty })
        waitForHarel { owner.harelPhase == "WAITING_CODE" && !owner.busy }
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/start" }.count == 1)
        owner.harelFields["code"]!.stringValue = "654321"
        let codeField = owner.harelFields["code"]!
        channel.holdHarel("owner/harel/code")
        owner.submitHarelCode()
        precondition(codeField.stringValue.isEmpty)
        waitForHarel { channel.harelReplyPending }
        let pendingID = owner.harelJobID!
        owner.acceptHarel(["id": pendingID, "status": "WAITING_CODE", "revision": owner.harelRevision + 1], id: pendingID, epoch: owner.harelEpoch)
        precondition(owner.busy && owner.harelMutationButton?.isEnabled == false)
        owner.submitHarelCode()
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/code" }.count == 1)
        channel.releaseHarelReply()
        waitForHarel { owner.harelPhase == "REVIEW" && !owner.busy }
        let text = harelViews(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }.joined(separator: " ")
        precondition(text.contains("••••••") && !text.contains("654321"))
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/approve" }.isEmpty)
        let id = owner.harelJobID!
        let epoch = owner.harelEpoch
        owner.acceptHarel(["id": id, "status": "WAITING_CODE", "revision": owner.harelRevision - 1], id: id, epoch: epoch)
        precondition(owner.harelPhase == "REVIEW" && owner.harelFields.isEmpty)
        channel.holdHarel("owner/harel/approve")
        owner.approveHarelEmail()
        waitForHarel { channel.harelReplyPending }
        owner.acceptHarel(["id": id, "status": "REVIEW", "revision": owner.harelRevision + 1], id: id, epoch: epoch)
        precondition(owner.busy && owner.harelMutationButton?.isEnabled == false)
        owner.approveHarelEmail()
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/approve" }.count == 1)
        channel.releaseHarelReply()
        waitForHarel { owner.harelPhase == "TESTING" && owner.busy }
        precondition(owner.harelFields.isEmpty && channel.mailboxPostCount == mailboxWrites)
        channel.completeHarel()
        waitForHarel { owner.harelJobID == nil && !owner.busy }
        precondition(owner.status.stringValue.contains("Harel email sign-in verified"))
        let starts = channel.harelRequests.filter { $0.0 == "owner/harel/start" }
        precondition(starts.count == 1 && starts[0].1["identity"] as? String == "000000000" && starts[0].1["password"] == nil)
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/code" }.count == 1)
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/approve" }.count == 1)
        print("PASS: native Harel reuses a checked mailbox, masks local fields, reviews a redacted pattern and verifies automatic delivery before completion")
        print("PASS: pre-mutation Harel polls cannot unlock held code or approval requests or dispatch a duplicate action")
        owner.harelEmailSetup = checked
        owner.showHarelEmailSetup()
        let draft = owner.harelFields["identity"]!
        draft.stringValue = "000000000"
        owner.showReady()
        precondition(draft.stringValue.isEmpty && owner.harelFields.isEmpty)
        owner.acceptHarel(["id": id, "status": "WAITING_CODE", "revision": 9999], id: id, epoch: epoch)
        precondition(owner.harelFields.isEmpty && owner.harelJobID == nil)
        print("PASS: Harel navigation clears drafts and rejects stale replies without another email or grant")
    }
    static func checkHarelSms(_ owner: AccountAccess, _ channel: NativeOwnerScreenFixture) {
        // Let the preceding Accounts navigation finish before a new setup.
        waitForHarel { !owner.busy }
        owner.harelSmsSetup = ["available": false]
        owner.showHarelSmsSetup()
        precondition(owner.harelSmsSender == nil && owner.harelSmsPrepareButton == nil)
        owner.harelSmsSetup = ["available": true]
        owner.showHarelSmsSetup()
        precondition(owner.harelSmsPrepareButton?.isEnabled == false)
        owner.harelSmsSender?.stringValue = "Harel Fixture"
        owner.harelSmsTemplate?.stringValue = "Harel fixture sign-in: {code}"
        owner.harelSmsConsent?.state = .on
        owner.harelSmsInputChanged()
        precondition(owner.harelSmsPrepareButton?.isEnabled == true)
        owner.prepareHarelSms()
        waitForHarel { !owner.harelSmsPending }
        let ident = owner.harelSmsJobID!
        let epoch = owner.harelSmsEpoch
        let preparedRevision = owner.harelSmsRevision
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/sms/prepare" }.count == 1)
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/sms/start" }.isEmpty)
        channel.holdHarel("owner/phone/pair")
        owner.pairHarelSms()
        waitForHarel { channel.harelReplyPending }
        owner.startHarelSms()
        owner.reviewHarelSmsPairing()
        precondition(owner.harelSmsPending && owner.busy)
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/sms/start" }.isEmpty)
        channel.releaseHarelReply()
        waitForHarel { !owner.harelSmsPending && !owner.busy }
        owner.reviewHarelSmsPairing()
        waitForHarel { !owner.harelSmsPollScheduled }
        channel.holdHarel("owner/harel/sms/start")
        owner.startHarelSms()
        waitForHarel { channel.harelReplyPending }
        owner.receiveHarelSms(["id": ident, "status": "PREPARED", "revision": preparedRevision + 1], id: ident, epoch: epoch)
        precondition(owner.harelSmsPending && owner.busy)
        owner.startHarelSms()
        precondition(channel.harelRequests.filter { $0.0 == "owner/harel/sms/start" }.count == 1)
        channel.releaseHarelReply()
        waitForHarel { !owner.harelSmsPending && owner.harelSmsPollScheduled }
        channel.completeHarel()
        waitForHarel { owner.harelSmsJobID == nil && !owner.busy }
        precondition(owner.accounts.contains { $0["account"] as? String == "personal-harel-sms-login" })
        precondition(owner.accounts.contains { $0["account"] as? String == "personal-harel" })
        precondition(owner.harelSmsSetup["connected"] as? Bool == true && owner.harelSmsSetup["available"] as? Bool == false)
        precondition(owner.status.window === owner.window && owner.status.stringValue.hasPrefix("Harel SMS sign-in verified."))
        owner.showHarelSmsSetup()
        precondition(owner.harelSmsSender == nil && owner.harelSmsPrepareButton == nil)
        let requests = channel.harelRequests.filter { $0.0.hasPrefix("owner/harel/sms/") }
        precondition(requests.allSatisfy { $0.1["identity"] == nil && $0.1["phone"] == nil && $0.1["code"] == nil })
        owner.receiveHarelSms(["id": ident, "status": "PREPARED", "revision": 9999], id: ident, epoch: epoch)
        precondition(owner.harelSmsJobID == nil && !owner.busy)
        owner.harelSmsJobID = String(repeating: "d", count: 32)
        channel.failNextHarelPair()
        channel.holdHarel("owner/phone/pair")
        owner.pairHarelSms()
        waitForHarel { channel.harelReplyPending }
        owner.showFactors()
        owner.busy = true
        let status = owner.status.stringValue
        channel.releaseHarelReply()
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))
        precondition(owner.harelSmsJobID == nil && owner.busy && owner.status.stringValue == status)
        owner.busy = false
        print("PASS: native Harel SMS requires verified email, exact filter consent and a separate test before completion")
        print("PASS: Harel SMS serializes held pairing and start, refreshes saved access and ignores stale navigation replies")
    }
    static func setupProgressFixture(_ owner: AccountAccess) {
        owner.accept(["environment": "mixed", "accounts": [
            ["account": "fixture", "label": "GitHub fixture", "environment": "live", "connected": true,
             "portable_ready": true, "saved_login_available": true, "saved_login_exportable": true,
             "challenges": [["kind": "passkey"]]],
            ["account": "example", "environment": "public-example", "connected": false,
             "saved_login_exportable": true, "portable_ready": true],
            ["account": "session", "environment": "live", "connected": true, "portable_ready": true,
             "saved_login_available": true, "saved_login_exportable": false]],
            "mailboxes": [["host": "imap.example.test", "connection_check": ["status": "VERIFIED"]]],
            "harel_email_setup": ["available": true],
            "android_connection_test": ["available": true, "pairing_prepared": true],
            "code_sources": [
                ["kind": "totp", "accounts": ["fixture"], "enrolled": true],
                ["kind": "totp", "accounts": ["example"], "enrolled": true],
                ["kind": "phone_relay", "accounts": ["fixture"], "enrolled": true]],
            "browser_session_accounts": [["account": "fixture", "label": "GitHub fixture", "username_hint": "fixture-owner",
                                          "fingerprint": "fictional"]]])
    }

    static func checkStatusContrast(_ labels: [NSTextField]) {
        func luminance(_ color: NSColor) -> CGFloat {
            let rgb = color.usingColorSpace(.sRGB)!
            func linear(_ c: CGFloat) -> CGFloat {
                c <= 0.04045 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * linear(rgb.redComponent) + 0.7152 * linear(rgb.greenComponent) + 0.0722 * linear(rgb.blueComponent)
        }
        for style in [NSAppearance.Name.aqua, .darkAqua] {
            NSAppearance(named: style)!.performAsCurrentDrawingAppearance {
                let background = luminance(.controlBackgroundColor)
                for value in ["Mailbox checked", "Owner confirmation"] {
                    let foreground = luminance(labels.first { $0.stringValue == value }!.textColor!)
                    let ratio = (max(foreground, background) + 0.05) / (min(foreground, background) + 0.05)
                    precondition(ratio >= 4.5)
                    print(String(format: "Status contrast %@ %@ %.2f:1", style.rawValue, value, Double(ratio)))
                }
            }
        }
        print("PASS: card status text meets 4.5:1 contrast in light and dark appearances")
    }

    static func checkOnRequest(_ owner: AccountAccess) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        func buttons() -> [String] { views(owner.stack).compactMap { ($0 as? NSButton)?.title } }
        let saved: [String: Any] = [
            "account": "fixture", "label": "Fixture", "environment": "live", "route": "browser",
            "connected": false, "portable_ready": true, "saved_login_available": true, "saved_login_exportable": true,
            "connection_state": "login_recovery_ready", "automatic_recovery_available": true,
            "sign_in_on_request": true, "approved_operations": [["description": "Sign-in status"]], "challenges": []
        ]
        let client = String(repeating: "a", count: 64)
        owner.systemAgentClientID = client
        var state: [String: Any] = ["environment": "live", "catalog": [], "accounts": [saved],
            "local_host_actions": false, "managed_client": ["status": "INSTALLED", "client_id": client]]
        owner.presentSystemState(state)
        precondition(owner.systemOwnerReady && owner.section == "accounts")
        precondition(labels().contains("Sign in on request") && !labels().contains("Connected"))
        precondition(labels().contains("1 service connection available on request"))
        precondition(!buttons().contains("Reconnect") && buttons().contains("Forget saved login"))
        precondition(owner.requestText.hasPrefix("Summarize"))
        owner.showAutomaticSetup()
        precondition(!buttons().contains { $0.contains("needs attention") })
        owner.showImportSummary(["fixture"], issues: [])
        precondition(labels().contains("Sign in on request") && !labels().contains { $0.contains("Sign-in verified") })
        precondition(!buttons().contains("Review sign-in help"))
        owner.showImportSummary(["fixture"], issues: [("fixture", "Check failed")])
        precondition(buttons().contains("Review sign-in help") && !labels().contains("Sign in on request"))
        for (key, value) in [("portable_ready", false as Any), ("challenges", [["kind": "passkey"]] as Any),
                             ("connection_state", "revoked" as Any), ("sign_in_on_request", false as Any)] {
            var blocked = saved
            blocked[key] = value
            state["accounts"] = [blocked]
            owner.presentSystemState(state)
            precondition(owner.section == "accounts")
            precondition(!labels().contains("Sign in on request"))
            precondition(buttons().contains(key == "portable_ready" ? "Review access" : "Reconnect"))
        }
        state["accounts"] = [] as [[String: Any]]
        owner.presentSystemState(state)
        precondition(owner.section == "automatic-setup")
        precondition(buttons().contains("Import my passwords") && buttons().contains("Connect Gmail or email"))
        precondition(!buttons().contains { $0.contains("Harel") })
        owner.showAuthenticatorImport()
        precondition(labels().contains("Import your website logins first") && !buttons().contains("Choose QR images"))
        print("PASS: opening with a saved login avoids repeated setup and keeps failed checks, challenges and revoked grants visible")
    }

    static func checkStandardSite(_ owner: AccountAccess) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func buttons() -> [NSButton] { views(owner.stack).compactMap { $0 as? NSButton } }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        func awaitResponse() {
            let deadline = Date().addingTimeInterval(5)
            while owner.busy && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
            precondition(!owner.busy)
        }
        let channel = NativeOwnerScreenFixture()
        owner.fixtureSystemOwnerSelected = true
        owner.systemOwner = DesktopOwnerConnection(makeChannel: { channel }, acquire: { Data(repeating: 0x46, count: 32) })
        owner.systemOwnerReady = true
        owner.accept(channel.state)
        owner.showAutomaticSetup()
        precondition(!buttons().contains { $0.title == "Add a website" })
        channel.state["standard_site_available"] = true
        owner.accept(channel.state)
        owner.showAutomaticSetup()
        buttons().first { $0.title == "Add a website" }!.performClick(nil)
        let form = owner.websiteForm!
        precondition(!form.submit.isEnabled && !form.consent.isEnabled)
        precondition(labels().contains { $0.contains("passkey") && $0.contains("CAPTCHA") })
        precondition(!views(owner.stack).contains { $0 is NSSecureTextField })
        for bad in ["", "http://app.example.com/login", "https://foo:443/", "https://192.0.2.1/login", "https://app.example.com:8443/login",
                    "https://xn--fixture.com/login", "https://one..com/", "https://someone@app.example.com/login", "https://localhost/login",
                    "https://app.example.com/a b", "javascript:alert(1)"] {
            form.address.stringValue = bad
            owner.websiteInputChanged()
            precondition(!form.consent.isEnabled && !form.submit.isEnabled, bad)
        }
        form.address.stringValue = "  https://App.example.com/users/sign_in?token=private#part  "
        owner.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: form.address))
        precondition(form.loginURL == "https://app.example.com/users/sign_in" && form.consent.isEnabled && !form.submit.isEnabled)
        precondition(form.hint.stringValue.contains("https://app.example.com/users/sign_in") && !form.hint.stringValue.contains("private"))
        owner.saveWebsite(form.submit)
        precondition(channel.websiteRequests.isEmpty && !owner.busy)
        form.consent.performClick(nil)
        precondition(form.submit.isEnabled)
        form.address.stringValue = "app.example.com"
        owner.websiteInputChanged()
        precondition(form.loginURL == "https://app.example.com/" && form.consent.state == .off && !form.submit.isEnabled)
        form.consent.performClick(nil)
        form.submit.performClick(nil)
        owner.saveWebsite(form.submit)
        awaitResponse()
        precondition(channel.websiteRequests.count == 1 && owner.section == "automatic-setup")
        let message = channel.websiteRequests[0]
        precondition(message.count == 2 && message["login_url"] as? String == "https://app.example.com/" && message["consent"] as? Bool == true)
        precondition(owner.websiteForm == nil && owner.accounts.isEmpty && owner.catalog.count == 1)
        precondition(labels().contains { $0.contains("Website saved") } && buttons().contains { $0.title == "Import my passwords" })
        owner.connections()
        precondition(!buttons().contains { $0.title == "Connect" } && !views(owner.stack).contains { $0 is NSSecureTextField })
        owner.showStandardSite()
        channel.omitNewWebsite = true
        channel.state["catalog"] = []
        owner.websiteForm!.address.stringValue = "https://other.example.com/login"
        owner.websiteInputChanged()
        owner.websiteForm!.consent.performClick(nil)
        owner.websiteForm!.submit.performClick(nil)
        awaitResponse()
        precondition(labels().contains { $0.contains("not confirmed") })
        precondition(channel.verificationRequestCount == 0 && channel.sourceRequests.isEmpty)
        print("PASS: adding a website requires a reviewed public address, drops private query details and checks the import list without logging in")
        checkWebsiteReview(owner, channel)
        checkWebsiteImport(owner)
        checkManyWebsites(owner)
    }

    static func checkWebsiteReview(_ owner: AccountAccess, _ channel: NativeOwnerScreenFixture) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func buttons() -> [NSButton] { views(owner.stack).compactMap { $0 as? NSButton } }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        func awaitResponse() {
            let deadline = Date().addingTimeInterval(20)
            while owner.busy && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
            precondition(!owner.busy)
        }
        let id = "website-" + String(repeating: "c", count: 24)
        let mailbox = "mailbox-" + String(repeating: "b", count: 24)
        let extra = "https://login.example.org"
        func reset(_ reason: String, _ kind: String, address: Bool = false) {
            var site: [String: Any] = ["id": id, "label": "shop.example.com", "standard_site": true, "website": true, "methods": [String](),
                "login_url": "https://shop.example.com/login", "approved_addresses": ["https://shop.example.com"], "suggested_sender": "example.com"]
            if address { site["address_to_review"] = extra; site["address_is_related"] = false }
            channel.state["catalog"] = [site]
            channel.state["website_mailboxes"] = [["id": mailbox, "label": "Checked fixture mailbox", "recipient": "fixture@example.test"]]
            channel.state["accounts"] = [["account": id, "label": "shop.example.com", "environment": "live", "saved_login_available": true,
                "portable_ready": true, "connected": false, "challenges": [["reason": reason, "kind": kind]]]]
            owner.accept(channel.state)
        }
        reset("browser_email_required", "email")
        owner.showFactors()
        let shared = buttons().first { $0.title.hasPrefix("Use ") && $0.title.hasSuffix(" for all my websites") }!
        let mailboxRequests = channel.websiteRequests.count
        shared.performClick(nil)
        awaitResponse()
        precondition(channel.websiteRequests.count == mailboxRequests + 1 && owner.section == "verification")
        precondition(channel.websiteRequests[mailboxRequests]["mailbox"] as? String == shared.identifier!.rawValue
            && channel.websiteRequests[mailboxRequests]["consent"] as? Bool == true && channel.websiteRequests[mailboxRequests].count == 2)
        precondition(labels().contains("On for all your websites") && !buttons().contains { $0.title.hasSuffix(" for all my websites") })
        buttons().first { $0.title == "Stop using this mailbox" }!.performClick(nil)
        awaitResponse()
        precondition(channel.websiteRequests[mailboxRequests + 1]["mailbox"] is NSNull && owner.websiteMailbox == nil)
        precondition(buttons().contains { $0.title == "Connect my Android phone" } && !buttons().contains { $0.title == "Stop using this phone" })
        channel.state["website_phone"] = ["prepared": true, "connected": false]
        owner.accept(channel.state)
        owner.showFactors()
        precondition(labels().contains("Waiting for your phone") && buttons().contains { $0.title == "Show the pairing code again" })
        for (days, away) in [(700.0, true), (20.0, false), (700.0, false)] {
            channel.state["website_phone"] = ["prepared": true, "connected": true, "away": away, "expires": Date().timeIntervalSince1970 + days * 86400]
            owner.accept(channel.state)
            owner.showFactors()
            precondition(labels().contains("On for all your websites") == !away && labels().contains("Waiting for your usual Wi-Fi") == away)
            precondition(labels().contains { $0.contains("Pair your phone again before") } == (days < 60))
        }
        let phoneRequests = channel.websiteRequests.count
        buttons().first { $0.title == "Stop using this phone" }!.performClick(nil)
        awaitResponse()
        precondition(channel.websiteRequests.count == phoneRequests + 1 && channel.websiteRequests[phoneRequests].count == 2
            && channel.websiteRequests[phoneRequests]["stop"] as? Bool == true && channel.websiteRequests[phoneRequests]["consent"] as? Bool == true)
        precondition(!owner.websitePhoneConnected && labels().contains("One-time setup"))
        // The setup screen offers the same single choices, never the test pairing, and stays open after one is made.
        owner.showAutomaticSetup()
        precondition(!labels().contains("SMS on Android") && !labels().contains("Gmail or email"))
        precondition(buttons().filter { $0.title == "Connect my Android phone" }.map(\.action) == [#selector(AccountAccess.pairWebsitePhone(_:))])
        buttons().first { $0.title.hasPrefix("Use ") && $0.title.hasSuffix(" for all my websites") }!.performClick(nil)
        awaitResponse()
        precondition(owner.section == "automatic-setup" && owner.websiteMailbox == mailbox && labels().contains("On for all your websites"))
        for (phone, status) in [(["prepared": true, "connected": false], "Waiting for your phone"),
                                (["prepared": true, "connected": true, "away": true], "Waiting for your usual Wi-Fi"),
                                (["prepared": true, "connected": true, "away": false], "On for all your websites")] {
            channel.state["website_phone"] = phone
            channel.state["website_mailbox"] = NSNull()
            owner.accept(channel.state)
            owner.showAutomaticSetup()
            precondition(labels().contains(status) && !buttons().contains { $0.title == "Connect my Android phone" })
        }
        buttons().first { $0.title == "Stop using this phone" }!.performClick(nil)
        awaitResponse()
        precondition(owner.section == "automatic-setup" && !owner.websitePhoneConnected)
        // An earlier fixed connection offers one way forward. Its login moves only after the owner confirms.
        let earlierLogin = "https://www.namecheap.com/myaccount/login/"
        channel.state["accounts"] = [["account": "personal-namecheap", "label": "Namecheap", "environment": "live", "saved_login_available": true,
            "portable_ready": true, "connection_state": "needs_attention", "website_login": earlierLogin,
            "challenges": [["kind": "login", "reason": "browser_login_required"]]]]
        owner.accept(channel.state)
        owner.ready()
        precondition(!buttons().contains { ["Reconnect", "Review sign-in help"].contains($0.title) })
        let moves = channel.websiteRequests.count
        buttons().first { $0.title == "Use website sign-in" }!.performClick(nil)
        let staleMove = buttons().first { $0.title == "Use website sign-in" }!
        precondition(labels().contains { $0.contains("Your saved login moves over") } && channel.websiteRequests.count == moves)
        buttons().first { $0.title == "Cancel" }!.performClick(nil)
        awaitResponse()
        owner.useWebsiteSignIn(staleMove)
        precondition(!owner.busy && channel.websiteRequests.count == moves)
        buttons().first { $0.title == "Use website sign-in" }!.performClick(nil)
        buttons().first { $0.title == "Use website sign-in" }!.performClick(nil)
        awaitResponse()
        precondition(channel.websiteRequests.count == moves + 1 && channel.websiteRequests[moves].count == 3
            && channel.websiteRequests[moves]["earlier"] as? String == "personal-namecheap"
            && channel.websiteRequests[moves]["login_url"] as? String == earlierLogin && channel.websiteRequests[moves]["consent"] as? Bool == true)
        // Without permission the move promises none. A login that cannot move keeps its earlier buttons.
        for (field, value, promise, title) in [("portable_ready", false as Any, "until you review its access", "Use website sign-in"),
                                               ("website_login", NSNull() as Any, "", "Reconnect")] {
            var other: [String: Any] = ["account": "personal-namecheap", "label": "Namecheap", "environment": "live", "saved_login_available": true,
                "portable_ready": true, "connection_state": "needs_attention", "website_login": earlierLogin,
                "challenges": [["kind": "login", "reason": "browser_login_required"]]]
            other[field] = value
            channel.state["accounts"] = [other]
            owner.accept(channel.state)
            owner.ready()
            precondition(buttons().contains { $0.title == title } && buttons().contains { $0.title == "Use website sign-in" } == !promise.isEmpty)
            guard !promise.isEmpty else { continue }
            buttons().first { $0.title == title }!.performClick(nil)
            precondition(labels().contains { $0.contains(promise) } && !labels().contains { $0.contains("Your AI can sign in") })
            buttons().first { $0.title == "Cancel" }!.performClick(nil)
            awaitResponse()
        }
        precondition(channel.websiteRequests.count == moves + 1)
        var start = channel.websiteRequests.count
        reset("website_address_not_approved", "login", address: true)
        owner.ready()
        precondition(labels().contains { $0.contains("not approved") } && !buttons().contains { $0.title == "Reconnect" })
        buttons().first { $0.title == "Review this website" }!.performClick(nil)
        precondition(labels().contains { $0.contains(extra) } && !buttons().contains { $0.title == "Check this sign-in now" })
        precondition(labels().contains { $0.contains("That is a different website") })
        buttons().first { $0.title == "Allow " + extra }!.performClick(nil)
        awaitResponse()
        var sent = channel.websiteRequests[start]
        precondition(sent.count == 3 && sent["account"] as? String == id && sent["address"] as? String == extra && sent["consent"] as? Bool == true)
        precondition(labels().contains { $0.contains("Address allowed") } && !buttons().contains { $0.title.hasPrefix("Allow ") })

        // One press reviews exactly the stops on the screen, also when the app repeats it. A new stop opens with its own reason.
        reset("website_code_method_unknown", "method")
        owner.accounts[0]["challenges"] = [["id": "one", "reason": "website_code_method_unknown", "kind": "method"],
                                           ["id": "two", "reason": "website_sign_in_unconfirmed", "kind": "unknown"]]
        owner.showWebsite(id)
        precondition(labels().filter { $0 == "Sign-in stopped" }.count == 2)
        owner.accounts[0]["challenges"] = [["id": "unseen", "reason": "website_sign_in_unconfirmed", "kind": "unknown"]]
        channel.websiteChecks = [("RETRYABLE", "website_phone_connected"), ("NEEDS_USER", "browser_device_required")]
        let checks = channel.websiteRequests.count
        buttons().first { $0.title == "Check this sign-in now" }!.performClick(nil)
        awaitResponse()
        precondition(channel.websiteChecks.isEmpty && channel.websiteRequests.count == checks + 2)
        precondition((checks...checks + 1).allSatisfy {
            channel.websiteRequests[$0].count == 2 && channel.websiteRequests[$0]["reviewed"] as? [String] == ["one", "two"]
        })
        precondition(labels().contains("Sign-in stopped") && labels().contains(owner.websiteStopMessage(["reason": "browser_device_required", "kind": "device"])))
        precondition(!labels().contains { $0.contains("without saying where") } && buttons().contains { $0.title == "Check this sign-in now" })
        channel.websiteChecks = [("NEEDS_USER", "connection_not_completed"), ("CONNECTED", "")]
        buttons().first { $0.title == "Check this sign-in now" }!.performClick(nil)
        awaitResponse()
        precondition(channel.websiteRequests[checks + 2]["reviewed"] as? [String] == ["newer"])
        precondition(labels().contains("This step needs attention"))  // A check that failed without a stop is not a success.
        buttons().first { $0.title == "Try again" }!.performClick(nil)
        awaitResponse()
        precondition(channel.websiteRequests[checks + 3]["reviewed"] == nil)
        precondition(!labels().contains("Sign-in stopped") && !labels().contains("This step needs attention"))
        channel.state["connection_jobs"] = nil
        start += 4

        reset("browser_email_required", "email")
        owner.showWebsite(id)
        precondition(labels().contains { $0.contains("Connect that method below") })
        buttons().first { $0.title == "Connect a verification method" }!.performClick(nil)
        var form = owner.websiteMethodForm!
        precondition(form.selected == "email" && form.domain.stringValue == "example.com" && form.consent.isEnabled && !form.submit.isEnabled)
        for bad in ["", "shop", "*.example.com", "news@example.com", "Example.com"] {
            form.domain.stringValue = bad
            owner.websiteInputChanged()
            precondition(!form.consent.isEnabled, bad)
        }
        form.domain.stringValue = "example.com"
        owner.websiteInputChanged()
        form.consent.performClick(nil)
        form.submit.performClick(nil)
        awaitResponse()
        sent = channel.websiteRequests[start + 1]
        precondition(sent.count == 5 && sent["method"] as? String == "email" && sent["mailbox"] as? String == mailbox && sent["sender"] as? String == "example.com")

        reset("browser_sms_required", "sms")
        owner.showWebsite(id)
        buttons().first { $0.title == "Connect a verification method" }!.performClick(nil)
        form = owner.websiteMethodForm!
        precondition(form.selected == "sms" && form.views["sms"]!.allSatisfy { !$0.isHidden } && form.views["email"]!.allSatisfy { $0.isHidden })
        form.sender.stringValue = "Fixture"
        for bad in ["Hello {code} there", "Login {code}{code}", "Login {code} {}", "Login code {code} 0000", "Reset code {code}",
                    "Payment code {code}", "Login {code}\n"] {
            form.template.stringValue = bad
            owner.websiteInputChanged()
            precondition(!form.consent.isEnabled && !form.submit.isEnabled, bad)
        }
        form.template.stringValue = "Your Example code is {code}"
        owner.websiteInputChanged()
        form.consent.performClick(nil)
        form.sender.stringValue = " Fixture"
        owner.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: form.sender))
        precondition(form.consent.state == .off && !form.submit.isEnabled)
        form.sender.stringValue = "Fixture"
        owner.websiteInputChanged()
        form.consent.performClick(nil)
        form.submit.performClick(nil)
        awaitResponse()
        sent = channel.websiteRequests[start + 2]
        precondition(sent.count == 5 && sent["method"] as? String == "sms" && sent["template"] as? String == "Your Example code is {code}")

        reset("browser_totp_required", "totp")
        owner.showWebsite(id)
        buttons().first { $0.title == "Connect a verification method" }!.performClick(nil)
        form = owner.websiteMethodForm!
        precondition(form.selected == "totp" && form.views.values.joined().allSatisfy { $0.isHidden } && form.consent.isEnabled)
        form.consent.performClick(nil)
        form.submit.performClick(nil)
        awaitResponse()
        sent = channel.websiteRequests[start + 3]
        precondition(sent.count == 3 && sent["method"] as? String == "totp" && channel.websiteRequests.count == start + 4)
        for reason in ["website_form_not_recognized", "website_refused_automatic_login", "website_form_unsafe", "website_sign_in_rejected",
                       "website_username_not_accepted",
                       "website_sign_in_unconfirmed", "website_page_unresponsive", "website_code_method_unknown", "browser_passkey_required", "verification_code_rejected"] {
            let text = owner.websiteStopMessage(["reason": reason])
            precondition(text.count > 60 && !text.contains("_"), reason)
        }

        // A working website can be removed too, and only after the owner confirms its name.
        reset("website_address_not_approved", "login")
        channel.state["accounts"] = (channel.state["accounts"] as! [[String: Any]]).map {
            $0.merging(["challenges": [[String: Any]](), "connection_state": "login_recovery_ready"]) { _, new in new }
        }
        owner.accept(channel.state)
        owner.ready()
        precondition(buttons().filter { $0.title == "Review this website" }.count == 1)
        buttons().first { $0.title == "Review this website" }!.performClick(nil)
        buttons().first { $0.title == "Remove this website" }!.performClick(nil)
        precondition(labels().contains("Remove shop.example.com?") && channel.websiteRequests.count == start + 4)
        buttons().first { $0.title == "Cancel" }!.performClick(nil)
        precondition(labels().contains("shop.example.com") && channel.websiteRequests.count == start + 4)
        buttons().first { $0.title == "Remove this website" }!.performClick(nil)
        buttons().first { $0.title == "Remove website" }!.performClick(nil)
        awaitResponse()
        sent = channel.websiteRequests[start + 4]
        precondition(sent.count == 2 && sent["account"] as? String == id && sent["consent"] as? Bool == true)
        precondition(channel.websiteRequests.count == start + 5 && owner.website(id) == nil && !labels().contains("shop.example.com"))
        precondition(channel.verificationRequestCount == 0)
        print("PASS: an added website shows why it stopped and sends only the reviewed address or verification method")
    }

    // Render-only examples for a visual check. Nothing is sent.
    static func websitePreview(_ owner: AccountAccess, _ mode: String) {
        let id = "website-" + String(repeating: "c", count: 24)
        owner.standardSiteAvailable = true
        owner.websiteMailboxes = [["id": "mailbox-" + String(repeating: "b", count: 24), "label": "Checked fixture mailbox", "recipient": "fixture@example.test"]]
        owner.catalog = [["id": id, "label": "shop.example.com", "standard_site": true, "website": true, "methods": ["totp"],
            "login_url": "https://shop.example.com/login", "approved_addresses": ["https://shop.example.com"], "suggested_sender": "example.com",
            "address_to_review": "https://login.example.org"]]
        owner.accounts = [["account": id, "label": "shop.example.com", "environment": "live", "saved_login_available": true, "portable_ready": true,
            "challenges": [["reason": mode == "website-method" ? "browser_email_required" : "website_address_not_approved", "kind": mode == "website-method" ? "email" : "login"]]]]
        if mode == "website-list" {
            owner.accept(manyWebsites(686, stopped: 2))
            owner.ready()
        } else if mode == "website-phone" {
            owner.websiteMailbox = owner.websiteMailboxes[0]["id"] as? String
            owner.websitePhone = ["prepared": true, "connected": true, "away": ProcessInfo.processInfo.environment["ACCOUNT_ACCESS_QA_AWAY"] == "1",
                                  "expires": Date().timeIntervalSince1970 + 700 * 86400]
            owner.showFactors()
        } else if mode == "website-mailbox" {
            owner.showFactors()
        } else if mode == "website-import-all" {
            owner.reviewImport(["id": String(repeating: "a", count: 48), "unsupported": 137, "rows": (0..<686).map { index -> [String: Any] in
                ["id": "\(index)", "username": "owner@example.test", "website": "https://site\(index).example.com", "matches": [["id": "website-\(index)",
                    "label": "site\(index).example.com", "new_website": true, "operations": [["name": "session", "description": "Confirm signed-in status only"]]]]]
            }])
            owner.selectMatchingImports()
        } else if mode == "website-import" {
            let names = ["bank.example.net", "books.example.com", "community.example.org", "photos.example.com", "shop.example.com", "travel.example.org"]
            owner.reviewImport(["id": String(repeating: "a", count: 48), "unsupported": 2, "rows": names.enumerated().map { index, name -> [String: Any] in
                ["id": "\(index)", "username": "owner@example.test", "website": "https://" + name, "matches": [["id": "website-\(index)", "label": name,
                    "new_website": true, "operations": [["name": "session", "description": "Confirm signed-in status only"]]]]]
            }])
        } else {
            owner.showWebsite(id)
            let button = NSButton(title: "", target: nil, action: nil)
            button.identifier = NSUserInterfaceItemIdentifier(id)
            if mode == "website-method" { owner.showWebsiteMethod(button) }
            if mode == "website-remove" { owner.reviewWebsiteRemoval(button) }
        }
    }

    static func checkWebsiteImport(_ owner: AccountAccess) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        func site(_ index: Int, host: Int? = nil) -> [String: Any] {
            let name = "site\(host ?? index).example.com"
            return ["id": "\(index)", "username": "user\(index)", "website": "https://" + name, "matches": [[
                "id": "website-\(host ?? index)", "label": name, "new_website": true, "login_url": "https://" + name + "/login",
                "operations": [["name": "session", "description": "Confirm signed-in status only"]]]]]
        }
        let listed: [String: Any] = ["id": "1000", "username": "listed", "website": "https://listed.example.com", "matches": [[
            "id": "listed", "label": "Listed", "operations": [["name": "projects", "description": "Read projects"]]]]]
        owner.reviewImport(["id": String(repeating: "a", count: 48), "unsupported": 3,
                            "rows": (0..<200).map { site($0) } + [listed, site(200, host: 7), ["id": "1001", "matches": [[String: Any]]()]]])
        let added = owner.importRows.filter { $0.isWebsite }
        precondition(owner.importRows.count == 202 && added.count == 201 && owner.importRows.first?.id == "1000")
        precondition(owner.importRows.allSatisfy { $0.check.state == .off } && added.filter { !$0.check.isHidden }.count == AccountAccess.importShown)
        precondition(labels().contains { $0.contains("Search to find the others") } && labels().contains { $0.contains("Left out: 3") })
        func find(_ text: String) {
            owner.importSearch!.stringValue = text
            owner.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: owner.importSearch!))
        }
        func button(_ title: String) -> NSButton? { views(owner.stack).compactMap { $0 as? NSButton }.first { $0.title == title } }
        func chosen() -> [AccountAccess.ImportRow] { added.filter { $0.check.state == .on } }
        find(" SITE7.example ")
        let pair = added.filter { !$0.check.isHidden }
        precondition(pair.count == 2 && Set(pair.map { $0.id }) == ["7", "200"])
        pair[0].check.performClick(nil)
        pair[1].check.performClick(nil)
        precondition(pair[0].check.state == .off && pair[1].check.state == .on) // One login for each website.
        find("")
        precondition(!pair[1].check.isHidden)
        find("site19")
        button("Select the 11 websites found")!.performClick(nil) // 19 and 190 to 199.
        precondition(chosen().count == 12 && pair[1].check.state == .on)
        find("")
        button("Select all 200 websites")!.performClick(nil)
        precondition(chosen().count == 200 && pair[0].check.state == .off && pair[1].check.state == .on)
        precondition(owner.importRows[0].check.state == .off) // Matching accounts keep their own reviewed choice.
        precondition(added.filter { !$0.check.isHidden }.count == AccountAccess.importShown)
        precondition(labels().contains { $0.contains("200 selected") && $0.contains("One website has more than one login") })
        button("Clear the selection")!.performClick(nil)
        precondition(owner.importRows.allSatisfy { $0.check.state == .off })
        // Importing everything again keeps the login a website already uses.
        var again = [site(7), site(200, host: 7), site(8)]
        again[0]["saved_username"] = false
        again[1]["saved_username"] = true
        again[2]["saved_username"] = false
        owner.reviewImport(["id": String(repeating: "b", count: 48), "rows": again])
        button("Select 1 website")!.performClick(nil)
        precondition(owner.importRows.filter { $0.check.state == .on }.map(\.id) == ["200"])
        // A different login never replaces a saved one through Select all, and its row says what it would do.
        precondition(owner.importRows.filter { $0.check.title.hasSuffix("replaces the saved login") }.map(\.id) == ["7", "8"])
        owner.importRows.first { $0.id == "8" }!.check.performClick(nil)
        precondition(owner.importRows.filter { $0.check.state == .on }.count == 2)
        print("PASS: a long password export is searchable, starts with nothing selected and keeps one login for each website")
    }

    static func manyWebsites(_ count: Int, stopped: Int = 0) -> [String: Any] {
        let accounts = (0..<count).map { index -> [String: Any] in
            ["account": "website-" + String(format: "%024x", index), "label": "site\(index).example.com", "environment": "live", "route": "browser",
             "saved_login_available": true, "saved_login_exportable": true, "portable_ready": true, "connected": false,
             "connection_state": index < stopped ? "needs_attention" : "login_recovery_ready", "sign_in_on_request": index >= stopped,
             "automatic_recovery_available": true,
             "approved_operations": [["name": "session", "description": "Confirm signed-in status only"]],
             "challenges": index < stopped ? [["id": "\(index)", "kind": "captcha", "reason": "browser_captcha_required"]] : [[String: Any]]()]
        }
        let catalog = accounts.map { row -> [String: Any] in
            ["id": row["account"]!, "label": row["label"]!, "website": true, "standard_site": true, "standard_site_removable": false,
             "login_url": "https://" + (row["label"] as! String) + "/login"]
        }
        return ["environment": "live", "standard_site_available": true, "catalog": catalog, "accounts": accounts, "code_sources": [[String: Any]]()]
    }

    static func checkManyWebsites(_ owner: AccountAccess) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        func buttons() -> [NSButton] { views(owner.stack).compactMap { $0 as? NSButton } }
        let started = Date()
        owner.accept(manyWebsites(700, stopped: 9))
        owner.ready()
        owner.window.layoutIfNeeded()
        let ready = Date().timeIntervalSince(started)
        precondition(labels().contains("700 websites") && labels().contains { $0.contains("Showing \(AccountAccess.websiteRows) of 700") })
        precondition(owner.websiteList!.arrangedSubviews.count == AccountAccess.websiteRows)
        precondition(buttons().filter { $0.title == "Review this website" }.count == AccountAccess.websiteCards) // Stopped ones keep a card.
        precondition((owner.websiteList!.arrangedSubviews.first as! NSButton).title == "site0.example.com · Needs your review")
        owner.websiteSearch!.stringValue = "SITE699."
        owner.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: owner.websiteSearch!))
        let found = owner.websiteList!.arrangedSubviews.compactMap { $0 as? NSButton }
        precondition(found.map(\.title) == ["site699.example.com · Sign in on request"])
        found[0].performClick(nil)
        precondition(labels().contains("site699.example.com") && buttons().contains { $0.title == "Remove this website" && $0.identifier == found[0].identifier })
        precondition(buttons().contains { $0.title == "Export saved login…" && $0.identifier == found[0].identifier })
        owner.renderAutomaticSetup()
        precondition(labels().contains("700 saved"))
        owner.showImportSummary(owner.accounts.compactMap { $0["account"] as? String }, issues: [])
        precondition(labels().contains("691 websites") && labels().filter { $0.hasPrefix("site") }.count == 9)
        precondition(labels().contains("Email codes for your websites") && buttons().contains { $0.title == "Connect Gmail or email" })
        let all = Date().timeIntervalSince(started)
        owner.accept(manyWebsites(3))
        owner.ready()
        precondition(owner.websiteList == nil && labels().contains("site2.example.com")) // A few websites keep their full cards.
        precondition(all < 20, "700 websites took \(all) seconds")
        print("PASS: 700 websites share one searchable list, stopped ones stay visible and every screen opens (\(String(format: "%.2f", ready)) s, all \(String(format: "%.2f", all)) s)")
    }

    /// One review covers hundreds of websites: matches are preselected and the owner approves once.
    static func checkAuthenticatorReview(_ owner: AccountAccess) {
        func descendants(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(descendants) }
        let earlier = (owner.accounts, owner.sources, owner.catalog)
        defer { (owner.accounts, owner.sources, owner.catalog) = earlier }
        let sites = (0..<480).map { "website-" + String(format: "%024x", $0) }
        owner.accounts = sites.map { ["account": $0, "saved_login_available": $0 != sites[7]] }
        owner.sources = []
        owner.showAuthenticatorImport()
        var buttons: [NSButton] { descendants(owner.stack).compactMap { $0 as? NSButton } }
        precondition(buttons.contains { $0.title == (QRCodeCamera.available ? "Scan with this Mac's camera" : "Choose QR images") })
        precondition(buttons.contains { $0.title.hasPrefix("Choose QR images") })
        let offered: [[String: Any]] = sites.enumerated().map { ["id": $1 + "-totp", "accounts": [$1], "label": "service-\($0).com"] }
        let entries: [[String: Any]] = (0..<100).map { index in
            index < 60 ? ["index": index, "label": "Service \(index) · owner", "suggested": sites[index] + "-totp"]
                : ["index": index, "label": "Unknown \(index)"]
        }
        let started = Date()
        owner.chooseAuthenticatorBatch(["id": String(repeating: "b", count: 48), "accounts": entries, "sources": offered,
                                        "unsupported": ["Bank · owner"]])
        let seconds = Date().timeIntervalSince(started)
        precondition(seconds < 3, "A long authenticator review took \(seconds) seconds")
        let menus = Dictionary(uniqueKeysWithValues: owner.authenticatorBatchMenus)
        precondition(menus.count == 100)
        for index in 0..<100 {  // Website 7 has no saved login any more, so its key waits for a choice.
            let expected = index < 60 && index != 7 ? sites[index] + "-totp" : nil
            precondition(menus[index]!.selectedItem?.representedObject as? String == expected)
            precondition(menus[index]!.itemArray.compactMap { $0.representedObject as? String }.count == 479)
        }
        precondition(owner.authenticatorBatchButton?.isEnabled == true)
        precondition(owner.authenticatorBatchNotice?.stringValue == "59 of 100 keys will be connected. The others are not saved.")
        let texts = descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(texts.contains("Not supported yet") && texts.contains { $0.hasPrefix("Bank · owner") })
        // Website 3 already has another key, and website 4 has this same key.
        var linked = offered
        linked[3]["connected"] = true
        linked[4]["connected"] = true
        let review: [String: Any] = ["id": String(repeating: "c", count: 48), "sources": linked, "unsupported": [],
            "accounts": [["index": 0, "label": "Service 3 · other"], ["index": 1, "label": "Service 4 · owner", "suggested": sites[4] + "-totp"]]]
        owner.authenticatorBatchPreviewID = nil
        owner.chooseAuthenticatorBatch(review)
        var rows: [Int: NSPopUpButton] { Dictionary(uniqueKeysWithValues: owner.authenticatorBatchMenus) }
        precondition(rows[0]!.titleOfSelectedItem == "Do not connect" && rows[1]!.titleOfSelectedItem == "service-4.com (already connected)")
        precondition(owner.authenticatorBatchNotice?.stringValue == "1 of 2 keys will be connected. The others are not saved.")
        rows[0]!.selectItem(withTitle: "service-3.com (replaces its key)")
        owner.authenticatorBatchChanged()
        precondition(owner.authenticatorBatchNotice?.stringValue == "Every key will be connected. One of them replaces a key that is already connected.")
        // A busy website or a declined approval keeps the scan and every choice. A lost answer or an ended review does not.
        owner.authenticatorBatchPreviewID = nil
        owner.keepAuthenticatorBatch(review, chosen: [0: sites[9] + "-totp"], after: AccountAccess.Failure.message(AccountAccess.NothingSaved.busy))
        precondition(owner.authenticatorBatchPreviewID == review["id"] as? String)
        precondition(rows[0]!.titleOfSelectedItem == "service-9.com" && rows[1]!.titleOfSelectedItem == "Do not connect")
        precondition(descendants(owner.stack).contains { ($0 as? NSTextField)?.stringValue.contains(AccountAccess.NothingSaved.busy + " Your scan and choices are still here.") == true })
        for ended in [AccountAccess.Failure.message("The protected app did not respond."), CancellationError()] as [Error] {
            owner.authenticatorBatchPreviewID = nil
            let page = owner.pageGeneration
            owner.keepAuthenticatorBatch(review, chosen: [:], after: ended)
            // The next screen replaces a long review, which can take a busy Mac longer than one short turn.
            for _ in 0..<100 where owner.pageGeneration == page { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
            precondition(owner.pageGeneration != page)
            precondition(owner.authenticatorBatchPreviewID == nil && owner.authenticatorBatchMenus.isEmpty)
        }
        owner.showAutomaticSetup()
        print("PASS: one authenticator review offers every saved website, preselects clear matches, names replaced keys and keeps the scan after an error")
        checkAuthenticatorCamera(owner)
    }

    static func checkAuthenticatorCamera(_ owner: AccountAccess) {
        // No real camera is opened: a camera that was never started has no input.
        let hidden: [(NotificationCenter, Notification.Name, Any?)] = [
            (.default, NSWindow.didMiniaturizeNotification, owner.window), (.default, NSWindow.willCloseNotification, owner.window),
            (.default, NSApplication.didHideNotification, NSApp), (NSWorkspace.shared.notificationCenter, NSWorkspace.willSleepNotification, nil),
            (NSWorkspace.shared.notificationCenter, NSWorkspace.screensDidSleepNotification, nil),
            (NSWorkspace.shared.notificationCenter, NSWorkspace.sessionDidResignActiveNotification, nil)]
        for (center, name, object) in hidden {
            owner.showAuthenticatorImport()
            owner.watchAuthenticatorCamera(QRCodeCamera { _ in })
            center.post(name: name, object: object)
            RunLoop.current.run(until: Date().addingTimeInterval(0.05))
            precondition(owner.authenticatorCamera == nil && owner.authenticatorCameraObservers.isEmpty && owner.authenticatorCameraLimit == nil, "\(name.rawValue) left the camera on")
        }
        owner.watchAuthenticatorCamera(QRCodeCamera { _ in }, seconds: 0.05)
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))
        precondition(owner.authenticatorCamera == nil && owner.authenticatorCameraLimit == nil)
        // macOS may answer after the owner went to another page.
        owner.showAuthenticatorImport()
        let asked = owner.pageGeneration
        owner.showAutomaticSetup()
        let current = owner.pageGeneration
        owner.answerCameraRequest(true, page: asked)
        precondition(owner.pageGeneration == current && owner.authenticatorCamera == nil)
        owner.answerCameraRequest(false, page: current)
        precondition(owner.pageGeneration == current + 1)
        owner.showAutomaticSetup()
        print("PASS: the camera stops when its window is hidden, the Mac sleeps or no export is read, and never opens on another page")
    }

    static func checkAuthenticatorExport() {
        func number(_ value: UInt64) -> [UInt8] { value < 128 ? [UInt8(value)] : [UInt8(value & 127) | 128] + number(value >> 7) }
        func export(_ index: UInt64, of size: UInt64, batch: UInt64, keys: Int = 10) -> String {
            var bytes: [UInt8] = []
            for key in 0..<keys {
                let name = Array("Fictional service \(index)-\(key):owner@example.test".utf8)
                let item = [10, 20] + (0..<20).map { UInt8(($0 * 37 + key * 11 + Int(index)) & 255) } + [18] + number(UInt64(name.count)) + name + [32, 1, 40, 1, 48, 2]
                bytes += [10] + number(UInt64(item.count)) + item
            }
            bytes += [16, 1, 24] + number(size) + [32] + number(index) + [40] + number(batch)
            var parts = URLComponents(string: "otpauth-migration://offline")!
            parts.percentEncodedQuery = "data=" + Data(bytes).base64EncodedString().addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
            return parts.string!
        }
        var read = AuthenticatorExport()
        let parts = (0..<3).map { export(UInt64($0), of: 3, batch: 0xffff_ffff_0000_0001) }
        precondition(read.add("https://example.com") == .ignored && read.add("otpauth-migration://offline?data=////") == .ignored)
        precondition(read.add("otpauth://totp/A?secret=FICTIONAL") == .another)
        precondition(read.add(parts[1]) == .next(read: 1, of: 3) && read.add(parts[1]) == .repeated && read.complete == nil)
        precondition(read.add(parts[0]) == .next(read: 2, of: 3) && read.add(parts[2]) == .complete && read.complete == parts)
        let another = export(0, of: 2, batch: 9)  // A second export never mixes with the first.
        precondition(read.add(another) == .next(read: 1, of: 2) && read.complete == nil)
        precondition(read.add(export(1, of: 2, batch: 9)) == .complete && read.complete?.count == 2)
        precondition(AuthenticatorExport.part(export(0, of: 17, batch: 1)) == nil && AuthenticatorExport.part(export(3, of: 3, batch: 1)) == nil)
        // A camera sees the phone small, turned, a little blurred and with uneven light.
        let filter = CIFilter(name: "CIQRCodeGenerator")!
        filter.setValue(Data(parts[0].utf8), forKey: "inputMessage")
        filter.setValue("L", forKey: "inputCorrectionLevel")
        let code = filter.outputImage!
        let scale = 560 / code.extent.width
        let screen = CIImage(color: .white).cropped(to: CGRect(x: 0, y: 0, width: 640, height: 640))
        let phone = code.transformed(by: CGAffineTransform(scaleX: scale, y: scale)).transformed(by: CGAffineTransform(translationX: 40, y: 40)).composited(over: screen)
        let room = CIImage(color: CIColor(red: 0.25, green: 0.22, blue: 0.2)).cropped(to: CGRect(x: 0, y: 0, width: 1920, height: 1080))
        let seen = phone.transformed(by: CGAffineTransform(translationX: 640, y: 180).rotated(by: 0.12))
            .applyingFilter("CIGaussianBlur", parameters: ["inputRadius": 1.0]).composited(over: room)
            .applyingFilter("CIColorControls", parameters: ["inputContrast": 0.75, "inputBrightness": -0.08])
        let image = CIContext().createCGImage(seen, from: CGRect(x: 0, y: 0, width: 1920, height: 1080))!
        precondition(QRCodeCamera.texts(VNImageRequestHandler(cgImage: image, options: [:])) == [parts[0]])
        print("PASS: a camera picture of a full authenticator export is read, and its parts are collected in order")
    }

    static func checkPendingWebsite(_ owner: AccountAccess) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func buttons() -> [NSButton] { views(owner.stack).compactMap { $0 as? NSButton } }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        let channel = NativeOwnerScreenFixture()
        owner.systemOwner = DesktopOwnerConnection(makeChannel: { channel }, acquire: { Data(repeating: 0x46, count: 32) })
        let draft = "standard-" + String(repeating: "b", count: 24)
        let saved = "standard-" + String(repeating: "c", count: 24)
        let sms = "standard-" + String(repeating: "d", count: 24)
        let candidates: [[String: Any]] = [
            ["id": draft, "label": "draft.example.com", "standard_site": true, "standard_site_removable": true],
            ["id": saved, "label": "saved.example.com", "standard_site": true, "standard_site_removable": false],
            ["id": sms, "label": "sms.example.com", "standard_site": true, "standard_site_removable": false]]
        let accounts = [draft, saved, sms].map { id -> [String: Any] in
            ["account": id, "environment": "live", "saved_login_available": id != draft,
             "portable_ready": id != draft, "connected": false, "connection_state": "needs_setup"]
        }
        let sources = [draft, saved, sms].map { id -> [String: Any] in
            ["id": id + (id == sms ? "-sms" : "-totp"), "accounts": [id],
             "kind": id == sms ? "phone_relay" : "totp", "enrolled": false]
        }
        channel.state = ["environment": "live", "standard_site_available": true, "catalog": candidates, "accounts": accounts, "code_sources": sources]
        owner.accept(channel.state)
        precondition(owner.sources.count == 2 && !owner.sources.contains { $0["id"] as? String == draft + "-totp" })
        owner.chooseAuthenticatorBatch(["id": String(repeating: "a", count: 48),
            "accounts": [["index": 0, "label": "Fictional account"]], "sources": Array(sources.prefix(2))])
        // Only the target with a saved login is offered, and a key without a clear match starts unconnected.
        precondition(owner.authenticatorBatchMenus.map { $0.0 } == [0])
        precondition(owner.authenticatorBatchMenus[0].1.itemArray.compactMap { $0.representedObject as? String } == [saved + "-totp"])
        precondition(owner.authenticatorBatchMenus[0].1.indexOfSelectedItem == 0 && owner.authenticatorBatchButton?.isEnabled == false)
        owner.cancelAuthenticatorBatch()
        let beforeTransfer = channel.verificationRequestCount
        precondition(owner.verifyLinkedAccounts([saved, sms]).isEmpty)
        precondition(channel.verificationRequestCount == beforeTransfer)
        for id in [saved, sms] {
            owner.showImportSummary([id], issues: [])
            precondition(labels().contains("Saved · Finish verification"))
            let next = id == sms ? "Connect my Android phone" : "Import my authenticator accounts"
            precondition(buttons().contains { $0.title == next })
        }
        owner.showStandardSite()
        precondition(buttons().filter { $0.title.hasPrefix("Remove ") }.map(\.title) == ["Remove draft.example.com"])
        buttons().first { $0.identifier?.rawValue == draft }!.performClick(nil)
        let stale = buttons().first { $0.title == "Remove website" }!
        precondition(channel.removals.isEmpty && labels().contains("Remove this website?"))
        buttons().first { $0.title == "Cancel" }!.performClick(nil)
        owner.removeStandardSite(stale)
        precondition(!owner.busy && channel.removals.isEmpty)
        buttons().first { $0.identifier?.rawValue == draft }!.performClick(nil)
        buttons().first { $0.title == "Remove website" }!.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(!owner.busy && channel.removals.count == 1 && channel.removals[0].count == 2)
        precondition(channel.removals[0]["account"] as? String == draft && channel.removals[0]["consent"] as? Bool == true)
        precondition(owner.catalog.count == 2 && owner.websiteForm != nil && owner.removableStandardSites.isEmpty)
        precondition(channel.verificationRequestCount == 0 && channel.sourceRequests.isEmpty)
        print("PASS: only unused websites can be removed with confirmation. Transfers exclude unimported logins and pending imports offer the exact missing method without starting a login")
    }

    static func checkAndroidDelivery(_ owner: AccountAccess) {
        let channel = NativeOwnerScreenFixture()
        owner.fixtureSystemOwnerSelected = true
        owner.systemOwner = DesktopOwnerConnection(makeChannel: { channel }, acquire: { Data(repeating: 0x46, count: 32) })
        owner.systemOwnerReady = true
        channel.state["android_connection_test"] = ["available": true, "configured": true,
                                                   "pairing_prepared": true, "sender": "Fixture sender"]
        owner.accept(channel.state)
        for delivered in [true, false] {
            channel.androidDelivery = delivered
            if !delivered {
                channel.state["android_connection_test"] = ["available": true, "configured": true,
                                                           "pairing_prepared": true, "sender": "Fixture sender"]
            }
            owner.showAndroidTest()
            owner.startAndroidTest()
            let title = delivered ? "Android test message received" : "Test message was not confirmed"
            let deadline = Date().addingTimeInterval(5)
            func finished() -> Bool {
                owner.stack.arrangedSubviews.contains { ($0 as? NSTextField)?.stringValue == title }
            }
            while !finished() && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
            precondition(finished() && !owner.busy && owner.androidTestVerified == delivered)
            precondition(owner.androidTestPrepared && channel.verificationRequestCount == 0 && channel.harelRequests.isEmpty)
        }
        print("PASS: Android message test reads delivery back from the same pairing and drops prior success on expiry without a website request")
    }

    static func checkSetupProgress(_ owner: AccountAccess) {
        func views(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(views) }
        func labels() -> [String] { views(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue } }
        func controls() -> [NSButton] { views(owner.stack).compactMap { $0 as? NSButton } }
        setupProgressFixture(owner)
        owner.showAutomaticSetup()
        let setupLabels = views(owner.stack).compactMap { $0 as? NSTextField }
        let text = labels()
        precondition(text.contains("1 saved") && text.contains("Mailbox checked"))
        precondition(text.contains("1 linked") && text.contains("SMS source saved"))
        let savedSMS = setupLabels.first { $0.stringValue == "SMS source saved" }!
        precondition(savedSMS.textColor != setupLabels.first { $0.stringValue == "Mailbox checked" }!.textColor)
        precondition(text.contains { $0.contains("Connect it once for all your websites") && $0.contains("Google Authenticator") })
        precondition(controls().contains { $0.title == "Review 1 account that needs attention" })
        precondition(controls().contains { $0.title == "Import more passwords" })
        precondition(controls().contains { $0.title == "Review SMS verification" })
        precondition(!controls().contains { $0.title == "Connect my Android phone" })
        precondition(text.contains("Sign in with your AI") && controls().contains { $0.title == "Use my connected accounts" })
        precondition(!text.contains { $0.localizedCaseInsensitiveContains("passkey") || $0.contains("Harel") })
        precondition(!controls().contains { $0.title.contains("Harel") || $0.title.contains("Use signed-in Chrome") })
        controls().first { $0.title == "Import my authenticator accounts" }!.performClick(nil)
        precondition(labels().contains("Connect Google Authenticator") && labels().contains { $0.contains("PNG or JPEG") })
        precondition(controls().contains { $0.title.hasPrefix("Choose QR images") && $0.action == #selector(AccountAccess.readAuthenticatorBatchQR) })
        owner.showFactors()
        checkStatusContrast(setupLabels + views(owner.stack).compactMap { $0 as? NSTextField })
        precondition(!controls().contains { $0.title.contains("Harel") })
        owner.connections()
        precondition(controls().contains { $0.title == "Connect Harel with SMS" })
        precondition(controls().contains { $0.title == "Connect Harel with email" })
        owner.ready()
        let chrome = controls().filter { $0.title == "Use signed-in Chrome" }
        precondition(chrome.count == 1 && chrome[0].identifier?.rawValue == "fixture")
        chrome[0].performClick(nil)
        precondition(controls().contains { $0.title == "Prepare Chrome connection" })
        owner.fixtureSystemOwnerSelected = true
        owner.systemOwnerReady = true
        owner.startBrowserSession()
        precondition(!owner.busy && owner.browserSessionChoice == nil)
        precondition(!controls().contains { $0.title.contains("Use signed-in Chrome") })
        owner.showAutomaticSetup()
        precondition(!labels().contains("Owner confirmation") && !labels().contains { $0.contains("GitHub in Chrome") })
        precondition(!controls().contains { $0.title.contains("Use signed-in Chrome") })
        owner.showBrowserSession(chrome[0])
        precondition(!controls().contains { $0.title == "Prepare Chrome connection" })
        owner.ready()
        precondition(!controls().contains { $0.title.contains("Use signed-in Chrome") })
        owner.fixtureSystemOwnerSelected = false
        owner.systemOwnerReady = false
        owner.ready()
        precondition(controls().contains { $0.title == "Use signed-in Chrome" })
        print("PASS: protected Accounts and Automatic sign-in hide unsupported Chrome transfer and reject stale actions, while legacy review stays available")
        owner.sources[2]["delivery_verified"] = true
        owner.showAutomaticSetup()
        precondition(labels().contains("SMS delivery verified") && !labels().contains("SMS source saved"))
        owner.accounts[0]["portable_ready"] = false
        owner.sources[0]["enrolled"] = false
        owner.sources[2]["accounts"] = []
        owner.mailboxes[0]["connection_check"] = ["status": "UNTESTED"]
        owner.showAutomaticSetup()
        precondition(!controls().contains { $0.title.contains("Use signed-in Chrome") })
        precondition(controls().contains { $0.title == "Continue Android setup" })
        precondition(labels().contains("Pairing prepared") && !labels().contains("Test message received"))
        precondition(!labels().contains { ["1 linked", "SMS source saved", "Mailbox checked"].contains($0) })
        owner.accounts[0]["portable_ready"] = true
        owner.browserSessionAccounts = []
        owner.mailboxOAuth = [["environment": "personal", "publisher_configured": true,
                               "connected": true, "renewable_access_saved": true,
                               "mailbox_identity_verified": true, "reusable_mailbox": ["recipient": "fixture@example.test"]]]
        owner.showAutomaticSetup()
        precondition(labels().contains("Mailbox checked"))
        precondition(!controls().contains { $0.title.contains("Use signed-in Chrome") })
        owner.mailboxOAuth[0]["connection_state"] = "needs_attention"
        owner.showAutomaticSetup()
        precondition(!labels().contains("Mailbox checked"))
        owner.androidConnectionTest["delivery_verified"] = true
        owner.showAutomaticSetup()
        precondition(labels().contains("Test message received") && !labels().contains("SMS source saved"))
        owner.androidConnectionTest["pairing_prepared"] = false
        owner.showAutomaticSetup()
        precondition(!labels().contains("Test message received") && !labels().contains("Pairing prepared"))
        precondition(controls().contains { $0.title == "Connect my Android phone" && $0.action == #selector(AccountAccess.showAndroidTest) })
        owner.sources = [["id": "phone-fixture", "accounts": ["fixture"], "kind": "phone_relay", "enrolled": false],
                         ["id": "phone-example", "accounts": ["example"], "kind": "phone_relay", "enrolled": false],
                         ["id": "unlinked", "accounts": [], "kind": "phone_relay", "enrolled": false],
                         ["id": "auth-fixture", "accounts": ["fixture"], "kind": "totp", "enrolled": false]]
        owner.showImportSummary(["fixture"], issues: [("fixture", "Verification is missing")])
        precondition(controls().contains { $0.title == "Connect my Android phone" })
        precondition(controls().contains { $0.title == "Import my authenticator accounts" })
        owner.showImportSummary(["example"], issues: [("example", "Controlled fixture")])
        precondition(!controls().contains { $0.title == "Connect my Android phone" || $0.title == "Import my authenticator accounts" })
        owner.showAutomaticSetup()
        controls().first { $0.title == "Connect my Android phone" }!.performClick(nil)
        let pairs = controls().filter { $0.title == "Pair Android phone" }
        precondition(pairs.count == 1 && pairs[0].identifier?.rawValue == "phone-fixture")
        precondition(!controls().contains { $0.title.contains("test") } && !labels().contains { $0.contains("Sender") })
        owner.accounts[0]["portable_ready"] = false
        precondition(owner.approvedPhoneSources.isEmpty)
        pairs[0].performClick(nil)
        precondition(!owner.busy && owner.phonePairingAdvertiser == nil && owner.section == "automatic-setup")
        owner.accounts[0]["portable_ready"] = true
        owner.showFactors()
        precondition(controls().contains { $0.title == "Pair Android phone" })
        precondition(!controls().contains { $0.title == "Connect verification" })
        pairs[0].performClick(nil)
        precondition(!owner.busy && owner.phonePairingAdvertiser == nil && owner.section == "verification")
        print("PASS: initial setup separates Google Authenticator, direct approved Android pairing, optional delivery tests and AI sign-in from individual website setup")
        print("PASS: automatic setup distinguishes saved passwords, checked mailboxes and linked methods, with Chrome review only for approved eligible accounts")
    }

    static func main() {
        setbuf(stdout, nil)
        let legacy = Bundle.main
        var attempts = 0
        precondition((try! OwnerApplicationBundle.select(system: false, main: legacy, installed: {
            attempts += 1; throw DesktopOwnerFailure.profile
        })) == legacy && attempts == 0)
        do {
            _ = try OwnerApplicationBundle.select(system: true, main: legacy, installed: {
                attempts += 1; throw DesktopOwnerFailure.profile
            })
            preconditionFailure("A rejected protected bundle fell back to Bundle.main")
        } catch { precondition(attempts == 1) }
        print("PASS: protected bundle validation cannot fall back to public alias resources")
        _ = NSApplication.shared
        let fixtureRoot = FileManager.default.temporaryDirectory.appendingPathComponent("account-access-native-" + UUID().uuidString)
        try! FileManager.default.createDirectory(at: fixtureRoot, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        setenv("ACCOUNT_ACCESS_DATA_DIR", fixtureRoot.path, 1)
        defer { try? FileManager.default.removeItem(at: fixtureRoot) }
        func saveOwner(port: Int, token: String) {
            let metadata: [String: Any] = ["url": "http://127.0.0.1:\(port)/", "token": token,
                "instance_key": String(repeating: "aa", count: 32)]
            let file = fixtureRoot.appendingPathComponent("desktop.json")
            try! JSONSerialization.data(withJSONObject: metadata).write(to: file, options: .atomic)
            try! FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        }
        saveOwner(port: 1, token: VerificationRetryFixture.ownerToken)
        let export = fixtureRoot.appendingPathComponent("fictional-bitwarden.json")
        let exportText = "{\"encrypted\":false,\"items\":[]}"
        try! Data(exportText.utf8).write(to: export)
        precondition((try! AccountAccess.readPasswordExport(export)) == exportText)
        func rejectedExport(_ file: URL) -> Bool {
            do { _ = try AccountAccess.readPasswordExport(file); return false }
            catch { return true }
        }
        let alias = fixtureRoot.appendingPathComponent("linked.csv")
        try! FileManager.default.createSymbolicLink(at: alias, withDestinationURL: export)
        precondition(rejectedExport(alias))
        let fifo = fixtureRoot.appendingPathComponent("pipe.csv")
        precondition(mkfifo(fifo.path, 0o600) == 0 && rejectedExport(fifo))
        precondition(rejectedExport(fixtureRoot))
        try! Data([0xff, 0xfe, 0xfd]).write(to: export)
        precondition(rejectedExport(export))
        try! Data(repeating: 65, count: 4_000_001).write(to: export)
        precondition(rejectedExport(export))
        print("PASS: password files are bounded regular UTF-8 files; symlinks, pipes, directories and oversized exports are refused")
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.httpCookieStorage = nil
        sessionConfig.urlCredentialStorage = nil
        sessionConfig.urlCache = nil
        sessionConfig.connectionProxyDictionary = [:]
        sessionConfig.protocolClasses = [VerificationRetryFixture.self]
        let fixtureSession = URLSession(configuration: sessionConfig)
        let helperLock = NSLock()
        var unexpectedHelperCalls = 0
        let blockedHelpers = ManagedAgentSetup(helper: { _ in
            helperLock.withLock { unexpectedHelperCalls += 1 }
            throw ManagedAgentSetupFailure.unavailable
        }, readToken: {
            helperLock.withLock { unexpectedHelperCalls += 1 }
            throw ManagedAgentSetupFailure.unavailable
        })
        var fixtureProfileReads = 0
        let missingFixtureProfile: () throws -> DesktopOwnerProfile = {
            fixtureProfileReads += 1
            throw DesktopOwnerFailure.profile
        }
        let owner = AccountAccess(fixtureRoot: fixtureRoot, session: fixtureSession,
                                  managedAgents: blockedHelpers, ownerProfile: missingFixtureProfile)
        precondition(owner.root == fixtureRoot && owner.runtime == fixtureRoot.appendingPathComponent("runtime"))
        precondition(!owner.requiresSystemInstallation && !owner.systemOwnerConfigured && fixtureProfileReads == 0)
        owner.window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 740),
                                styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        owner.base = URL(string: "http://127.0.0.1:1/")!
        owner.token = "synthetic-ui-session"
        owner.accounts = [["account": "fixture", "label": "Fixture account", "route": "browser",
                           "portable_ready": true, "connected": true,
                           "saved_login_available": true, "saved_login_exportable": true,
                           "operations": []]]
        if let mode = ProcessInfo.processInfo.environment["ACCOUNT_ACCESS_SETUP_UI_QA"]
            ?? Bundle.main.object(forInfoDictionaryKey: "AccountAccessSetupQA") as? String {
            // This binary is compiled only with ACCOUNT_ACCESS_UI_CHECKS. Its
            // ordinary temp home and blocked helpers cannot touch an install.
            owner.window.title = "Account Access - controlled setup QA"
            owner.androidConnectionTest = ["available": true]
            owner.sources = [["id": "fixture-totp", "kind": "totp", "accounts": ["fixture"]]]
            owner.harelEmailSetup = ["available": true, "mailboxes": [["id": "mailbox-" + String(repeating: "b", count: 24),
                "label": "Checked fixture mailbox", "recipient": "fixture@example.test"]]]
            if ProcessInfo.processInfo.environment["ACCOUNT_ACCESS_QA_NARROW"] == "1" {
                owner.window.setContentSize(NSSize(width: 880, height: 740))
            }
            if mode == "automatic-progress" || mode == "automatic-methods" {
                owner.fixtureSystemOwnerSelected = true
                owner.systemOwnerReady = true
                setupProgressFixture(owner)
                owner.standardSiteAvailable = true
                owner.showAutomaticSetup()
                owner.window.contentView?.layoutSubtreeIfNeeded()
                if mode == "automatic-methods", let last = owner.stack.arrangedSubviews.last { last.scrollToVisible(last.bounds) }
            } else if mode.hasPrefix("website-") {
                websitePreview(owner, mode)
            } else if mode == "standard-signin" {
                owner.standardSiteAvailable = true
                owner.showStandardSite()
            } else if mode == "authenticator-setup" {
                owner.showAuthenticatorImport()
            } else if mode == "authenticator-matches" || mode == "authenticator-camera-help" {
                let names = ["accounts.google.com", "github.com", "dashboard.fictional-host.com", "shop.fictional-store.com"]
                let sites = names.indices.map { "website-" + String(format: "%024x", $0) }
                owner.accounts = sites.map { ["account": $0, "saved_login_available": true] }
                if mode == "authenticator-camera-help" { owner.showCameraHelp() } else {
                    owner.chooseAuthenticatorBatch(["id": String(repeating: "b", count: 48), "unsupported": ["Fictional Bank · owner"],
                        "accounts": [["index": 0, "label": "GitHub · owner-name", "suggested": sites[1] + "-totp"],
                                     ["index": 1, "label": "Google · owner@example.test", "suggested": sites[0] + "-totp"],
                                     ["index": 2, "label": "Fictional Cloud · owner@example.test"]],
                        "sources": zip(sites, names).map { ["id": $0 + "-totp", "accounts": [$0], "label": $1] }])
                }
            } else if mode == "empty-import" {
                owner.reviewImport(["id": String(repeating: "a", count: 48), "rows": [], "unsupported": 4])
            } else if mode == "harel-sms" {
                owner.harelSmsSetup = ["available": true]
                owner.showHarelSmsSetup()
            } else if mode.hasPrefix("harel-") {
                owner.showHarelEmailSetup()
                if mode != "harel-setup" {
                    let id = String(repeating: "a", count: 32)
                    owner.harelJobID = id
                    owner.harelPollScheduled = true // Render-only: no request or delivery.
                    var response: [String: Any] = ["id": id, "revision": 1, "status": mode == "harel-code" ? "WAITING_CODE" : mode == "harel-review" ? "REVIEW" : "TESTING"]
                    if mode == "harel-review" {
                        response["candidate"] = id
                        response["review"] = ["sender": "login@example.test", "recipient": "fixture@example.test",
                            "subject": "Fictional Harel sign-in", "template": "Fictional Harel sign-in code: {code}"]
                    }
                    owner.acceptHarel(response, id: id, epoch: owner.harelEpoch)
                }
            } else {
                owner.showAutomaticSetup()
            }
            NSApp.setActivationPolicy(.regular)
            owner.window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            if let output = ProcessInfo.processInfo.environment["ACCOUNT_ACCESS_QA_SNAPSHOT_OUTPUT"],
               let view = owner.window.contentView {
                let dark = ProcessInfo.processInfo.environment["ACCOUNT_ACCESS_QA_DARK"] == "1"
                owner.window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                view.wantsLayer = true
                owner.window.effectiveAppearance.performAsCurrentDrawingAppearance {
                    view.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor
                }
                view.layoutSubtreeIfNeeded()
                view.displayIfNeeded()
                RunLoop.current.run(until: Date().addingTimeInterval(0.2))
                if let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
                    view.cacheDisplay(in: view.bounds, to: bitmap)
                    // The window backing is not included in the cached content view.
                    if dark, let context = NSGraphicsContext(bitmapImageRep: bitmap)?.cgContext {
                        context.setBlendMode(.destinationOver)
                        context.setFillColor(view.layer!.backgroundColor!)
                        context.fill(CGRect(x: 0, y: 0, width: bitmap.pixelsWide, height: bitmap.pixelsHigh))
                    }
                    try! bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: output))
                }
                owner.clearHarelSetup(cancel: false)
                return
            }
            let reviewAction = AuthenticatorBatchPreviewAction(owner)
            if mode == "authenticator-review" {
                owner.page("Controlled authenticator review", "Only fictional website labels are used. No private account, grant or authenticator key can be changed.")
                owner.stack.addArrangedSubview(NSButton(title: "Review fictional export", target: reviewAction, action: #selector(AuthenticatorBatchPreviewAction.openReview)))
            }
            withExtendedLifetime(reviewAction) { NSApp.run() }
            return
        }
        owner.showAutomaticSetup()
        var setupViews = descendants(owner.stack)
        let setupButtons = setupViews.compactMap { ($0 as? NSButton)?.title }
        precondition(setupButtons.contains("Import my passwords"))
        precondition(setupButtons.contains("Import my authenticator accounts"))
        precondition(setupButtons.contains("Connect Gmail or email"))
        precondition(setupButtons.contains("Review SMS verification"))
        precondition(!setupViews.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Owner confirmation"))
        owner.showFactors()
        setupViews = descendants(owner.stack)
        precondition(setupViews.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Owner confirmation"))
        precondition(setupViews.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("cannot import passkeys") })
        let progressOwner = AccountAccess(fixtureRoot: fixtureRoot, session: fixtureSession,
                                          managedAgents: blockedHelpers, ownerProfile: missingFixtureProfile)
        progressOwner.window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 880, height: 740),
                                        styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        checkSetupProgress(progressOwner)
        checkOnRequest(progressOwner)
        checkStandardSite(progressOwner)
        checkPendingWebsite(progressOwner)
        checkAndroidDelivery(progressOwner)
        owner.reviewImport(["id": String(repeating: "a", count: 48), "rows": [], "unsupported": 4])
        setupViews = descendants(owner.stack)
        let emptyButtons = setupViews.compactMap { ($0 as? NSButton)?.title }
        precondition(emptyButtons.contains("Choose another password file"))
        precondition(!emptyButtons.contains("Import selected accounts"))
        precondition(!emptyButtons.contains("Move the plaintext export file to Trash after importing"))
        precondition(owner.importRows.isEmpty)
        print("PASS: one-time setup exposes all five methods and no-match imports offer safe recovery without import/deletion controls")
        let importButton = NSButton()
        owner.authenticatorBatchButton = importButton
        let firstMenu = NSPopUpButton(), secondMenu = NSPopUpButton()
        for menu in [firstMenu, secondMenu] {
            menu.addItem(withTitle: "Do not connect")
            for index in 0..<2 {
                menu.addItem(withTitle: "Fictional website " + String(index))
                menu.lastItem?.representedObject = "website-" + String(index)
            }
        }
        owner.authenticatorBatchMenus = [(0, firstMenu), (1, secondMenu)]
        owner.authenticatorBatchChanged()
        precondition(!importButton.isEnabled)
        firstMenu.selectItem(at: 1)
        owner.authenticatorBatchChanged()
        precondition(importButton.isEnabled)
        secondMenu.selectItem(at: 1)
        owner.authenticatorBatchChanged()
        precondition(!importButton.isEnabled)
        secondMenu.selectItem(at: 2)
        owner.authenticatorBatchChanged()
        precondition(importButton.isEnabled)
        owner.authenticatorBatchMenus = []
        owner.authenticatorBatchButton = nil
        for route in ["owner/authenticator/batch-preview", "owner/authenticator/batch-apply"] {
            let request = try! OwnerGatewayRoute(route, body: Data("{}".utf8))
            precondition(request.requiresSetup)
        }
        print("PASS: batch authenticator review refuses two keys for one website and requires native owner authorization")
        checkAuthenticatorReview(owner)
        checkAuthenticatorExport()
        owner.ready()
        var accountActions = descendants(owner.stack).compactMap { $0 as? NSButton }
        precondition(accountActions.contains { $0.title == "Export saved login…" && $0.action == #selector(AccountAccess.exportSavedLogin) })
        precondition(accountActions.contains { $0.title == "Forget saved login" && $0.action == #selector(AccountAccess.forgetSavedLogin) })
        owner.window.setContentSize(NSSize(width: 880, height: 650))
        owner.window.contentView!.layoutSubtreeIfNeeded()
        for control in accountActions where ["Export saved login…", "Forget saved login"].contains(control.title) {
            precondition(control.frame.width > 0 && control.frame.height > 0)
        }
        owner.accounts[0]["saved_login_exportable"] = false
        owner.ready()
        accountActions = descendants(owner.stack).compactMap { $0 as? NSButton }
        precondition(!accountActions.contains { $0.title == "Export saved login…" })
        precondition(accountActions.contains { $0.title == "Forget saved login" })
        let exportSentinel = fixtureRoot.appendingPathComponent("export-sentinel.txt")
        let selectedExport = fixtureRoot.appendingPathComponent("saved-login.csv")
        try! Data("keep this file".utf8).write(to: exportSentinel)
        try! FileManager.default.createSymbolicLink(at: selectedExport, withDestinationURL: exportSentinel)
        try! AccountAccess.writePrivateExport(Data("url,username,password\r\nhttps://fixture.test,owner,synthetic\r\n".utf8), to: selectedExport)
        var exportedInfo = stat()
        precondition(lstat(selectedExport.path, &exportedInfo) == 0
            && exportedInfo.st_mode & S_IFMT == S_IFREG
            && exportedInfo.st_mode & 0o077 == 0
            && (try? String(contentsOf: selectedExport, encoding: .utf8))?.contains("synthetic") == true
            && (try? String(contentsOf: exportSentinel, encoding: .utf8)) == "keep this file")
        print("PASS: account login export is explicit, destination writes replace links safely, and files are owner-only")
        owner.accounts = [["account": "fixture", "label": "Fixture account",
                           "route": "browser", "portable_ready": true]]
        owner.showPasswordSync()
        owner.window.contentView!.layoutSubtreeIfNeeded()
        precondition(Set(owner.syncFields.keys) == Set(["endpoint", "vault", "item", "token"]))
        precondition(owner.syncFields["token"] is NSSecureTextField)
        precondition(owner.syncFields["endpoint"]?.isHidden == true)
        precondition(owner.syncProvider.indexOfSelectedItem == 0)
        let sourceFields = ["endpoint": "", "vault": "fixture-vault", "item": "fixture-item", "token": "fixture-token"]
        let serviceConnection = AccountAccess.passwordSyncConnection(provider: 0, fields: sourceFields)!
        precondition(serviceConnection["provider"] == "onepassword-service-account" && serviceConnection["endpoint"] == nil)
        precondition(AccountAccess.passwordSyncConnection(provider: 1, fields: sourceFields) == nil)
        owner.syncFields["token"]?.stringValue = "fixture-token-to-clear"
        owner.syncProvider.selectItem(at: 1)
        owner.syncProviderChanged()
        precondition(owner.syncFields["endpoint"]?.isHidden == false && owner.syncFields["token"]?.stringValue == "")
        owner.window.contentView!.layoutSubtreeIfNeeded()
        for field in owner.syncFields.values {
            precondition(field.superview === owner.stack)
            precondition(field.frame.width > 400 && field.frame.height > 0)
        }
        precondition(owner.stack.arrangedSubviews.contains {
            ($0 as? NSButton)?.title == "Connect automatic updates"
        })
        owner.window.setContentSize(NSSize(width: 880, height: 650))
        owner.window.contentView!.layoutSubtreeIfNeeded()
        for field in owner.syncFields.values {
            precondition(field.frame.width <= owner.stack.frame.width + 1)
        }
        print("PASS: service-account sync needs no Connect server; provider switching clears tokens; fields fit the narrow window")
        let generation = String(repeating: "a", count: 32)
        precondition(AccountAccess.passwordSyncReconnectConnection(token: "fixture-replacement", generation: generation) == ["token": "fixture-replacement", "generation": generation])
        for invalid in ["", "wrong", String(repeating: "A", count: 32), generation + "\n"] {
            precondition(AccountAccess.passwordSyncReconnectConnection(token: "fixture-replacement", generation: invalid) == nil)
        }
        for invalid in ["", "value\n", String(repeating: "x", count: 8193)] {
            precondition(AccountAccess.passwordSyncReconnectConnection(token: invalid, generation: generation) == nil)
        }
        owner.passwordSync = [["account": "fixture", "provider": "1Password service account", "status": "BLOCKED", "generation": generation]]
        owner.showPasswordSync()
        let replace = NSButton()
        replace.identifier = NSUserInterfaceItemIdentifier("fixture")
        owner.syncFields["token"]?.stringValue = "old-unsaved-token"
        owner.showReconnectPasswordSync(replace)
        precondition(Set(owner.syncFields.keys) == Set(["token"]))
        precondition(owner.syncFields["token"] is NSSecureTextField && owner.syncFields["token"]?.stringValue == "")
        precondition(owner.syncReconnectAccount == "fixture" && owner.syncReconnectGeneration == generation)
        owner.syncFields["token"]?.stringValue = "replacement-to-cancel"
        let discarded = owner.syncFields["token"]!
        owner.showPasswordSync()
        precondition(discarded.stringValue == "" && owner.syncReconnectAccount == nil && owner.syncReconnectGeneration == nil)
        owner.passwordSync = []
        print("PASS: token replacement needs only a masked new token and current generation; cancellation clears the secret without changing the source")

        let bitwardenID = String(repeating: "b", count: 32)
        let bitwardenItem = "12345678-1234-1234-1234-123456789abc"
        let bitwardenFields = ["client_id": "user." + bitwardenItem, "client_secret": "synthetic-api-secret",
                               "master_password": "  synthetic unicode 🔐 master  "]
        precondition(AccountAccess.bitwardenEnrollment(region: "us", fields: bitwardenFields, consent: false) == nil)
        let enrollment = AccountAccess.bitwardenEnrollment(region: "eu", fields: bitwardenFields, consent: true)!
        precondition(enrollment["master_password"] as? String == bitwardenFields["master_password"])
        precondition(enrollment["consent_vault_access"] as? Bool == true)
        for (key, invalid) in [("client_id", "user." + bitwardenItem.uppercased()), ("client_secret", "secret\n"),
                               ("master_password", "bad\0password"), ("master_password", String(repeating: "x", count: 4097))] {
            var fields = bitwardenFields; fields[key] = invalid
            precondition(AccountAccess.bitwardenEnrollment(region: "us", fields: fields, consent: true) == nil)
        }
        precondition(AccountAccess.bitwardenEnrollment(region: "self-hosted", fields: bitwardenFields, consent: true) == nil)
        precondition(AccountAccess.bitwardenItemConnection(id: bitwardenID, generation: generation, item: bitwardenItem)?["item"] == bitwardenItem)
        precondition(AccountAccess.bitwardenItemConnection(id: bitwardenID, generation: generation + "\n", item: bitwardenItem) == nil)
        owner.bitwardenAvailable = true
        owner.showBitwardenConnect()
        precondition(Set(owner.bitwardenFields.keys) == Set(["client_id", "client_secret", "master_password"]))
        precondition(owner.bitwardenFields.values.allSatisfy { $0 is NSSecureTextField })
        precondition(owner.bitwardenConsent.state == .off)
        for (key, field) in owner.bitwardenFields { field.stringValue = bitwardenFields[key]! }
        owner.bitwardenConsent.state = .on
        let discardedBitwardenFields = Array(owner.bitwardenFields.values)
        owner.showPasswordSync()
        precondition(discardedBitwardenFields.allSatisfy { $0.stringValue.isEmpty })
        precondition(owner.bitwardenConsent.state == .off)
        print("PASS: Bitwarden requires explicit vault consent, masks setup credentials, preserves master-password text and clears cancelled secrets")

        func syncDescendants(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(syncDescendants) }
        owner.bitwardenConnections = [["id": bitwardenID, "generation": generation, "email": "synthetic@example.test", "region": "eu", "provider": "Bitwarden"]]
        owner.accounts = [["account": "fixture", "label": "Imported fixture", "route": "browser", "portable_ready": true,
                           "password_sync_suggestion": ["provider": "bitwarden", "item": bitwardenItem]],
                          ["account": "other", "label": "Advanced fixture", "route": "browser", "portable_ready": true]]
        owner.passwordSync = [["account": "fixture", "provider": "Bitwarden", "status": "SYNCED", "generation": generation]]
        owner.showPasswordSync()
        precondition(owner.bitwardenItem.stringValue == bitwardenItem && owner.bitwardenItem.isHidden && !owner.bitwardenItem.isEditable)
        precondition(!syncDescendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Replace token"))
        owner.bitwardenAccounts.selectItem(at: 1)
        owner.bitwardenAccountChanged()
        precondition(!owner.bitwardenItem.isHidden && owner.bitwardenItem.isEditable && owner.bitwardenItem.stringValue.isEmpty)
        owner.bitwardenAvailable = false
        owner.showPasswordSync()
        precondition(!syncDescendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Connect Bitwarden"))
        owner.bitwardenConnections = []
        owner.passwordSync = []
        print("PASS: imported Bitwarden item IDs need no reentry; manual IDs stay advanced, replacement tokens are absent and unavailable runtime hides enrollment")

        owner.accounts = [["account": "fixture", "label": "Fixture account", "route": "browser", "environment": "live",
                           "portable_ready": true, "connected": false]]
        owner.sources = [["id": "fixture-factor", "kind": "totp"]]
        owner.showImportSummary(["fixture"], issues: [("fixture", "Verification must be connected.")])
        owner.window.contentView!.layoutSubtreeIfNeeded()
        func descendants(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(descendants) }
        var views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Saved · Sign-in needs attention"))
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Verification must be connected."))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Review sign-in help"))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Review verification methods"))
        precondition(!views.contains { $0 is NSSecureTextField })
        owner.showImportSummary(["fixture"], issues: [])
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Saved · Sign-in needs attention"))
        owner.accounts[0]["connected"] = true
        owner.showImportSummary(["fixture"], issues: [])
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Connected"))
        precondition(!views.compactMap { ($0 as? NSButton)?.title }.contains("Review sign-in help"))
        print("PASS: import summary distinguishes saved credentials from verified sign-in and exposes repair without blank credential fields")
        owner.accounts = [["account": "fixture", "label": "Fixture account", "route": "browser",
                           "portable_ready": true, "connected": false,
                           "challenges": [["kind": "unknown"]]]]
        owner.navigationFailures = [["account": "fixture", "reason": "redirect:destination:configured_path_1:query"]]
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains(owner.navigationFailureMessage("redirect:destination:configured_path_1:query")))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Show technical details"))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("redirect:destination:configured_path_1:query"))
        print("PASS: stopped sign-ins show a plain-language failure and an optional owner-only technical detail action")
        let previousAccounts = owner.accounts
        owner.accounts[0]["challenges"] = [["kind": "captcha"]]
        owner.navigationFailures = [["account": "fixture", "reason": "request:http_403:configured_path_0:no_query"]]
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains(owner.verificationMessage(["reason": "browser_captcha_required"])))
        precondition(!views.compactMap { ($0 as? NSButton)?.title }.contains("Show technical details"))
        owner.accounts = previousAccounts
        print("PASS: browser security checks have a specific explanation without a misleading transport error")
        precondition(AccountAccess.authenticatorQRText(["otpauth://totp/Example?secret=FICTIONAL"]) != nil)
        precondition(AccountAccess.authenticatorQRText(["otpauth-migration://offline?data=FICTIONAL"]) != nil)
        precondition(AccountAccess.authenticatorQRText(["https://example.com"]) == nil)
        precondition(AccountAccess.authenticatorQRText(["otpauth://totp/A", "otpauth://totp/B"]) == nil)
        precondition(AccountAccess.authenticatorQRTexts(["otpauth-migration://offline?data=PART1", "otpauth-migration://offline?data=PART2"])?.count == 2)
        precondition(AccountAccess.authenticatorQRTexts(["otpauth://totp/A", "otpauth-migration://offline?data=PART2"]) == nil)
        precondition(AccountAccess.authenticatorQRTexts(Array(repeating: "otpauth-migration://offline?data=PART", count: 17)) == nil)
        precondition(AccountAccess.authenticatorQRTexts(Array(repeating: "otpauth-migration://offline?data=" + String(repeating: "A", count: 31000), count: 2)) == nil)
        owner.sources = [["id": "fixture-factor", "kind": "totp", "accounts": ["fixture"]]]
        owner.showFactors()
        views = descendants(owner.stack)
        precondition(owner.factorFields["seed"] is NSSecureTextField)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Import authenticator QR images"))
        print("PASS: authenticator setup masks keys and accepts bounded complete transfer image selections")
        owner.sources = [["id": "fixture-mail", "kind": "imap", "accounts": ["fixture"], "enrolled": true]]
        owner.showFactors()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Setup saved"))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("● Connected"))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Check email connection"))
        owner.sources[0]["connection_check"] = ["status": "VERIFIED"]
        owner.showFactors()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("● Mailbox connection checked"))
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("sign-in is still needed to verify code delivery") })
        print("PASS: saved mailbox credentials and a checked connection cannot claim completed website code delivery")
        owner.sources = []
        owner.smsSetups = []
        owner.showFactors()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Connect Gmail or email"))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("You're all set"))
        owner.showEmailSetup()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Use an app password"))
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains(where: { $0.contains("publisher's registered Gmail connection") }))
        owner.mailboxOAuth = [["account": "fixture-gmail", "label": "Gmail", "fingerprint": String(repeating: "a", count: 64),
                              "publisher_configured": true, "connected": false,
                              "sources": [["recipient": "owner@example.test"]]]]
        owner.showEmailSetup()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Connect with Google"))
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains(where: { $0.contains("Google grants mailbox read access") }))
        owner.mailboxOAuth[0]["connected"] = true
        owner.mailboxOAuth[0]["renewable_access_saved"] = true
        owner.showEmailSetup()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains(where: { $0.contains("Google access is saved") }))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Google mailbox checked"))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Check Google connection"))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Reconnect with Google"))
        for reason in ["connection_revoked", "provider_grant_revoked_or_expired", "refresh_outcome_uncertain",
                       "mailbox_oauth_renewal_unavailable", "mailbox_scope_missing", "mailbox_scope_not_allowed", "fictional-private-reason"] {
            owner.mailboxOAuth[0]["connected"] = false
            owner.mailboxOAuth[0]["renewable_access_saved"] = false
            owner.mailboxOAuth[0]["connection_state"] = "needs_attention"
            owner.mailboxOAuth[0]["reason"] = reason
            owner.showEmailSetup()
            views = descendants(owner.stack)
            let texts = views.compactMap { ($0 as? NSTextField)?.stringValue }
            precondition(texts.contains(where: { $0.contains("Google connection needs attention") }))
            precondition(!texts.contains(where: { $0.contains("Google access is saved") || $0.contains("Google mailbox checked") || $0.contains("fictional-private-reason") }))
            precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Reconnect with Google"))
        }
        owner.mailboxOAuth[0]["connected"] = true
        owner.mailboxOAuth[0].removeValue(forKey: "renewable_access_saved")
        owner.mailboxOAuth[0].removeValue(forKey: "connection_state")
        owner.showEmailSetup()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains(where: { $0.contains("Google connection needs attention") }))
        print("PASS: unusable or nonrenewable Google grants require reconnection without claiming saved access or exposing arbitrary reasons")
        owner.mailboxOAuth = []
        owner.showMailboxPasswordSetup()
        precondition(owner.mailboxFields["password"] is NSSecureTextField)
        precondition(owner.mailboxFields["host"]?.stringValue == "imap.gmail.com")
        precondition(owner.mailboxFields["port"]?.stringValue == "993")
        precondition(owner.mailboxFields["host"]?.isEnabled == false)
        precondition(owner.mailboxFields["host"]?.isHidden == true && owner.mailboxFields["port"]?.isHidden == true)
        owner.mailboxKind.selectItem(at: 1)
        owner.mailboxKindChanged()
        precondition(owner.mailboxFields["host"]?.isEnabled == true && owner.mailboxFields["host"]?.stringValue == "")
        precondition(owner.mailboxFields["host"]?.isHidden == false)
        print("PASS: Gmail setup is available before any website source and masks its app password; other providers require explicit TLS settings")
        let mailboxID = "mailbox-" + String(repeating: "a", count: 24)
        owner.mailboxes = [["id": mailboxID, "label": "Example email", "username": "owner@example.test",
                            "host": "imap.example.test", "port": 993, "connection_check": ["status": "VERIFIED"]]]
        owner.sources = [["id": "fixture-mail", "kind": "imap", "accounts": ["fixture"],
                          "mail_server": "imap.example.test", "mail_port": 993, "recipient": "owner@example.test"]]
        owner.showFactors()
        precondition(owner.factorMailboxMenu?.selectedItem?.representedObject as? String == mailboxID)
        precondition(owner.factorFields.values.allSatisfy { !$0.isEnabled && $0.isHidden && $0.stringValue.isEmpty })
        owner.sources[0]["recipient"] = "different@example.test"
        owner.showFactors()
        precondition(owner.factorMailboxMenu == nil)
        precondition(owner.factorFields.values.allSatisfy { $0.isEnabled })
        owner.mailboxes = []
        print("PASS: a checked matching mailbox is reusable without another password entry; another recipient is never offered")
        owner.browserUpdates = [["account": "fixture", "fingerprint": "fictional"]]
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Update sign-in connection"))
        print("PASS: reviewed sign-in repairs are available without entering the password again")
        // Simulate the endpoint/capability rotation after a service crash. The
        // real request method must verify the new owner before using it, while
        // leaving an unsaved native credential form intact.
        owner.showMailboxPasswordSetup()
        owner.mailboxFields["password"]!.stringValue = "fictional-unsaved-value"
        let unsavedField = owner.mailboxFields["password"]!
        VerificationRetryFixture.ownerPort = 2
        VerificationRetryFixture.ownerToken = "synthetic-restarted-session"
        saveOwner(port: 2, token: VerificationRetryFixture.ownerToken)
        _ = try! owner.request("owner/state")
        precondition(owner.base.port == 2 && owner.token == VerificationRetryFixture.ownerToken)
        precondition(owner.mailboxFields["password"] === unsavedField && unsavedField.stringValue == "fictional-unsaved-value")
        print("PASS: native requests verify a restarted local service without rebuilding or clearing an unsaved form")
        let callsBeforeInvalidProof = VerificationRetryFixture.ownerRequests
        VerificationRetryFixture.invalidProof = true
        do {
            _ = try owner.request("owner/verify", body: ["account": "fixture"])
            preconditionFailure("Unverified owner accepted setup data")
        } catch { }
        precondition(VerificationRetryFixture.ownerRequests == callsBeforeInvalidProof)
        precondition(unsavedField.stringValue == "fictional-unsaved-value")
        VerificationRetryFixture.invalidProof = false
        print("PASS: failed owner identity verification sends no setup request and preserves the unsaved form")
        let callsBeforeLostResponse = VerificationRetryFixture.ownerRequests
        VerificationRetryFixture.loseNextSetupResponse = true
        do {
            _ = try owner.request("owner/verify", body: ["account": "fixture"])
            preconditionFailure("Lost setup response unexpectedly succeeded")
        } catch { }
        precondition(VerificationRetryFixture.ownerRequests == callsBeforeLostResponse + 1)
        precondition(unsavedField.stringValue == "fictional-unsaved-value")
        print("PASS: a lost setup response is surfaced without replaying the request or clearing an idle form")
        let checksBefore = VerificationRetryFixture.verificationRequests
        for kind in ["captcha", "passkey", "device", "admin", "action", "recovery", "unknown"] {
            owner.accounts[0]["challenges"] = [["kind": kind]]
            precondition(owner.verificationRetryBlock("fixture") != nil)
            precondition(owner.verifyLinkedAccounts(["fixture"]).count == 1)
        }
        precondition(VerificationRetryFixture.verificationRequests == checksBefore)
        owner.accounts[0]["challenges"] = [["kind": "email"]]
        precondition(owner.verificationRetryBlock("fixture") == nil)
        owner.accounts[0]["challenges"] = []
        print("PASS: saving verification setup cannot retry blocked website checks or presence challenges")
        owner.status = NSTextField(labelWithString: "Checking")
        _ = try! owner.waitForConnection(["id": "first"], account: "fixture", timeout: 10, visible: true)
        precondition(VerificationRetryFixture.retriedVisible)
        print("PASS: owner-visible troubleshooting stays visible after a transient retry")
        VerificationRetryFixture.stopped = true
        let stopped = try! owner.waitForConnection(["id": "first"], account: "fixture", timeout: 10, visible: true)
        let stoppedJobs = stopped["connection_jobs"] as! [String: [String: Any]]
        precondition(stoppedJobs["first"]?["status"] as? String == "NEEDS_USER")
        VerificationRetryFixture.stopped = false
        print("PASS: finishing a stopped review returns the failed account state without claiming connection")
        let savedCatalog = owner.catalog
        let savedAccounts = owner.accounts
        owner.accounts = []
        owner.catalog = [
            ["id": "identity-fixture", "label": "Fictional identity login", "login_method": "identity_phone_sms",
             "operations": [["name": "status", "description": "Confirm the signed-in session"]]],
            ["id": "password-fixture", "label": "Fictional password login",
             "operations": [["name": "status", "description": "Confirm the signed-in session"]]],
            ["id": "identity-email-fixture", "label": "Fictional identity email login", "login_method": "identity_phone_email",
             "operations": [["name": "status", "description": "Confirm the signed-in session"]]]
        ]
        owner.connections()
        precondition(owner.username is NSSecureTextField && owner.password != nil)
        precondition(owner.loginIdentityLabel?.stringValue == "Identity number")
        precondition(owner.loginSecretLabel?.stringValue == "Mobile number registered with the website")
        owner.username.stringValue = "fictional-identity"
        owner.password.stringValue = "fictional-phone"
        let identityEntry = owner.services.selectedItem!.representedObject as! [String: Any]
        precondition(AccountAccess.loginCredential(entry: identityEntry, identity: owner.username.stringValue,
            secret: owner.password.stringValue) == ["identity": "fictional-identity", "phone": "fictional-phone"])
        owner.services.selectItem(at: 1)
        owner.serviceChanged()
        precondition(!(owner.username is NSSecureTextField) && owner.username.stringValue.isEmpty && owner.password.stringValue.isEmpty)
        precondition(owner.loginIdentityLabel?.stringValue == "Email or username" && owner.loginSecretLabel?.stringValue == "Password")
        precondition(AccountAccess.loginCredential(entry: [:], identity: "fictional-user", secret: "fictional-password")
            == ["username": "fictional-user", "password": "fictional-password"])
        owner.services.selectItem(at: 2)
        owner.serviceChanged()
        precondition(owner.username is NSSecureTextField && owner.username.stringValue.isEmpty && owner.password.stringValue.isEmpty)
        let emailIdentityEntry = owner.services.selectedItem!.representedObject as! [String: Any]
        precondition(AccountAccess.loginCredential(entry: emailIdentityEntry, identity: "fictional-identity", secret: "fictional-phone")
            == ["identity": "fictional-identity", "phone": "fictional-phone"])
        owner.catalog = savedCatalog
        owner.accounts = savedAccounts
        print("PASS: identity and phone enrollment uses distinct masked fields; changing login kind clears values and restores password labels")
        owner.sources = []
        owner.smsSetups = [["account": "fixture", "fingerprint": "fictional"]]
        owner.showFactors()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Connect iPhone SMS"))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Set up Google Messages"))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("You're all set"))
        print("PASS: an offered SMS method has a setup action before any SMS source exists")
        precondition(AccountAccess.smsTimeoutMessage(deliveryStarted: false, incoming: 0, unreadable: 0).contains("did not reach a confirmed SMS request"))
        precondition(AccountAccess.smsTimeoutMessage(deliveryStarted: true, incoming: 0, unreadable: 0).contains("delivery was not confirmed"))
        precondition(owner.verificationMessage(["reason": "browser_state_unrecognized"]).contains("does not recognize"))
        precondition(owner.verificationMessage(["reason": "browser_passkey_required"]).contains("requires owner approval"))
        precondition(owner.verificationMessage(["reason": "browser_recovery_required"]).contains("opened account recovery"))
        let browserCheck = owner.verificationMessage(["reason": "browser_captcha_required"])
        precondition(browserCheck.contains("cannot complete automatically") && browserCheck.contains("sign-in details are preserved"))
        print("PASS: pre-request failures cannot claim SMS delivery was tested; owner attention distinguishes unknown pages and required presence")
        let mailboxLimit = owner.verificationMessage(["kind": "email", "reason": "mailbox_result_limit"])
        precondition(mailboxLimit.contains("instead of guessing") && !mailboxLimit.contains("SMS"))
        precondition(owner.verificationMessage(["reason": "mailbox_scope_missing"]).contains("Reconnect that mailbox"))
        precondition(owner.verificationMessage(["reason": "phone_not_paired"]).contains("Pair your Android phone"))
        precondition(owner.verificationMessage(["kind": "sms", "reason": "verification_source_not_connected"]).contains("No SMS delivery was tested"))
        print("PASS: email and unpaired-phone failures explain their repair without claiming an SMS test")
        let detail = AccountAccess.verificationDetailText([
            "page": "origin_0:/sessions/two-factor/sms",
            "forms": [["route": "origin_0:/sessions/two-factor", "method": "POST"],
                      ["route": "https://example.com/?secret=fictional", "method": "GET"]],
            "fields": ["sms_totp": true, "password": "fictional-secret"],
            "controls": ["sms": ["count": 1, "visible": false]],
            "progress": ["method": "sms", "sms_code_filled": true, "code": "fictional-secret",
                         "code_request": ["page": "origin_0:/sessions/two-factor/sms", "http_status": 302,
                                          "transport": "document", "ajax": true, "auto": false,
                                          "redirect": "https://example.com/?secret=fictional", "code": "fictional-secret"]],
            "assets": ["https://github.githubassets.com/assets/sessions-test.js", "https://example.com/?secret=fictional"],
            "arbitrary": "fictional-secret"])
        precondition(detail.contains("origin_0:/sessions/two-factor/sms"))
        precondition(detail.contains("Form: POST origin_0:/sessions/two-factor"))
        precondition(detail.contains("Code fields present: sms_totp"))
        precondition(detail.contains("sms controls: 1 hidden"))
        precondition(detail.contains("Selected method: sms") && detail.contains("Login stage: sms_code_filled"))
        precondition(detail.contains("Code request HTTP: 302") && detail.contains("Code request transport: document"))
        precondition(detail.contains("Code request ajax: true") && !detail.contains("Code request redirect:"))
        precondition(detail.contains("Asset: https://github.githubassets.com/assets/sessions-test.js"))
        precondition(!detail.contains("fictional") && !detail.contains("example.com"))
        precondition(AccountAccess.verificationDetailText(["page": "origin_0:/sessions/private-value"]).isEmpty)
        let afterSMS = owner.verificationMessage(["reason": "browser_action_required", "diagnostics": ["progress": ["sms_code_filled": true]]])
        precondition(afterSMS.contains("SMS code was received") && !afterSMS.contains("No SMS"))
        print("PASS: verification detail view excludes arbitrary data and admits only closed routes and known control names")
        let fieldKeys = ["password", "one_time_code", "numeric_input", "email_input"]
        let markerKeys = ["login", "sms", "email", "totp", "device", "passkey", "captcha", "admin", "action", "recovery", "unknown", "method"]
        let firstStop: [String: Any] = ["schema": 1, "page": "origin_0:/?/device",
            "forms": [["method": "POST", "visible": true, "reviewed_action": false, "controls": 3]],
            "fields": Dictionary(uniqueKeysWithValues: fieldKeys.map { ($0, $0 == "one_time_code") }),
            "field_counts": Dictionary(uniqueKeysWithValues: fieldKeys.map { ($0, $0 == "one_time_code" ? 1 : 0) }),
            "visible_field_counts": Dictionary(uniqueKeysWithValues: fieldKeys.map { ($0, $0 == "one_time_code" ? 1 : 0) }),
            "markers": Dictionary(uniqueKeysWithValues: markerKeys.map { ($0, false) }),
            "progress": ["password_submit_attempted": true]]
        let firstStopText = AccountAccess.verificationDetailText(firstStop)
        precondition(firstStopText.contains("first stopped sign-in") && firstStopText.contains("One-time-code fields: 1 visible / 1 observed"))
        precondition(firstStopText.contains("does not match a configured static login route") && !firstStopText.contains("Selected method:"))
        for invalid in [true, 1.0, "1"] as [Any] {
            var malformed = firstStop; malformed["schema"] = invalid
            precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        }
        var malformed = firstStop
        malformed["fields"] = ["password": "fictional-password", "one_time_code": "fictional-code", "csrf": "fictional-csrf"]
        precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        malformed = firstStop; malformed["page"] = "https://example.test/secret?token=fictional-token"
        precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        malformed = firstStop; malformed["forms"] = [["method": "POST", "visible": true, "reviewed_action": false, "controls": 3, "action": "fictional-token"]]
        precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        malformed = firstStop; malformed["field_counts"] = ["password": true, "one_time_code": 1, "numeric_input": 0, "email_input": 0]
        precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        malformed = firstStop; malformed["progress"] = ["password_submit_attempted": 1]
        precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        malformed = firstStop; malformed["checks"] = ["widget", "words"]
        precondition(AccountAccess.verificationDetailText(malformed).contains("Check for humans seen in: a check on the page, the words on the page"))
        for invalid in [["fictional-token"], "widget", [1], Array(repeating: "widget", count: 6)] as [Any] {
            malformed["checks"] = invalid
            precondition(AccountAccess.verificationDetailText(malformed).isEmpty)
        }
        let diagnosticOwner = AccountAccess(fixtureRoot: fixtureRoot, session: fixtureSession,
                                            managedAgents: blockedHelpers, ownerProfile: missingFixtureProfile)
        diagnosticOwner.accept(["accounts": [["account": "fixture", "challenges": [["id": "pending", "diagnostics": firstStop]]]],
            "connection_jobs": ["older": ["account": "fixture", "attention": ["diagnostics": ["page": "origin_0:/login"]]]]])
        precondition(diagnosticOwner.verificationDetails["fixture"] == firstStopText)
        diagnosticOwner.accept(["accounts": [["account": "fixture", "challenges": []]]])
        precondition(diagnosticOwner.verificationDetails.isEmpty)
        print("PASS: first stopped-page details reject secret-bearing or malformed data, preserve unknown methods and disappear with the current challenge")
        owner.browserSessionAccounts = [["account": "fixture", "label": "GitHub fixture", "fingerprint": "fictional", "username_hint": "fixture-owner"]]
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Use signed-in Chrome"))
        let chrome = NSButton()
        chrome.identifier = NSUserInterfaceItemIdentifier("fixture")
        owner.showBrowserSession(chrome)
        views = descendants(owner.stack)
        precondition(owner.browserSessionUsername.stringValue == "fixture-owner")
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Prepare Chrome connection"))
        precondition(!views.contains { $0 is NSSecureTextField })
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("checks the signed-in username") && $0.contains("temporary cookie") })
        print("PASS: Chrome session setup shows expected username and temporary cookie access before preparing; it never asks for a password")
        owner.browserSessionAccounts = []
        owner.ready()
        views = descendants(owner.stack)
        precondition(!views.compactMap { ($0 as? NSButton)?.title }.contains("Use signed-in Chrome"))
        print("PASS: unsupported or unapproved accounts have no Chrome session-transfer action")
        precondition(AccountAccess.browserSessionFailureMessage("browser_login_required").contains("did not accept"))
        precondition(AccountAccess.browserSessionFailureMessage("browser_state_unrecognized").contains("connector needs review"))
        precondition(AccountAccess.browserSessionFailureMessage("invalid_browser_session_state").contains("unsupported session format"))
        precondition(!AccountAccess.browserSessionFailureMessage("fictional-private-cookie").contains("fictional-private-cookie"))
        print("PASS: Chrome failures explain known repair cases without displaying arbitrary backend data")
        owner.backgroundRecovery = ["status": "RETRYING", "reason": "fictional-private-exception"]
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Background recovery is retrying"))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("fictional-private-exception") })
        owner.backgroundRecovery = ["status": "STOPPED"]
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Background recovery stopped"))
        owner.backgroundRecovery = ["status": "RUNNING"]
        owner.ready()
        views = descendants(owner.stack)
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Background recovery is retrying"))
        print("PASS: background recovery health shows fixed retry/stopped messages and clears after recovery without exception details")
        owner.accounts = [["account": "example", "label": "Public example", "environment": "public-example", "connected": true, "portable_ready": true],
                          ["account": "service", "label": "Service", "environment": "live", "connected": false, "portable_ready": true]]
        owner.ready()
        views = descendants(owner.stack)
        let exampleText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(exampleText.contains("0 ready · 1 service connections"))
        precondition(exampleText.contains("1 ready · 1 example connections"))
        precondition(exampleText.contains("Example connected"))
        precondition(owner.requestText.contains("example accounts"))
        owner.accounts[1]["connected"] = true
        precondition(owner.requestText.contains("connected services") && !owner.requestText.contains("example accounts"))
        owner.accounts[1]["challenges"] = [["kind": "unknown"]]
        precondition(owner.requestText.contains("example accounts"))
        owner.showImportSummary(["example"], issues: [])
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Example connected"))
        owner.serviceEnvironment = "controlled-demo"
        owner.accounts = [["account": "legacy-example", "label": "Legacy fixture", "connected": true, "portable_ready": true]]
        let legacyAuthenticator = ["kind": "totp", "accounts": ["legacy-example"]] as [String: Any]
        precondition(AccountAccess.verificationEnvironment(legacyAuthenticator, accounts: owner.accounts,
                                                           fallback: owner.serviceEnvironment) == "controlled-demo")
        precondition(owner.requestText.contains("example accounts"))
        owner.ready()
        views = descendants(owner.stack)
        let inheritedExampleText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(inheritedExampleText.contains("1 ready · 1 example connections"))
        precondition(inheritedExampleText.contains("Example connected"))
        precondition(inheritedExampleText.contains("Example connection. These results do not validate access to a personal account."))
        owner.agents = ["codex"]
        owner.automaticSessions = ["codex": ["enabled": true]]
        owner.ready()
        views = descendants(owner.stack)
        let demoAgentText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(demoAgentText.contains("Demo connection only"))
        precondition(demoAgentText.contains("Example only"))
        precondition(!demoAgentText.contains("Ready in every new session"))
        owner.serviceEnvironment = "mixed"
        owner.systemAgentClientID = String(repeating: "a", count: 64)
        precondition(AccountAccess.effectiveEnvironment(owner.accounts[0], fallback: owner.serviceEnvironment) == "unclassified")
        precondition(AccountAccess.verificationEnvironment(legacyAuthenticator, accounts: owner.accounts,
                                                           fallback: owner.serviceEnvironment) == "unclassified")
        precondition(!owner.requestText.contains("connected services") && !owner.requestText.contains("example accounts"))
        owner.ready()
        views = descendants(owner.stack)
        let unclassifiedText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(unclassifiedText.contains("1 connections · source unverified"))
        precondition(unclassifiedText.contains("Source unverified"))
        precondition(unclassifiedText.contains("The service source could not be verified. This connection does not establish personal-account access."))
        precondition(unclassifiedText.contains("AI connection source unverified"))
        precondition(!unclassifiedText.contains("Ready in every new session"))
        owner.accounts = [["account": "example", "environment": "public-example", "connected": true, "portable_ready": true],
                          ["account": "service", "environment": "live", "connected": false, "portable_ready": true]]
        owner.ready()
        views = descendants(owner.stack)
        let mixedAgentText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(mixedAgentText.contains("AI tools connected"))
        precondition(mixedAgentText.contains("Automatic"))
        precondition(!mixedAgentText.contains("AI connection source unverified"))
        precondition(mixedAgentText.contains("0 ready · 1 service connections"))
        precondition(mixedAgentText.contains("1 ready · 1 example connections"))
        owner.browserRuntime = ["status": "UNAVAILABLE"]
        owner.ready()
        precondition(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }
            .contains("Website sign-in needs repair"))
        owner.browserRuntime = [:]
        owner.androidConnectionTest = ["available": true, "configured": false, "pairing_prepared": false]
        owner.showFactors()
        precondition(descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Set up Android phone"))
        owner.showAndroidTest()
        precondition(owner.androidTestSender?.stringValue == "")
        precondition(!descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Start message test"))
        owner.androidConnectionTest = ["available": true, "configured": true, "pairing_prepared": true, "sender": "Fixture sender"]
        owner.showAndroidTest()
        precondition(owner.androidTestSender?.stringValue == "Fixture sender")
        precondition(owner.androidTestSender?.isEditable == false)
        precondition(descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Start message test"))
        precondition(descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Disconnect test phone"))
        precondition(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }.contains("Pairing prepared"))
        owner.androidConnectionTest["delivery_verified"] = true
        owner.showAndroidTest()
        precondition(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }.contains("Test message received"))
        precondition(!descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Save sender and pair Android"))
        owner.replaceAndroidTestPairing()
        precondition(owner.androidTestSender?.isEditable == true)
        precondition(!descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Start message test"))
        precondition(descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Keep current pairing"))
        owner.androidConnectionTest = [:]
        print("PASS: browser runtime failure is visible and Android setup is reachable without a website source; pairing is distinct from delivery")
        owner.serviceEnvironment = "public-example"
        owner.accounts.removeLast()
        owner.ready()
        views = descendants(owner.stack)
        let publicAgentText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(publicAgentText.contains("Example connection ready"))
        precondition(!publicAgentText.contains("AI connection source unverified"))
        precondition(!publicAgentText.contains("Ready in every new session"))
        owner.serviceEnvironment = "live"
        owner.accounts = [["account": "personal-service", "label": "Personal service", "environment": "live",
                           "connected": true, "portable_ready": true]]
        owner.systemAgentClientID = nil
        owner.ready()
        views = descendants(owner.stack)
        var liveAgentText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(liveAgentText.contains("Check your AI connection"))
        precondition(liveAgentText.contains("Needs check"))
        precondition(!liveAgentText.contains("Ready in every new session"))
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Check connection"))
        owner.systemAgentClientID = String(repeating: "a", count: 64)
        owner.ready()
        views = descendants(owner.stack)
        liveAgentText = views.compactMap { ($0 as? NSTextField)?.stringValue }
        precondition(liveAgentText.contains("Ready in every new session"))
        precondition(liveAgentText.contains("Automatic"))
        owner.accounts = []
        precondition(owner.requestText.contains("what needs attention"))
        print("PASS: examples and legacy demo responses stay labeled; AI setup reports demo-only, unverified, and live readiness truthfully")
        owner.backgroundServiceStatus = "requires_approval"
        owner.ready()
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Open Login Items"))
        owner.backgroundServiceStatus = "enabled"
        owner.ready()
        views = descendants(owner.stack)
        precondition(!views.compactMap { ($0 as? NSButton)?.title }.contains("Open Login Items"))
        print("PASS: macOS background approval has a specific settings action and does not claim the current service is unavailable")
        owner.showMailboxPasswordSetup()
        owner.mailboxFields["password"]!.stringValue = "fictional-unsaved-value"
        owner.pauseAccess()
        let pauseDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < pauseDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(!owner.busy && VerificationRetryFixture.pauseRequests == 1)
        precondition(owner.token.isEmpty && owner.base == nil && owner.mailboxFields["password"]!.stringValue.isEmpty)
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Resume Account Access"))
        print("PASS: native Pause sends one stop request, clears local setup secrets and offers explicit Resume")
        let packaged = AccountAccess(fixtureRoot: fixtureRoot, session: fixtureSession,
                                     managedAgents: blockedHelpers, ownerProfile: missingFixtureProfile)
        packaged.requiresSystemInstallation = true
        precondition(packaged.systemOwnerConfigured)
        let legacyRequestsBefore = VerificationRetryFixture.ownerRequests
        do { _ = try packaged.nativeOwner(); preconditionFailure("Missing protected registration accepted") }
        catch {
            precondition(packaged.systemOwnerSelected && packaged.systemOwner == nil)
            precondition(packaged.token.isEmpty && packaged.base == nil)
            precondition(VerificationRetryFixture.ownerRequests == legacyRequestsBefore)
            precondition(fixtureProfileReads == 1)
        }
        print("PASS: protected package refuses missing registration without starting legacy credential storage")
        owner.fixtureSystemOwnerSelected = true
        let nativeChannel = NativeOwnerScreenFixture()
        var nativePrompts = 0
        owner.systemOwner = DesktopOwnerConnection(makeChannel: { nativeChannel }, acquire: {
            nativePrompts += 1; return Data(repeating: 0x46, count: 32)
        })
        owner.presentSystemState(["vault_setup": ["status": "needs_owner"]])
        views = descendants(owner.window.contentView!)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Set up Account Access"))
        precondition(!views.compactMap { ($0 as? NSButton)?.title }.contains("Import passwords"))
        precondition(!views.contains { $0 is NSSecureTextField } && nativePrompts == 0)
        owner.presentSystemState(["vault_setup": ["status": "paused"]])
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Resume Account Access"))
        owner.presentSystemState(["vault_setup": ["status": "fictional-private-error"]])
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Check again"))
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("fictional-private-error") })
        owner.presentSystemState(["vault_setup": ["status": "needs_repair", "diagnostic": [
            "checkpoint": "stage_status", "reason": "vault_publication_device_number_changed"]]])
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("disk reference changed") })
        precondition(views.compactMap { ($0 as? NSButton)?.title } == ["Check again"])
        owner.presentSystemState(["vault_setup": ["status": "needs_repair", "diagnostic": [
            "checkpoint": "stage_status", "reason": "fictional-private-error"]]])
        views = descendants(owner.stack)
        precondition(!views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("fictional-private-error") })
        print("PASS: isolated first setup and durable pause have explicit owner actions; repair never exposes raw errors or offers reset")
        try! FileManager.default.removeItem(at: fixtureRoot.appendingPathComponent("desktop.json"))
        owner.enrollSystemVault()
        let nativeDeadline = Date().addingTimeInterval(8)
        while (!owner.systemOwnerReady || owner.busy) && Date() < nativeDeadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.02))
        }
        precondition(owner.systemOwnerReady && !owner.busy && nativePrompts == 1 && nativeChannel.enrollments == 1)
        precondition(owner.base == nil && owner.token.isEmpty)
        print("PASS: native setup accepts pending enrollment and automatically reads worker state without the legacy capability file")
        nativeChannel.lostNextEnrollment = true
        owner.enrollSystemVault()
        let lostDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < lostDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(nativeChannel.enrollments == 2 && !owner.busy)
        owner.reopen()
        let readDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < readDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(owner.systemOwnerReady && !owner.busy && nativeChannel.enrollments == 2 && nativePrompts == 1)
        print("PASS: lost native enrollment response is never replayed; reopening reconnects with a read and no new OS prompt")
        var localClientInstalled = false
        var preparedClients = 0
        owner.managedAgents = ManagedAgentSetup(helper: { action in
            if action == "prepare" { preparedClients += 1; return ["status": "PREPARED", "client_id": nativeChannel.clientID] }
            if action == "install" { localClientInstalled = true; return ["status": "INSTALLED", "client_id": nativeChannel.clientID, "hosts": ["codex", "claude"]] }
            return ["status": localClientInstalled ? "INSTALLED" : "NOT_INSTALLED", "client_id": nativeChannel.clientID]
        }, readToken: { nativeChannel.clientToken })
        nativeChannel.state["local_host_actions"] = false
        nativeChannel.state["managed_client"] = ["status": "NOT_CONNECTED"]
        owner.systemOwnerReady = false
        owner.presentSystemState(nativeChannel.state)
        let checkDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < checkDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSButton)?.title }.contains("Connect automatically"))
        precondition(preparedClients == 0 && nativeChannel.clientEnrollments == 0 && !owner.systemOwnerReady)
        owner.connectSystemAgents()
        let clientDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < clientDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(owner.systemOwnerReady && localClientInstalled && preparedClients == 1 && nativeChannel.clientEnrollments == 1)
        let promptsAfterConnection = nativePrompts
        owner.reopen()
        let reopenDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < reopenDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(owner.systemOwnerReady && preparedClients == 1 && nativeChannel.clientEnrollments == 1 && nativePrompts == promptsAfterConnection)
        print("PASS: a fresh isolated account view waits for portable client setup; both hosts connect without a selector, and reopening verifies without another enrollment or approval")
        let gmailMailboxID = "gmail-mailbox-" + String(repeating: "b", count: 24)
        let gmailContext = String(repeating: "c", count: 64)
        let gmailRevision = String(repeating: "d", count: 64)
        let gmailBlockedAccount: [String: Any] = ["account": "fixture", "label": "Fixture account", "challenges": [["kind": "unknown"]]]
        let gmailMailboxOption: [String: Any] = ["id": gmailMailboxID, "label": "Saved Google", "kind": "gmail", "recipient": "owner@example.test"]
        let gmailSource: [String: Any] = ["id": "ordinary-email", "kind": "gmail", "accounts": ["fixture"],
            "sender": "login@example.test", "recipient": "owner@example.test", "subject": "Sign in",
            "setup_context": gmailContext, "setup_revision": gmailRevision,
            "mailbox_options": [gmailMailboxOption]]
        nativeChannel.state["accounts"] = [gmailBlockedAccount]
        nativeChannel.state["code_sources"] = [gmailSource]
        owner.accept(nativeChannel.state)
        owner.showFactors()
        precondition(owner.factorMailboxMenu?.selectedItem?.representedObject as? String == gmailMailboxID)
        precondition(owner.factorMailboxMenu?.numberOfItems == 1)
        precondition(owner.factorFields.isEmpty)
        precondition(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }
            .contains { $0.contains("login@example.test") && $0.contains("owner@example.test") && $0.contains("Sign in") })
        let verificationBeforeGmailBinding = nativeChannel.verificationRequestCount
        owner.saveFactor()
        owner.saveFactor()
        let gmailBindingDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < gmailBindingDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(!owner.busy && nativeChannel.sourceRequests.count == 1)
        let gmailBinding = nativeChannel.sourceRequests[0]
        precondition(gmailBinding["source"] as? String == "ordinary-email")
        precondition(gmailBinding["credential"] as? [String: String] == ["mailbox": gmailMailboxID, "setup_context": gmailContext, "setup_revision": gmailRevision])
        precondition(nativeChannel.verificationRequestCount == verificationBeforeGmailBinding)
        owner.accept(nativeChannel.state)
        owner.sources[0].removeValue(forKey: "setup_revision")
        owner.showFactors()
        precondition(descendants(owner.stack).compactMap { $0 as? NSButton }
            .first { $0.title == "Connect verification" }?.isEnabled == false)
        owner.saveFactor()
        precondition(!owner.busy && nativeChannel.sourceRequests.count == 1)
        precondition(owner.status.stringValue.contains("email setup changed"))
        nativeChannel.state["accounts"] = []
        nativeChannel.state["code_sources"] = []
        owner.accept(nativeChannel.state)
        print("PASS: checked Gmail reuse submits one exact review without secrets, consent or retrying a blocked website; missing revision stops locally")
        var mismatchedRequests = 0
        let mismatched = ManagedAgentSetup(helper: { _ in ["status": "PREPARED", "client_id": String(repeating: "0", count: 64)] }, readToken: { nativeChannel.clientToken })
        do {
            try mismatched.connect { _, _ in mismatchedRequests += 1; return [:] }
            preconditionFailure("Mismatched local capability must not be enrolled")
        } catch { precondition(mismatchedRequests == 0) }
        print("PASS: changed local capability identity is refused before any native enrollment request")

        // Every failure stops at its actual stage; arbitrary underlying data is
        // never reflected in the user-visible explanation and no step retries.
        let privateFailureText = "fictional-capability-and-private-path-must-stay-local"
        for failedStage in ManagedAgentConnectionFailure.Stage.allCases where failedStage != .verify {
            for malformed in [false, true] {
                var reached: [ManagedAgentConnectionFailure.Stage] = []
                func visit(_ stage: ManagedAgentConnectionFailure.Stage) throws -> Bool {
                    reached.append(stage)
                    if stage == failedStage && !malformed {
                        throw NSError(domain: privateFailureText, code: 1,
                                      userInfo: [NSLocalizedDescriptionKey: privateFailureText])
                    }
                    return stage == failedStage
                }
                let setup = ManagedAgentSetup(helper: { action in
                    let stage: ManagedAgentConnectionFailure.Stage = action == "prepare-upgrade" ? .prepare : .install
                    precondition(action == "prepare-upgrade" || action == "install-upgrade")
                    if try visit(stage) { return ["status": privateFailureText] }
                    return stage == .prepare
                        ? ["status": "PREPARED", "client_id": nativeChannel.clientID]
                        : ["status": "INSTALLED", "client_id": nativeChannel.clientID, "hosts": ["codex", "claude"]]
                }, readToken: {
                    if try visit(.localIdentity) { return privateFailureText }
                    return nativeChannel.clientToken
                })
                do {
                    try setup.connect(upgrade: true) { route, _ in
                        let stage: ManagedAgentConnectionFailure.Stage = route == "owner/client/enroll" ? .enroll : .confirm
                        precondition(route == "owner/client/enroll" || route == "owner/client/installed")
                        if try visit(stage) { return ["status": privateFailureText] }
                        return ["status": stage == .enroll ? "ENROLLED" : "INSTALLED",
                                "client_id": nativeChannel.clientID, "principal": "generic"]
                    }
                    preconditionFailure("Failed connection step was accepted")
                } catch let failure as ManagedAgentConnectionFailure {
                    precondition(failure.stage == failedStage && !failure.conflict && !failure.revoked)
                    precondition(failure.explanation.contains(failedStage.description))
                    precondition(!failure.explanation.contains(privateFailureText))
                    precondition(!failure.explanation.contains(nativeChannel.clientToken))
                    let stages = ManagedAgentConnectionFailure.Stage.allCases
                    precondition(reached == Array(stages.prefix(through: stages.firstIndex(of: failedStage)!)))
                } catch { preconditionFailure("Failure was not reduced to a closed stage") }
            }
        }
        for (reason, revoked) in [("client_connection_conflict", false), ("portable_client_revoked", true)] {
            do {
                _ = try owner.checkedOwnerResponse(409, ["reason": reason, "detail": privateFailureText])
                preconditionFailure("Connection rejection was accepted")
            } catch {
                let failure = ManagedAgentConnectionFailure(stage: .enroll, error: error)
                precondition(failure.revoked == revoked && failure.conflict != revoked)
                precondition(!failure.explanation.contains(privateFailureText))
            }
        }
        let managedSetupFailures: [(String, ManagedAgentSetupFailure, String)] = [
            ("owner_setup_authorization_required", .setupAuthorizationRequired, "Approve the current setup dialog"),
            ("owner_channel_unavailable", .ownerChannelUnavailable, "protected owner channel is reconnecting"),
            ("owner_backend_unavailable", .ownerBackendUnavailable, "protected app is not responding"),
            ("broker_worker_recovering", .serviceRecovering, "protected service is restarting"),
            ("vault_setup_repair_required", .vaultRepairRequired, "account store needs repair"),
            ("unrecognized_private_reason", .connectionResponseRejected, "refused the connection response"),
        ]
        for (reason, expectedFailure, expectedMessage) in managedSetupFailures {
            do {
                _ = try owner.checkedOwnerResponse(503, ["reason": reason, "detail": privateFailureText], managedClientSetup: true)
                preconditionFailure("Managed-client setup failure was accepted")
            } catch {
                let failure = ManagedAgentConnectionFailure(stage: .enroll, error: error)
                precondition(failure.failure == expectedFailure)
                precondition(failure.explanation.localizedCaseInsensitiveContains(expectedMessage))
                precondition(!failure.explanation.contains(privateFailureText))
                precondition(!failure.explanation.contains(reason))
            }
        }
        let desktopSetupFailures: [(DesktopOwnerFailure, ManagedAgentSetupFailure, String)] = [
            (.approvalTimedOut, .setupApprovalTimedOut, "No macOS approval finished"),
            (.approvalPending, .setupApprovalPending, "A previous macOS approval is still open"),
            (.approval, .setupNotApproved, "will not reopen an approval dialog"),
            (.unavailable, .ownerBackendUnavailable, "protected app is not responding"),
            (.response, .connectionResponseRejected, "refused the connection response"),
        ]
        for (desktopFailure, expectedFailure, expectedMessage) in desktopSetupFailures {
            let mapped = ManagedAgentSetupFailure.desktopFailure(desktopFailure)
            let failure = ManagedAgentConnectionFailure(stage: .enroll, error: mapped)
            precondition(mapped == expectedFailure)
            precondition(failure.explanation.localizedCaseInsensitiveContains(expectedMessage))
            precondition(!failure.explanation.contains(privateFailureText))
            precondition(!failure.explanation.contains(nativeChannel.clientToken))
        }
        for (gatewayFailure, expectedFailure, expectedMessage) in [
            (OwnerGatewayError.unavailable, ManagedAgentSetupFailure.ownerBackendUnavailable, "protected app is not responding"),
            (OwnerGatewayError.invalidPolicy, ManagedAgentSetupFailure.connectionResponseRejected, "refused the connection response"),
            (OwnerGatewayError.invalidResponse, ManagedAgentSetupFailure.connectionResponseRejected, "refused the connection response"),
        ] {
            let mapped = ManagedAgentSetupFailure.ownerGatewayFailure(gatewayFailure)
            let failure = ManagedAgentConnectionFailure(stage: .enroll, error: mapped)
            precondition(mapped == expectedFailure)
            precondition(failure.explanation.localizedCaseInsensitiveContains(expectedMessage))
            precondition(!failure.explanation.contains(privateFailureText))
        }
        let helperFailures: [(String, String, ManagedAgentSetupFailure)] = [
            ("NEEDS_USER", "client_migration_requires_review", .agentMigrationReview),
            ("NEEDS_USER", "client_setup_permissions_need_review", .agentPermissionsReview),
            ("NEEDS_USER", "client_upgrade_needs_repair", .agentSetupNeedsRepair),
            ("NEEDS_USER", "client_upgrade_not_supported", .agentSetupUnsupported),
            ("NEEDS_USER", "client_connection_not_confirmed", .clientConnectionNotConfirmed),
            ("RETRYABLE", "client_setup_busy", .agentSetupRetryable),
        ]
        for (status, reason, expectedFailure) in helperFailures {
            let data = try! JSONSerialization.data(withJSONObject: ["status": status, "reason": reason])
            do {
                _ = try ManagedAgentSetup.helperResponse(exitStatus: 78, data: data)
                preconditionFailure("Allowlisted helper failure was accepted")
            } catch let failure as ManagedAgentSetupFailure {
                precondition(failure == expectedFailure)
            } catch { preconditionFailure("Helper failure escaped its closed error type") }
        }
        let privateHelperFailure = try! JSONSerialization.data(withJSONObject: [
            "status": "NEEDS_USER", "reason": privateFailureText, "detail": privateFailureText,
        ])
        do {
            _ = try ManagedAgentSetup.helperResponse(exitStatus: 78, data: privateHelperFailure)
            preconditionFailure("Private helper details were accepted")
        } catch let failure as ManagedAgentSetupFailure {
            precondition(failure == .unavailable)
        } catch { preconditionFailure("Unknown helper failure escaped its closed error type") }
        print("PASS: native helper errors expose only allowlisted reasons and keep arbitrary details private")
        let verificationFailure = ManagedAgentConnectionFailure(stage: .verify)
        precondition(verificationFailure.explanation.contains("checking the completed connection"))
        print("PASS: connection failures identify their exact closed stage, stop without replay, and hide arbitrary errors, responses and capabilities; conflicts and revocations require review")

        let customNamespace = "~/Library/Application Support/Codex Work"
        let ownerHome = fixtureRoot.appendingPathComponent("home")
        for action in ["status", "prepare", "install", "prepare-upgrade", "install-upgrade"] {
            let environment = try! ManagedAgentSetup.helperEnvironment(action: action, ownerHome: ownerHome,
                inherited: ["CODEX_HOME": customNamespace, "OPENAI_API_KEY": "fictional", "PYTHONPATH": "/untrusted", "DYLD_INSERT_LIBRARIES": "/untrusted"])
            precondition(environment["CODEX_HOME"] == ownerHome.path + "/Library/Application Support/Codex Work")
            precondition(Set(environment.keys) == ["PATH", "HOME", "LANG", "CODEX_HOME"])
        }
        precondition(try! ManagedAgentSetup.helperEnvironment(action: "browser", ownerHome: ownerHome,
            inherited: ["CODEX_HOME": customNamespace])["CODEX_HOME"] == nil)
        for value in ["", "relative", "/tmp/elsewhere", "~/../other", "~/a\nother", String(repeating: "a", count: 4097)] {
            do {
                _ = try ManagedAgentSetup.helperEnvironment(action: "prepare", ownerHome: ownerHome, inherited: ["CODEX_HOME": value])
                preconditionFailure("Invalid Codex namespace accepted")
            } catch {}
        }
        print("PASS: all agent setup actions preserve only a bounded owner-home Codex namespace; browser setup and unrelated credential or runtime variables stay excluded")

        nativeChannel.state["managed_client"] = ["status": "NOT_CONNECTED"]
        for malformed in [false, true] {
            var discoveryActions: [String] = []
            let previousEnrollments = nativeChannel.clientEnrollments
            owner.managedAgents = ManagedAgentSetup(helper: { action in
                discoveryActions.append(action)
                if malformed { return ["status": "PRIVATE_UNKNOWN_STATUS"] }
                throw ManagedAgentSetupFailure.unavailable
            }, readToken: { preconditionFailure("Failed discovery cannot read a capability") })
            owner.systemOwnerReady = false
            owner.connectAgentsAfterSetup = true
            owner.presentSystemState(nativeChannel.state)
            let discoveryDeadline = Date().addingTimeInterval(5)
            while owner.busy && Date() < discoveryDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
            let discoveryViews = descendants(owner.stack)
            let labels = discoveryViews.compactMap { ($0 as? NSTextField)?.stringValue }.joined(separator: " ")
            let buttons = discoveryViews.compactMap { ($0 as? NSButton)?.title }
            precondition(discoveryActions == ["status"] && nativeChannel.clientEnrollments == previousEnrollments)
            precondition(!owner.connectAgentsAfterSetup && !owner.systemOwnerReady)
            precondition(labels.contains("The existing AI connection could not be verified") && !labels.contains("PRIVATE_UNKNOWN_STATUS"))
            precondition(!buttons.contains("Connect automatically") && !buttons.contains("Upgrade AI connection"))
        }
        print("PASS: failed or unknown client discovery cannot become fresh setup, read a capability or silently enroll")

        var upgradeActions: [String] = []
        var upgraded = false
        owner.managedAgents = ManagedAgentSetup(helper: { action in
            upgradeActions.append(action)
            if action == "status" { return upgraded ? ["status": "INSTALLED", "client_id": nativeChannel.clientID] : ["status": "MIGRATION_REQUIRED", "legacy_connections": 2] }
            if action == "prepare-upgrade" { return ["status": "PREPARED", "client_id": nativeChannel.clientID] }
            if action == "install-upgrade" { upgraded = true; return ["status": "INSTALLED", "client_id": nativeChannel.clientID, "hosts": ["codex", "claude"]] }
            preconditionFailure("An upgrade used the ordinary installer")
        }, readToken: { nativeChannel.clientToken })
        nativeChannel.state["managed_client"] = ["status": "NOT_CONNECTED"]
        owner.systemOwnerReady = false
        owner.connectAgentsAfterSetup = true
        owner.presentSystemState(nativeChannel.state)
        let migrationDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < migrationDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(owner.systemAgentUpgradeNeeded && !upgraded && upgradeActions == ["status"])
        precondition(descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Upgrade AI connection"))
        let priorEnrollments = nativeChannel.clientEnrollments
        owner.connectSystemAgents()
        let upgradeDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < upgradeDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(upgraded && owner.systemOwnerReady && !owner.systemAgentUpgradeNeeded)
        precondition(upgradeActions == ["status", "prepare-upgrade", "install-upgrade"] && nativeChannel.clientEnrollments == priorEnrollments + 1)
        print("PASS: a recognized preview connection offers an explicit upgrade, waits for the owner, then connects both agents through the new approved capability")

        nativeChannel.state["mailbox_oauth"] = [["account": "mail", "fingerprint": String(repeating: "a", count: 64),
            "publisher_configured": true, "connected": true, "renewable_access_saved": true, "sources": []]]
        owner.accept(nativeChannel.state)
        owner.showFactors()
        let googleCheck = descendants(owner.stack).compactMap { $0 as? NSButton }.first { $0.title == "Check Google connection" }!
        owner.checkGmailOAuth(googleCheck)
        let googleDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < googleDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(nativeChannel.googleRequests == ["owner/mailbox/oauth/check"])
        precondition(owner.mailboxOAuth.first?["mailbox_identity_verified"] as? Bool == true)
        precondition(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }.contains("Google mailbox checked"))
        print("PASS: saved Google access checks its reusable mailbox address without another consent flow or mailbox password")

        // Reject the actual native mailbox POST. Only nonsecret form context
        // may return; a new password and explicit submit are always required.
        let awaitMailboxReply = {
            let deadline = Date().addingTimeInterval(5)
            while !nativeChannel.mailboxResponsePending && Date() < deadline {
                RunLoop.current.run(until: Date().addingTimeInterval(0.02))
            }
            precondition(nativeChannel.mailboxResponsePending)
        }
        let finishMailboxReply = {
            nativeChannel.rejectMailboxResponse()
            let deadline = Date().addingTimeInterval(5)
            while owner.busy && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
            precondition(!owner.busy)
        }
        let initialMailboxPosts = nativeChannel.mailboxPostCount
        for provider in [0, 1] {
            owner.showMailboxPasswordSetup()
            owner.mailboxKind.selectItem(at: provider)
            owner.mailboxKindChanged()
            owner.mailboxFields["username"]!.stringValue = "fictional@example.test"
            if provider == 1 {
                owner.mailboxFields["host"]!.stringValue = "imap.example.test"
                owner.mailboxFields["port"]!.stringValue = "1993"
            }
            let expectedHost = owner.mailboxFields["host"]!.stringValue
            let expectedPort = owner.mailboxFields["port"]!.stringValue
            owner.mailboxFields["password"]!.stringValue = "fictional-rejected-app-password"
            let submittedPassword = owner.mailboxFields["password"]!
            owner.saveMailbox()
            precondition(submittedPassword.stringValue.isEmpty)
            awaitMailboxReply()
            finishMailboxReply()
            print("CHECK: rejected native mailbox retry preserved address: \(owner.mailboxFields["username"]?.stringValue == "fictional@example.test"); password blank: \(owner.mailboxFields["password"]?.stringValue.isEmpty == true)")
            precondition(owner.mailboxKind.indexOfSelectedItem == provider)
            precondition(owner.mailboxFields["username"]!.stringValue == "fictional@example.test")
            precondition(owner.mailboxFields["host"]!.stringValue == expectedHost)
            precondition(owner.mailboxFields["port"]!.stringValue == expectedPort)
            precondition(owner.mailboxFields["password"] is NSSecureTextField && owner.mailboxFields["password"]!.stringValue.isEmpty)
            precondition(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("email server did not accept") })
            precondition(!nativeChannel.mailboxResponsePending)
            let unsentRetryPassword = owner.mailboxFields["password"]!
            unsentRetryPassword.stringValue = "fictional-unsent-retry-password"
            owner.showFactors()
            precondition(unsentRetryPassword.stringValue.isEmpty)
        }
        precondition(nativeChannel.mailboxPostCount == initialMailboxPosts + 2)
        let editingID = "mailbox-" + String(repeating: "a", count: 24)
        owner.editMailboxPassword({ let button = NSButton(); button.identifier = NSUserInterfaceItemIdentifier(editingID); return button }())
        owner.mailboxFields["password"]!.stringValue = "fictional-rejected-replacement"
        owner.saveMailbox()
        awaitMailboxReply()
        let postsWhilePending = nativeChannel.mailboxPostCount
        owner.saveMailbox()
        owner.pauseAccess()
        precondition(owner.busy && nativeChannel.mailboxPostCount == postsWhilePending)
        finishMailboxReply()
        precondition(owner.editingMailbox == editingID && owner.mailboxFields["password"]!.stringValue.isEmpty)
        owner.mailboxFields["password"]!.stringValue = "fictional-explicit-retry"
        owner.saveMailbox()
        awaitMailboxReply()
        let activeMailboxScreen = owner.stack
        owner.busy = false
        owner.showFactors()
        let destinationScreen = owner.stack
        precondition(activeMailboxScreen !== destinationScreen)
        nativeChannel.rejectMailboxResponse()
        let staleMailboxDeadline = Date().addingTimeInterval(0.2)
        while Date() < staleMailboxDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(owner.stack === destinationScreen && !owner.busy)
        precondition(nativeChannel.mailboxPostCount == initialMailboxPosts + 4 && !nativeChannel.mailboxResponsePending)
        print("PASS: rejected native mailbox setup retains only nonsecret context, clears passwords, requires explicit retry and cannot replace a navigated screen")
        owner.sources = []
        for kind in ["sms", "device-email"] {
            owner.smsSetups = kind == "sms" ? [["account": "fixture"]] : []
            owner.deviceEmailSetups = kind == "device-email" ? [["account": "fixture"]] : []
            owner.showImportSummary(["fixture"], issues: [("fixture", "Verification must be connected.")])
            precondition(descendants(owner.stack).compactMap { ($0 as? NSButton)?.title }.contains("Review verification methods"))
        }
        owner.smsSetups = []
        owner.deviceEmailSetups = []
        print("PASS: import completion offers verification for SMS-only and device-email-only setup")

        let fingerprint = String(repeating: "a", count: 64)
        let deviceMailboxID = "mailbox-" + String(repeating: "b", count: 24)
        let previewID = String(repeating: "c", count: 32)
        for (route, payload, needsSetup) in [
            ("owner/device-email/preview", ["account": "personal-pypi", "fingerprint": fingerprint, "mailbox": deviceMailboxID], true),
            ("owner/device-email/preview", ["account": "personal-pypi", "fingerprint": fingerprint, "mailbox": "gmail-mailbox-" + String(repeating: "a", count: 24)], true),
            ("owner/device-email/apply", ["id": previewID], true),
            ("owner/device-email/discard", ["id": previewID], false),
            ("owner/device-email/remove", ["account": "personal-pypi", "fingerprint": fingerprint], false)
        ] {
            let rule = try! OwnerGatewayRoute(route, body: JSONSerialization.data(withJSONObject: payload))
            precondition(rule.requiresSetup == needsSetup)
        }
        for payload in [["account": "personal-pypi", "fingerprint": fingerprint, "mailbox": "https://mail.example.test"],
                        ["account": "personal-pypi", "fingerprint": fingerprint, "mailbox": deviceMailboxID, "template": "unreviewed"]] {
            do {
                _ = try OwnerGatewayRoute("owner/device-email/preview", body: JSONSerialization.data(withJSONObject: payload))
                preconditionFailure("Unreviewed device email route accepted")
            } catch {}
        }
        print("PASS: device-email preview/apply require fresh setup; exact discard/removal are restrictive and arbitrary filters or mailbox URLs are refused")

        let deviceSetup: [String: Any] = ["account": "personal-pypi", "label": "PyPI", "fingerprint": fingerprint,
            "connected": false, "mailboxes": [["id": deviceMailboxID, "label": "Saved Gmail", "recipient": "fictional@example.test", "kind": "imap"]]]
        nativeChannel.deviceEmailPreview = ["id": previewID, "expires": Date().timeIntervalSince1970 + 120,
            "account": "personal-pypi", "label": "PyPI", "recipient": "fictional@example.test", "mailbox_label": "Saved Gmail",
            "operations": [["name": "status", "description": "Confirm your signed-in PyPI username"]]]
        nativeChannel.state = ["accounts": [], "catalog": [], "device_email_setups": [deviceSetup]]
        owner.accept(nativeChannel.state)
        owner.showFactors()
        views = descendants(owner.stack)
        precondition(owner.deviceEmailMailboxMenus["personal-pypi"]?.numberOfItems == 1)
        precondition(!views.contains { $0 is NSSecureTextField })
        let reviewButton = views.compactMap { $0 as? NSButton }.first { $0.title == "Review email connection" }!
        owner.previewDeviceEmail(reviewButton)
        let previewDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < previewDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(owner.deviceEmailReview?["id"] as? String == previewID)
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("existing approved reads are retained") })
        owner.cancelDeviceEmail()
        let discardDeadline = Date().addingTimeInterval(3)
        while !nativeChannel.deviceEmailRequests.contains("owner/device-email/discard") && Date() < discardDeadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.02))
        }
        precondition(owner.deviceEmailReview == nil && !nativeChannel.deviceEmailRequests.contains("owner/device-email/apply"))
        print("PASS: native PyPI device email reuses a checked mailbox without secret reentry, shows a review and cancels without applying")

        owner.presentDeviceEmailReview(nativeChannel.deviceEmailPreview, expectedAccount: "personal-pypi")
        owner.applyDeviceEmail(); owner.applyDeviceEmail()
        let applyDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < applyDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        precondition(nativeChannel.deviceEmailRequests.filter { $0 == "owner/device-email/apply" }.count == 1)
        precondition(owner.deviceEmailReview == nil)
        views = descendants(owner.stack)
        precondition(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Setup saved · delivery unverified"))
        print("PASS: native device-email confirmation sends one apply and reports saved setup without claiming delivery")

        func requireDeviceEmail(_ condition: @autoclosure () -> Bool, _ checkpoint: String) {
            guard condition() else {
                fputs("FAIL: native-device-email-checkpoint " + checkpoint + "\n", stderr)
                exit(1)
            }
        }
        nativeChannel.deviceEmailApplyFailure = true
        owner.presentDeviceEmailReview(nativeChannel.deviceEmailPreview, expectedAccount: "personal-pypi")
        owner.applyDeviceEmail()
        let staleDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < staleDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        requireDeviceEmail(owner.deviceEmailReview == nil, "stale_review_consumed")
        let applyCount = nativeChannel.deviceEmailRequests.filter { $0 == "owner/device-email/apply" }.count
        owner.applyDeviceEmail()
        requireDeviceEmail(nativeChannel.deviceEmailRequests.filter { $0 == "owner/device-email/apply" }.count == applyCount, "stale_apply_not_replayed")
        var expiredReview = nativeChannel.deviceEmailPreview
        expiredReview["expires"] = Date().timeIntervalSince1970 - 1
        owner.deviceEmailReview = expiredReview
        owner.applyDeviceEmail()
        let expiryExplanation = "This email review expired. Choose the connected mailbox again in Verification."
        let expiryDeadline = Date().addingTimeInterval(5)
        while !descendants(owner.stack).compactMap({ ($0 as? NSTextField)?.stringValue }).contains(expiryExplanation)
                && Date() < expiryDeadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.02))
        }
        requireDeviceEmail(owner.deviceEmailReview == nil, "expired_review_consumed")
        requireDeviceEmail(nativeChannel.deviceEmailRequests.filter { $0 == "owner/device-email/apply" }.count == applyCount, "expired_apply_not_sent")
        requireDeviceEmail(descendants(owner.stack).compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("review expired") }, "expired_message_rendered")
        owner.presentDeviceEmailReview(nativeChannel.deviceEmailPreview, expectedAccount: "personal-pypi")
        owner.showReady()
        requireDeviceEmail(owner.deviceEmailReview == nil, "navigation_review_cleared")
        let deviceNavigationDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < deviceNavigationDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        owner.deviceEmailSetups = [["account": "personal-pypi", "label": "PyPI", "fingerprint": fingerprint, "connected": false, "mailboxes": []]]
        owner.showFactors()
        views = descendants(owner.stack)
        requireDeviceEmail(views.compactMap { ($0 as? NSButton)?.title }.contains("Connect a mailbox"), "missing_mailbox_setup_offered")
        requireDeviceEmail(!views.compactMap { ($0 as? NSButton)?.title }.contains("Review email connection"), "missing_mailbox_review_absent")
        owner.deviceEmailSetups[0]["configured"] = true
        owner.showFactors()
        views = descendants(owner.stack)
        requireDeviceEmail(views.compactMap { ($0 as? NSButton)?.title }.contains("Disconnect device email"), "configured_disconnect_offered")
        requireDeviceEmail(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Email connection needs attention"), "configured_attention_shown")
        owner.presentDeviceEmailReview(nativeChannel.deviceEmailPreview, expectedAccount: "personal-pypi")
        owner.pauseAccess()
        requireDeviceEmail(owner.deviceEmailReview == nil, "pause_review_cleared")
        let devicePauseDeadline = Date().addingTimeInterval(5)
        while owner.busy && Date() < devicePauseDeadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        requireDeviceEmail(nativeChannel.deviceEmailRequests.filter { $0 == "owner/device-email/apply" }.count == applyCount, "pause_apply_not_replayed")
        print("PASS: stale native device-email apply is not replayed; navigation/pause clear review and missing mailboxes offer setup or restrictive disconnect")

        func requireLocalUX(_ condition: @autoclosure () -> Bool, _ checkpoint: String) {
            guard condition() else {
                fputs("FAIL: native-local-ux-checkpoint " + checkpoint + "\n", stderr)
                exit(1)
            }
        }
        owner.accounts = [["account": "fixture", "label": "Fixture account", "route": "browser",
                           "portable_ready": true, "connected": false, "challenges": [["kind": "unknown"]]]]
        owner.agents = ["claude", "codex"]
        owner.ready()
        views = descendants(owner.stack)
        requireLocalUX(views.compactMap { ($0 as? NSButton)?.title }.contains("Use Claude Code"), "claude_action_label")
        requireLocalUX(!views.compactMap { ($0 as? NSButton)?.title }.contains("Open Claude Code"), "desktop_action_absent")
        requireLocalUX(views.compactMap { ($0 as? NSButton)?.title }.contains("Open Codex"), "codex_action_label")
        let help = views.compactMap { $0 as? NSButton }.first { $0.title == "Review sign-in help" }
        requireLocalUX(help?.action == #selector(AccountAccess.inspectSavedSignIn), "help_action_present")
        let verificationRequestsBeforeHelp = nativeChannel.verificationRequestCount
        owner.inspectSavedSignIn(help!)
        views = descendants(owner.stack)
        requireLocalUX(!owner.busy && nativeChannel.verificationRequestCount == verificationRequestsBeforeHelp, "help_no_verification_request")
        requireLocalUX(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("This version cannot open a website sign-in window for you. Review the saved connection and its verification methods here."), "visible_handoff_unavailable")
        requireLocalUX(views.compactMap { ($0 as? NSButton)?.title }.contains("Review account connection"), "connection_navigation_present")
        requireLocalUX(views.compactMap { ($0 as? NSButton)?.title }.contains("Review verification methods"), "verification_navigation_present")
        let claudeButton = NSButton()
        claudeButton.identifier = NSUserInterfaceItemIdentifier("claude")
        owner.openAgent(claudeButton)
        views = descendants(owner.stack)
        requireLocalUX(views.compactMap { ($0 as? NSButton)?.title }.contains("Open Terminal"), "terminal_action_label")
        requireLocalUX(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains { $0.contains("Opening Terminal alone does not start Claude Code.") }, "terminal_launch_honest")
        requireLocalUX(!owner.busy && nativeChannel.verificationRequestCount == verificationRequestsBeforeHelp, "claude_no_verification_request")
        owner.openPreferredAgent()
        views = descendants(owner.stack)
        requireLocalUX(views.compactMap { ($0 as? NSTextField)?.stringValue }.contains("Use Claude Code"), "preferred_agent_help")
        requireLocalUX(!owner.busy && nativeChannel.verificationRequestCount == verificationRequestsBeforeHelp, "preferred_agent_no_verification_request")
        print("PASS: Claude Code actions show honest local guidance; unsupported visible sign-in help makes no verification request")
        let feedbackOwner = AccountAccess(fixtureRoot: fixtureRoot, session: fixtureSession,
                                          managedAgents: blockedHelpers, ownerProfile: missingFixtureProfile)
        let feedbackWindow = OwnerApprovalWindowFixture(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 740),
                                                        styleMask: [.titled], backing: .buffered, defer: false)
        feedbackOwner.window = feedbackWindow
        func drainApprovalFeedback(_ checkpoint: String) {
            var drained = false
            DispatchQueue.main.async { drained = true }
            let deadline = Date().addingTimeInterval(5)
            while !drained && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
            requireLocalUX(drained, checkpoint)
        }
        feedbackOwner.busy = true
        feedbackOwner.page("Original setup", "Synthetic approval progress")
        feedbackOwner.progress()
        let originalFeedback = feedbackOwner.ownerSetupContext.snapshot()
        feedbackOwner.ownerApprovalProgress(.requestingApproval, identifier: UUID(), context: originalFeedback)
        // The first event has been queued, but no progress label has been bound.
        feedbackOwner.page("Replacement page", "The original request no longer owns this page")
        feedbackOwner.progress()
        let replacementStatus: NSTextField = feedbackOwner.status
        drainApprovalFeedback("approval_first_event_drained")
        requireLocalUX(replacementStatus.stringValue == "Preparing…" && feedbackWindow.approvalFrontRequests == 0
                       && feedbackOwner.systemApprovalProgress?.id == nil, "approval_first_event_page_replacement_ignored")
        let beforeNewOperation = feedbackOwner.ownerSetupContext.snapshot()
        feedbackOwner.ownerApprovalProgress(.requestingApproval, identifier: UUID(), context: beforeNewOperation)
        feedbackOwner.busy = false
        feedbackOwner.busy = true
        drainApprovalFeedback("approval_new_operation_drained")
        requireLocalUX(replacementStatus.stringValue == "Preparing…" && feedbackWindow.approvalFrontRequests == 0,
                       "approval_same_page_new_operation_ignored")
        let beforeWindowChange = feedbackOwner.ownerSetupContext.snapshot()
        feedbackOwner.ownerApprovalProgress(.requestingApproval, identifier: UUID(), context: beforeWindowChange)
        let replacementWindow = OwnerApprovalWindowFixture(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 740),
                                                           styleMask: [.titled], backing: .buffered, defer: false)
        feedbackOwner.window = replacementWindow
        drainApprovalFeedback("approval_new_window_drained")
        requireLocalUX(replacementStatus.stringValue == "Preparing…" && feedbackWindow.approvalFrontRequests == 0
                       && replacementWindow.approvalFrontRequests == 0, "approval_window_replacement_ignored")
        feedbackOwner.page("Current setup", "Synthetic approval progress")
        feedbackOwner.progress()
        let liveFeedback = feedbackOwner.ownerSetupContext.snapshot(), liveFeedbackID = UUID()
        feedbackOwner.ownerApprovalProgress(.requestingApproval, identifier: liveFeedbackID, context: liveFeedback)
        drainApprovalFeedback("approval_live_begin_drained")
        requireLocalUX(feedbackOwner.status.stringValue == "Find the separate macOS dialog “Authorize Account Access setup” and approve with Touch ID or your Mac login password. If no dialog appears, wait up to two minutes; the request stops without sending account setup data."
                       && replacementWindow.approvalFrontRequests == 1, "approval_live_begin_rendered_once")
        feedbackOwner.ownerApprovalProgress(.approvalAccepted, identifier: liveFeedbackID, context: liveFeedback)
        feedbackOwner.page("A later page", "The accepted event must not change this page")
        feedbackOwner.progress()
        drainApprovalFeedback("approval_stale_accepted_drained")
        requireLocalUX(feedbackOwner.status.stringValue == "Preparing…" && replacementWindow.approvalFrontRequests == 1,
                       "approval_accepted_page_replacement_ignored")
        let finalFeedback = feedbackOwner.ownerSetupContext.snapshot(), finalFeedbackID = UUID()
        feedbackOwner.ownerApprovalProgress(.requestingApproval, identifier: finalFeedbackID, context: finalFeedback)
        feedbackOwner.ownerApprovalProgress(.approvalAccepted, identifier: finalFeedbackID, context: finalFeedback)
        drainApprovalFeedback("approval_live_pair_drained")
        requireLocalUX(feedbackOwner.status.stringValue == "Mac approval accepted. Continuing setup…"
                       && replacementWindow.approvalFrontRequests == 2 && feedbackOwner.systemApprovalProgress?.id == nil,
                       "approval_live_pair_completes_without_extra_front")
        feedbackOwner.busy = false
        print("PASS: approval feedback ignores delayed first/accepted events after page, window or operation changes and fronts only its current setup")
        let failedConnectionOwner = AccountAccess(
            fixtureRoot: fixtureRoot,
            session: fixtureSession,
            managedAgents: ManagedAgentSetup(
                helper: { _ in throw ManagedAgentSetupFailure.setupApprovalPending },
                readToken: { throw ManagedAgentSetupFailure.unavailable }
            ),
            ownerProfile: missingFixtureProfile
        )
        failedConnectionOwner.window = OwnerApprovalWindowFixture(
            contentRect: NSRect(x: 0, y: 0, width: 1040, height: 740),
            styleMask: [.titled], backing: .buffered, defer: false
        )
        failedConnectionOwner.connectSystemAgents()
        let failedConnectionDeadline = Date().addingTimeInterval(5)
        while failedConnectionOwner.busy && Date() < failedConnectionDeadline {
            RunLoop.current.run(until: Date().addingTimeInterval(0.02))
        }
        requireLocalUX(!failedConnectionOwner.busy
                       && descendants(failedConnectionOwner.stack).compactMap { ($0 as? NSButton)?.title }
                           .contains("Reopen and check status"), "connection_failure_reopens_and_checks_status")
        print("PASS: interrupted AI setup points to its actual recovery action without replaying authorization")
        requireLocalUX(fixtureProfileReads == 1 && helperLock.withLock { unexpectedHelperCalls == 0 }, "fixture_dependencies_only")
        checkHarel(owner, nativeChannel)
        checkHarelSms(owner, nativeChannel)
        print("PASS: UI fixtures use only temporary roots, synthetic owner profiles, fake helpers and intercepted URL requests")


    }
}

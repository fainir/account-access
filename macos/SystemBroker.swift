// Installed system-service entrypoint. No elevation, runtime provisioning,
// caller-selected command, key export or owner-approval bypass.
import Foundation
import Security
import Darwin
import OSLog

enum SystemBrokerFailure: String, Error {
    case arguments = "system_broker_invalid_arguments"
    case policy = "system_broker_invalid_policy"
    case socketParents = "system_broker_socket_parents_unsafe"
    case unavailable = "system_broker_unavailable"
}

// launchd starts this service as a background job. On a busy Mac macOS then gives it and its worker almost no
// processor time, so the app, an agent or a phone stopped waiting before an answer came. The installed job file is a
// fixed input of every update. So this process replaces itself once, under the same process ID, as an interactive
// service, and its worker inherits that. If macOS refuses, the service continues as before.
enum BrokerPriority {
    private static let raised = "ACCOUNT_ACCESS_INTERACTIVE_SERVICE"
    private static let interactive: Int32 = 0x400  // POSIX_SPAWN_PROC_TYPE_DAEMON_INTERACTIVE

    static func raise() {
        guard getenv(raised) == nil, let path = Bundle.main.executablePath,
              let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "posix_spawnattr_setprocesstype_np") else { return }
        typealias SetType = @convention(c) (UnsafeMutablePointer<posix_spawnattr_t?>, Int32) -> Int32
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else { return }
        defer { posix_spawnattr_destroy(&attributes) }
        guard unsafeBitCast(symbol, to: SetType.self)(&attributes, interactive) == 0,
              posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETEXEC)) == 0,
              setenv(raised, "1", 1) == 0 else { return }
        posix_spawn(nil, path, nil, &attributes, CommandLine.unsafeArgv, environ)
        unsetenv(raised)  // Only reached when this process was not replaced.
    }
}

enum BrokerSocketParents {
    private static let support = "/Library/Application Support/Account Access"

    static func prepareInstalled() throws {
        guard getuid() == 0, geteuid() == 0, getppid() == 1, getpgrp() == getpid() else {
            throw RootVaultKeyFailure.daemonRequired
        }
        try prepare(in: support)
    }

    // launchd can bind lazily on the first activation call. Supply the fixed
    // parents before MacWorkerPlan checks them, so launchd cannot first create
    // the private control directory with its default 0755 mode.
    static func prepare(in path: String) throws {
        guard try WorkerLaunchPaths.protected(path).path == path else { throw SystemBrokerFailure.socketParents }
        let root = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard root >= 0 else { throw SystemBrokerFailure.socketParents }
        defer { close(root) }
        var rootInfo = stat()
        guard fstat(root, &rootInfo) == 0, rootInfo.st_uid == 0,
              rootInfo.st_mode & 0o7022 == 0 else { throw SystemBrokerFailure.socketParents }

        func exists(_ name: String, mode: mode_t) throws -> Bool {
            let fd = openat(root, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else {
                if errno == ENOENT { return false }
                throw SystemBrokerFailure.socketParents
            }
            defer { close(fd) }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_dev == rootInfo.st_dev,
                  info.st_mode & 0o7777 == mode else { throw SystemBrokerFailure.socketParents }
            try WorkerLaunchPaths.rejectGrantACL(path + "/" + name)
            return true
        }

        let parents: [(String, mode_t)] = [("run", 0o755), ("control", 0o700)]
        let missing = try parents.filter { try !exists($0.0, mode: $0.1) }
        guard !missing.isEmpty else { return }
        // The daemon's 077 umask would create run as 0700. Use the fixed modes
        // at creation, before any application threads, keys or workers start.
        let previous = umask(0o022)
        defer { umask(previous) }
        for (name, mode) in missing {
            guard mkdirat(root, name, mode) == 0 || errno == EEXIST,
                  try exists(name, mode: mode) else { throw SystemBrokerFailure.socketParents }
        }
    }
}

// Startup failures expose only this closed vocabulary. No error descriptions,
// policy paths, account identities, OS-provided strings or key material reach logs.
enum SystemBrokerStartupPhase: Equatable {
    case daemonContext, arguments, settings, brokerDomain, hostCreation, hostStart, ready, stopping
    case host(RootBrokerStartupPhase)
    var name: String {
        switch self {
        case .daemonContext: return "daemon_context"
        case .arguments: return "arguments"
        case .settings: return "settings"
        case .brokerDomain: return "broker_domain"
        case .hostCreation: return "host_creation"
        case .hostStart: return "host_start"
        case .ready: return "ready"
        case .stopping: return "stopping"
        case .host(let value): return value.rawValue
        }
    }
}

struct SystemBrokerStartupDiagnostics {
    struct Projection: Equatable { let phase: String; let reason: String }
    private static let logger = Logger(subsystem: "com.fainir.accountaccess.broker", category: "startup")
    static func project(_ phase: SystemBrokerStartupPhase, error: Error) -> Projection {
        let reason: String
        switch error {
        case let value as RootVaultKeyFailure: reason = value.rawValue
        case let value as SystemBrokerFailure: reason = value.rawValue
        case let value as OwnerPolicyFailure: reason = value.rawValue
        case let value as WorkerLaunchFailure: reason = value.rawValue
        case let value as RootListenerFailure: reason = value.rawValue
        case let value as RootWorkerProcessFailure: reason = value.rawValue
        case let value as RootWorkerChannelFailure: reason = value.rawValue
        case let value as RootStoreInitializationFailure: reason = value.rawValue
        case let value as RootPublicationFailure: reason = value.rawValue
        case let value as RootMessagesFailure: reason = value.rawValue
        case let value as RootVaultRecordFailure: reason = value.stage.rawValue
        case let value as RootKeychainFailure:
            switch value.operation {
            case .load: reason = "system_keychain_load_failed"
            case .enroll: reason = "system_keychain_enroll_failed"
            case .remove: reason = "system_keychain_remove_failed"
            }
        case let value as OwnerGatewayError:
            switch value {
            case .invalidPolicy: reason = "owner_gateway_policy_invalid"
            case .unavailable: reason = "owner_gateway_unavailable"
            case .invalidResponse: reason = "owner_gateway_response_invalid"
            }
        default: reason = "system_broker_unavailable"
        }
        return Projection(phase: phase.name, reason: reason)
    }
    static func record(_ phase: SystemBrokerStartupPhase, error: Error,
                       emit: ((Projection) -> Void)? = nil) {
        let value = project(phase, error: error)
        if let emit { emit(value) }
        else { logger.error("Broker lifecycle failure phase=\(value.phase, privacy: .public) reason=\(value.reason, privacy: .public)") }
    }
}

struct SystemBrokerSettings {
    static let installedPolicy = "/Library/Application Support/Account Access/broker/host.json"
    let workerPolicy: String
    let enrollmentPolicy: String
    let bootstrap: String
    let vault: String
    let owner: OwnerGatewayPeer
    let bootstrapPeer: OwnerGatewayPeer
    let brokerUID: uid_t

    init(path: String) throws { try self.init(path: path, fixture: false) }
    private init(path: String, fixture: Bool) throws {
        let value = try WorkerLaunchPaths.object(path)
        guard Set(value.keys) == ["managed_by", "schema", "worker_launcher", "enrollment_policy", "bootstrap", "vault_id",
            "owner_uid", "publisher_team", "owner_identifier", "owner_hashes", "bootstrap_identifier", "bootstrap_hashes"],
              value["managed_by"] as? String == "account-access-system-host-v1",
              try WorkerLaunchPaths.integer(value["schema"]) == 1,
              let identity = value["vault_id"] as? String, let uuid = UUID(uuidString: identity),
              uuid.uuidString.lowercased() == identity,
              let team = value["publisher_team"] as? String,
              let ownerID = value["owner_identifier"] as? String, let ownerHashes = value["owner_hashes"] as? [String],
              let bootstrapID = value["bootstrap_identifier"] as? String,
              let bootstrapHashes = value["bootstrap_hashes"] as? [String] else { throw SystemBrokerFailure.policy }
        workerPolicy = try WorkerLaunchPaths.lexical(value["worker_launcher"])
        enrollmentPolicy = try WorkerLaunchPaths.lexical(value["enrollment_policy"])
        bootstrap = try WorkerLaunchPaths.lexical(value["bootstrap"])
        vault = identity
        let uid = try WorkerLaunchPaths.integer(value["owner_uid"])
        if fixture {
            #if ACCOUNT_ACCESS_GATEWAY_CHECKS && ACCOUNT_ACCESS_ROOT_KEY_CHECKS
            guard path.hasPrefix("/Library/PrivilegedHelperTools/account-access-worker-qa-"),
                  team == "fixture", ownerHashes.count == 1, bootstrapHashes.count == 1 else { throw SystemBrokerFailure.policy }
            owner = try OwnerGatewayPeer.fixture(uid: uid, codeHash: ownerHashes[0])
            bootstrapPeer = try OwnerGatewayPeer.fixture(uid: 0, codeHash: bootstrapHashes[0])
            #else
            throw SystemBrokerFailure.policy
            #endif
        } else {
            owner = try OwnerGatewayPeer(uid: uid, team: team, identifier: ownerID, codeHashes: ownerHashes)
            bootstrapPeer = try OwnerGatewayPeer(uid: 0, team: team, identifier: bootstrapID, codeHashes: bootstrapHashes)
        }
        if !fixture && path == Self.installedPolicy { try BrokerSocketParents.prepareInstalled() }
        let plan = try MacWorkerEnrollmentPlan(policy: enrollmentPolicy, requireEmptyStage: false)
        let worker = try MacWorkerPlan(policy: workerPolicy)
        brokerUID = worker.uid
        guard plan.vault == vault, plan.base.workerPolicy == worker.workerPolicy,
              uid == worker.agentUID else { throw SystemBrokerFailure.policy }
        _ = try WorkerLaunchPaths.protected(bootstrap)
    }
    #if ACCOUNT_ACCESS_GATEWAY_CHECKS && ACCOUNT_ACCESS_ROOT_KEY_CHECKS
    static func fixture(path: String) throws -> SystemBrokerSettings { try SystemBrokerSettings(path: path, fixture: true) }
    #endif
}

struct SystemBrokerMain {
    static func serve(_ settings: SystemBrokerSettings, fixtureRoot: URL? = nil,
                      checkpoint: @escaping (SystemBrokerStartupPhase) -> Void = { _ in }) throws -> Never {
        checkpoint(.brokerDomain)
        try ensureBrokerDomain(settings.brokerUID)
        checkpoint(.hostCreation)
        let host = try RootBrokerHost(policy: settings.workerPolicy, bootstrap: settings.bootstrap,
            bootstrapPeer: settings.bootstrapPeer, vault: settings.vault, owner: settings.owner,
            enrollmentPolicy: settings.enrollmentPolicy, startup: { checkpoint(.host($0)) })
        checkpoint(.hostStart)
        try host.start()
        checkpoint(.ready)
        #if ACCOUNT_ACCESS_GATEWAY_CHECKS && ACCOUNT_ACCESS_ROOT_KEY_CHECKS
        if let fixtureRoot {
            let ready = fixtureRoot.appendingPathComponent("system-broker-ready.json")
            let missing: Bool
            do { _ = try RootVaultKeyStore().load(settings.vault); missing = false }
            catch RootVaultKeyFailure.missing { missing = true }
            let value: [String: Any] = ["status": "READY", "pid": Int(getpid()), "uid": Int(getuid()),
                "group": Int(getpgrp()), "worker_pid": Int(host.workerPID ?? 0),
                "worker_state": host.state.rawValue, "enrollment_state": host.enrollmentState?.rawValue ?? "absent",
                "setup_policy_registered": OwnerAuthorizationPolicy.trustedDefinition(), "fixture_key_absent": missing]
            try JSONSerialization.data(withJSONObject: value, options: .sortedKeys).write(to: ready, options: .atomic)
        }
        #endif
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        let stop: () -> Void = {
            do { try host.stop(); exit(0) }
            catch { SystemBrokerStartupDiagnostics.record(.stopping, error: error); exit(78) }
        }
        term.setEventHandler(handler: stop); interrupt.setEventHandler(handler: stop)
        term.resume(); interrupt.resume()
        withExtendedLifetime((host, term, interrupt)) { dispatchMain() }
    }
    // A non-login account has no interactive session to recreate its Mach
    // domain after reboot. Policy validation binds this fixed system identity.
    private static func ensureBrokerDomain(_ uid: uid_t) throws {
        func run(_ arguments: [String]) throws -> Int32 {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            process.arguments = arguments
            process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run()
            guard DomainCommandWait.finished(running: { process.isRunning },
                                             clock: { ProcessInfo.processInfo.systemUptime },
                                             pause: { Thread.sleep(forTimeInterval: $0) }) else {
                process.terminate(); throw SystemBrokerFailure.unavailable
            }
            return process.terminationStatus
        }
        guard uid != 0 else { throw SystemBrokerFailure.policy }
        let domain = "user/" + String(uid)
        if try run(["print", domain]) != 0 {
            guard try run(["bootstrap", domain]) == 0 else { throw SystemBrokerFailure.unavailable }
        }
        guard try run(["print", domain]) == 0 else { throw SystemBrokerFailure.unavailable }
    }
    static func main() {
        umask(0o077)
        var phase = SystemBrokerStartupPhase.daemonContext
        do {
            try RootVaultKeyStore.requireDaemon()
            BrokerPriority.raise()
            phase = .arguments
            #if ACCOUNT_ACCESS_GATEWAY_CHECKS && ACCOUNT_ACCESS_ROOT_KEY_CHECKS
            if CommandLine.arguments.count >= 2, CommandLine.arguments[1] == "--fixture-policy" {
                guard [3, 4].contains(CommandLine.arguments.count),
                      CommandLine.arguments[2].hasPrefix("/Library/PrivilegedHelperTools/account-access-worker-qa-"),
                      RootVaultKeyStore.service == "com.fainir.accountaccess.broker.vault-key.qa.v1" else {
                    throw SystemBrokerFailure.arguments
                }
                let path = CommandLine.arguments[2]
                phase = .settings
                let settings = try SystemBrokerSettings.fixture(path: path)
                if CommandLine.arguments.count == 4 {
                    guard CommandLine.arguments[3] == "--cleanup-fixture-policy" else { throw SystemBrokerFailure.arguments }
                    try cleanupFixturePolicy()
                    let missing: Bool
                    do { _ = try RootVaultKeyStore().load(settings.vault); missing = false }
                    catch RootVaultKeyFailure.missing { missing = true }
                    let result: [String: Any] = ["status": "PASSED", "fixture_right_removed": true, "fixture_key_absent": missing]
                    let output = URL(fileURLWithPath: path).deletingLastPathComponent().appendingPathComponent("system-broker-cleanup.json")
                    try JSONSerialization.data(withJSONObject: result).write(to: output, options: .atomic)
                    return
                }
                try serve(settings, fixtureRoot: URL(fileURLWithPath: path).deletingLastPathComponent(), checkpoint: { phase = $0 })
            }
            #endif
            guard CommandLine.arguments.count == 1 else { throw SystemBrokerFailure.arguments }
            phase = .settings
            let settings = try SystemBrokerSettings(path: SystemBrokerSettings.installedPolicy)
            try serve(settings, checkpoint: { phase = $0 })
        } catch {
            SystemBrokerStartupDiagnostics.record(phase, error: error)
            let reason = (error as? RootVaultKeyFailure)?.rawValue ?? (error as? SystemBrokerFailure)?.rawValue
                ?? (error as? OwnerPolicyFailure)?.rawValue ?? "system_broker_unavailable"
            print("{\"status\":\"FAILED\",\"reason\":\"" + reason + "\"}")
            exit(78)
        }
    }
    #if ACCOUNT_ACCESS_GATEWAY_CHECKS && ACCOUNT_ACCESS_ROOT_KEY_CHECKS
    private static func cleanupFixturePolicy() throws {
        guard OwnerSetupAuthorization.right == "com.fainir.accountaccess.owner-enrollment.qa" else { throw OwnerPolicyFailure.changed }
        var value: CFDictionary?
        let status = AuthorizationRightGet(OwnerSetupAuthorization.right, &value)
        if status == errAuthorizationDenied, value == nil { return }
        guard OwnerAuthorizationPolicy.trustedDefinition() else { throw OwnerPolicyFailure.changed }
        var reference: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess, let reference else { throw OwnerPolicyFailure.unavailable }
        defer { AuthorizationFree(reference, [.destroyRights]) }
        guard AuthorizationRightRemove(reference, OwnerSetupAuthorization.right) == errAuthorizationSuccess else { throw OwnerPolicyFailure.unavailable }
        value = nil
        guard AuthorizationRightGet(OwnerSetupAuthorization.right, &value) == errAuthorizationDenied,
              value == nil else { throw OwnerPolicyFailure.unavailable }
    }
    #endif
}

#if ACCOUNT_ACCESS_SYSTEM_BROKER_MAIN
@main struct AccountAccessSystemBroker { static func main() { SystemBrokerMain.main() } }
#endif

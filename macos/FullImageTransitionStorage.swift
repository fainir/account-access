// Mixed typed file/tree transition adapter; no installed route or entrypoint.
// Fixed native callers must qualify attachment and real service barriers.
import Foundation
import CryptoKit
import Darwin

// Journal-selected strings never resolve to destinations. The native adapter
// resolves this enum through fixed support/policy/head roots only.
enum FullImageFileUnit: String, Codable, CaseIterable {
    case wheel, packageIdentity, runtimeImage, requirements, componentIdentity, caReceipt
    case pythonPip, pythonPip3, pythonPip312, runtimePip, runtimePip3, runtimePip312
    case runtimePreparation, repairIdentityRemoval, caReplacement
    case hostPolicy, ownerPolicy, installRecord, head
    case directPublicFile
    var path: String {
        switch self {
        case .wheel: return "wheels/account_access-0.8.0-py3-none-any.whl"
        case .packageIdentity: return "package-identity.json"
        case .runtimeImage: return "runtime-image.json"
        case .requirements: return "package-requirements.txt"
        case .componentIdentity: return "component-identity.json"
        case .caReceipt: return "runtime-ca-refresh.json"
        case .pythonPip: return "python/bin/pip"
        case .pythonPip3: return "python/bin/pip3"
        case .pythonPip312: return "python/bin/pip3.12"
        case .runtimePip: return "runtime/bin/pip"
        case .runtimePip3: return "runtime/bin/pip3"
        case .runtimePip312: return "runtime/bin/pip3.12"
        case .runtimePreparation: return "runtime-preparation.json"
        case .repairIdentityRemoval: return "broker-repair-identity.json"
        case .caReplacement: return "runtime-ca-refresh.json"
        case .hostPolicy: return "broker/host.json"
        case .ownerPolicy: return "owner.json"
        case .installRecord: return "broker/install.json"
        case .head: return "head.json"
        case .directPublicFile: return "direct-public-file"
        }
    }
    var target: ComponentOperation.Target {
        switch self {
        case .hostPolicy: return .hostPolicy
        case .ownerPolicy: return .ownerPolicy
        case .installRecord: return .installRecord
        case .head: return .head
        default: return .image
        }
    }
    var publicUnit: FullImagePlanFileUnit? { FullImagePlanFileUnit(rawValue: rawValue) }
    init(publicUnit: FullImagePlanFileUnit) { self = Self(rawValue: publicUnit.rawValue)! }
    var mode: UInt16 { publicUnit?.mode ?? (self == .installRecord ? 0o600 : 0o644) }
}

struct FullImageFileOperation: Codable, Equatable {
    static let directRuntimePlanSHA256 = "7949dee76094337190bd9efa31b7e09fc478bf62a3bbdfd44824cc9ba3f3d58b"
    static let jitRuntimePlanSHA256 = "e6498358b62136b0b608e83f500566e545df0f48e6b4e9c12994254b46afad67"
    static let ownerConnectionPlanSHA256 = "233c1ef31180ef7b5b738820dd8d034eea2b9202d8b749eaa752e694d9e156cc"
    static let betterloopPlanSHA256 = "3c8ce477abff55e5ace62d19a99ee28672e53ae25af6733a1b615f0de6015218"
    static let lemonSqueezyPlanSHA256 = "01d9a9a601875f45f7be80c94004f6c41b3fbe4fb44ba62af46fb3c758b916ac"
    static let workerStartupPlanSHA256 = "5243ef5b66ce6f96f7acac06a6c20d0365ec1281c39157438ad873c77568222c"
    static let automaticSetupPlanSHA256 = "f8cdd9ac1cb10d1eec0eaa89ded8ba295a82c946d4dd706c28c30234704db676"
    static let loginNavigationPlanSHA256 = "314c85866b85c46e84bec4a1b861ac001d557f775da21061a4bb02e58a644f9f"
    static let harelEmailPlanSHA256 = "473c73a28ac13345bc626eee0ae30d82a7a984a6e4566a0c332c06b62a8aecaf"
    static let opentelemetrySecurityPlanSHA256 = "6dd9129728fd6f51387b307baba3939a8a80de6fc88f9e1a706f3459543a422d"
    static let brokerStartupSecurityPlanSHA256 = "10b5e1b1790875966cf6c5bed84bf9830dd279f5aebe4d50568c263d75c1210b"
    static let harelSmsSecurityPlanSHA256 = "5558850af039b0a1b190e396e6a0df4f06ea87178e242224264bdc4527bedcef"
    static let agentSignInPlanSHA256 = "bc2b70c8ee5cd555272688b3255f1c78e59033d20e695aee7cdfd6947e7b9433"
    static let savedSignInPlanSHA256 = "737c6b30e158e448875dc5d1b73f881f4085a65b908d64f9a2728f63fd5d23d7"
    static let smsRecoveryPlanSHA256 = "660dd4ea9312c8b306962fa419245937a07558f2a72ad9baf8346eb9270f3c8f"
    static let verificationSetupPlanSHA256 = "6f3d049ca06dc857b67dcd80b6b2bc48857a550506704472567f5274e6d12d12"
    static let websiteSignInPlanSHA256 = "793fe96be89631ce993ddbd42ff682ba5520d5822673a2409d4d02fa9f8c9c8a"
    static let websiteImportPlanSHA256 = "14717d4150d1fe7f1012fbd0903ec8c198bba32ea67bb2f27efb196394e75337"
    static let serviceUpdatePlanSHA256 = "1fab36d3291fd30e33a92c0ace10c7f578f2eee022ef170a6f2271df0d380ab2"
    static let serviceResponsePlanSHA256 = "c2ecaf1335e885807a6d8e973b84f68f69613d54d1223525adba65b140d31d10"
    static let secondStepPlanSHA256 = "05a411c7ca7f83b357d4c7b27180424ad1590a9efe66cdd72a5960d0fab14d53"
    static let ownerCheckPlanSHA256 = "7bc571a3f214956e6531998abdc7834687fd17a150da2f2d435d35c6d94dc229"
    static let authenticatorPlanSHA256 = "b50a39b9ab37cf5f86de2d6d2bba5c441643a004df7619f2779106ace584735e"
    let schema: Int
    let unit: FullImageFileUnit
    let planSHA256: String
    let index: Int
    let before: ComponentObject?
    let after: ComponentObject?
    var directPath: String? = nil
    var directMode: UInt16? = nil
    var slot: String { String(format: "slot-%02d", index) }
    var path: String { unit == .directPublicFile ? (directPath ?? "") : unit.path }
    var mode: UInt16 { unit == .directPublicFile ? (directMode ?? 0) : unit.mode }
    func validate(ownerDevice: Int32) throws {
        let directPlan = [Self.directRuntimePlanSHA256, Self.jitRuntimePlanSHA256,
                          Self.ownerConnectionPlanSHA256, Self.betterloopPlanSHA256,
                          Self.lemonSqueezyPlanSHA256, Self.workerStartupPlanSHA256,
                          Self.automaticSetupPlanSHA256, Self.loginNavigationPlanSHA256,
                          Self.harelEmailPlanSHA256, Self.opentelemetrySecurityPlanSHA256,
                          Self.brokerStartupSecurityPlanSHA256, Self.harelSmsSecurityPlanSHA256,
                          Self.agentSignInPlanSHA256, Self.savedSignInPlanSHA256,
                          Self.smsRecoveryPlanSHA256, Self.verificationSetupPlanSHA256,
                          Self.websiteSignInPlanSHA256, Self.websiteImportPlanSHA256,
                          Self.serviceUpdatePlanSHA256, Self.serviceResponsePlanSHA256,
                          Self.secondStepPlanSHA256, Self.ownerCheckPlanSHA256, Self.authenticatorPlanSHA256].contains(planSHA256)
        guard schema == 1, FullImageJSON.hex(planSHA256), (0..<(directPlan ? 256 : 64)).contains(index),
              before != nil || after != nil, before != after else { throw FullImageFailure.journal }
        if unit == .directPublicFile {
            guard directPlan, let directPath, let directMode,
                  (directMode == 0o644 || directMode == 0o755),
                  let parts = try? InstallerPayloadManifest.components(directPath), !parts.isEmpty,
                  !directPath.hasPrefix("/"), !directPath.contains("\\"),
                  ["owner.app", "python", "runtime", "browsers", "wheels", "bin"].contains(parts[0]),
                  [before, after].compactMap({ $0 }).allSatisfy({ $0.mode == directMode }) else { throw FullImageFailure.journal }
        } else {
            let directPolicy = directPlan && [FullImageFileUnit.hostPolicy, .ownerPolicy, .installRecord, .head].contains(unit)
            guard (0..<(directPolicy ? 256 : 64)).contains(index), directPath == nil, directMode == nil else {
                throw FullImageFailure.journal
            }
        }
        if let publicUnit = unit.publicUnit {
            guard (before != nil) == publicUnit.beforePresent,
                  (after != nil) == publicUnit.afterPresent else { throw FullImageFailure.journal }
        } else if unit == .directPublicFile {
            guard before != nil || after != nil else { throw FullImageFailure.journal }
        } else {
            guard after != nil, (before == nil) == (unit == .head) else { throw FullImageFailure.journal }
        }
        for object in [before, after].compactMap({ $0 }) {
            guard object.device == ownerDevice, object.inode > 0, object.mode == mode,
                  object.bytes >= 0, object.bytes <= (unit == .directPublicFile
                    ? InstallerPayloadManifest.maximumFile : Int64(ComponentFiles.maximumFile)),
                  FullImageJSON.hex(object.sha256) else { throw FullImageFailure.journal }
        }
        if let before, let after { guard before.inode != after.inode else { throw FullImageFailure.journal } }
    }
    // ComponentTransition uses these as opaque routing tokens only. Actual
    // equality and authority always use the typed record above, including nil.
    var token: ComponentOperation {
        let absent = ComponentObject(device: 0, inode: 0, mode: 0, bytes: 0, sha256: String(repeating: "0", count: 64))
        return ComponentOperation(target: unit.target, path: path, slot: slot, before: before, after: after ?? absent)
    }
}

final class FullImageFileStorage {
    let operation: FullImageFileOperation
    private let retained: Int32, owner: uid_t
    private let resolve: (FullImageFileUnit) throws -> (Int32, String)
    private let resolveDirect: ((String) throws -> (Int32, String))?
    private let verifyAttachments: () throws -> Void
    private let requireQuiescent: () throws -> Void
    private let observationDevice: Int32?
    private let currentDevice: Int32
    private let completedProjection: (() throws -> ComponentObject?)?
    init(operation: FullImageFileOperation, retained: Int32, owner: uid_t,
         resolve: @escaping (FullImageFileUnit) throws -> (Int32, String),
         resolveDirect: ((String) throws -> (Int32, String))? = nil,
         verifyAttachments: @escaping () throws -> Void, requireQuiescent: @escaping () throws -> Void,
         observationDevice: Int32? = nil, completedProjection: (() throws -> ComponentObject?)? = nil) throws {
        let parent = try InstallerPayloadIO.check(retained, owner: owner, directory: true)
        guard parent.st_mode & 0o7777 == 0o700 else { throw FullImageFailure.object }
        try PublicTreeIO.noACL(retained)
        guard observationDevice == nil || observationDevice! >= 0 else { throw FullImageFailure.object }
        try operation.validate(ownerDevice: observationDevice ?? parent.st_dev)
        self.operation = operation; self.retained = retained; self.owner = owner
        self.resolve = resolve; self.resolveDirect = resolveDirect
        self.verifyAttachments = verifyAttachments; self.requireQuiescent = requireQuiescent
        self.observationDevice = observationDevice; currentDevice = parent.st_dev
        self.completedProjection = completedProjection
    }
    func matches(_ observed: ComponentObject?, _ recorded: ComponentObject?) -> Bool {
        guard let observed, let recorded else { return observed == nil && recorded == nil }
        guard let observationDevice else { return observed == recorded }
        return recorded.device == observationDevice && observed.device == currentDevice
            && observed == ComponentObject(device: currentDevice, inode: recorded.inode,
                mode: recorded.mode, bytes: recorded.bytes, sha256: recorded.sha256)
    }
    func state() throws -> ComponentOperationState {
        try verifyAttachments()
        if let completedProjection {
            let current = try completedProjection()
            let saved = try ComponentFiles.observe(retained, operation.slot, owner: owner)
            try verifyAttachments()
            return matches(current, operation.after) && matches(saved, operation.before) ? .applied : .conflict
        }
        let (parent, name) = try destination()
        defer { Darwin.close(parent) }
        try ComponentFiles.name(name)
        let current = try ComponentFiles.observe(parent, name, owner: owner)
        let saved = try ComponentFiles.observe(retained, operation.slot, owner: owner)
        try verifyAttachments()
        if matches(current, operation.before), matches(saved, operation.after) { return .staged }
        if matches(current, operation.after), matches(saved, operation.before) { return .applied }
        return .conflict
    }
    func originalObservation() throws -> (Data, ComponentObject) {
        guard let before = operation.before else { throw FullImageFailure.journal }
        let current = try state()
        guard current != .conflict else { throw FullImageFailure.object }
        let read: (Data, ComponentObject)
        if current == .staged {
            let (parent, name) = try destination(); defer { Darwin.close(parent) }
            read = try ComponentFiles.read(parent, name, owner: owner, mode: mode_t(operation.mode))
        } else {
            read = try ComponentFiles.read(retained, operation.slot, owner: owner, mode: mode_t(operation.unit.mode))
        }
        guard matches(read.1, before), try state() == current else { throw FullImageFailure.object }
        return read
    }
    func apply() throws { try exchange(forward: true) }
    func reverse() throws { try exchange(forward: false) }
    private func exchange(forward: Bool) throws {
        guard observationDevice == nil, completedProjection == nil else { throw FullImageFailure.journal }
        try requireQuiescent(); try verifyAttachments()
        guard try state() == (forward ? .staged : .applied) else { throw FullImageFailure.object }
        let (parent, name) = try destination()
        defer { Darwin.close(parent) }
        let source = forward ? operation.after : operation.before
        let destination = forward ? operation.before : operation.after
        if source == nil {
            // Removal is an exclusive move into our absent retained slot.
            try ComponentFiles.rename(parent, name, retained, operation.slot, swap: false)
        } else {
            try ComponentFiles.rename(retained, operation.slot, parent, name, swap: destination != nil)
        }
        try verifyAttachments(); try requireQuiescent()
        guard try state() == (forward ? .applied : .staged) else { throw FullImageFailure.object }
    }
    private func destination() throws -> (Int32, String) {
        if operation.unit == .directPublicFile {
            guard let path = operation.directPath, let resolveDirect else { throw FullImageFailure.journal }
            return try resolveDirect(path)
        }
        return try resolve(operation.unit)
    }
}

enum FullImageTreeToken {
    static func operation(_ record: PublicTreeOperation) throws -> ComponentOperation {
        guard record.schema == 2, let unit = PublicTreeUnit(rawValue: record.unit),
              (record.before != nil) == unit.beforePresent, (record.after != nil) == unit.afterPresent,
              [record.planSHA256, record.beforeManifestSHA256, record.afterManifestSHA256].allSatisfy({ FullImageJSON.hex($0) }) else { throw FullImageFailure.journal }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let raw = try encoder.encode(record)
        // All tree tokens (including replacements) identify the immutable
        // typed record. Zero fields are opaque routing bytes, never an absent
        // inode, tree pin, path observation or filesystem authority.
        let identity = ComponentObject(device: 0, inode: 0, mode: 0, bytes: Int64(raw.count), sha256: FullImageJSON.hash(raw))
        return ComponentOperation(target: .image, path: unit.path, slot: "tree-" + unit.rawValue, before: nil, after: identity)
    }
}

// One global transition ordering spans all files and trees. Per-tree journals
// remain enforced by PublicTreeStorage, including interruption after swap.
final class FullImageMixedStorage: ComponentTransitionStorage {
    enum Unit {
        case file(FullImageFileStorage)
        case tree(PublicTreeStorage)
        func token() throws -> ComponentOperation {
            switch self {
            case .file(let storage): return storage.operation.token
            case .tree(let storage): return try FullImageTreeToken.operation(storage.operation)
            }
        }
    }
    let operations: [ComponentOperation]
    private let units: [Unit]
    private let event: (String, Int) throws -> Void
    private let oldView: ([ComponentOperationState]) throws -> Void
    private let recoverableView: ([ComponentOperationState]) throws -> Void
    private let newView: ([ComponentOperationState]) throws -> Void
    init(units: [Unit], writeEvent: @escaping (String, Int) throws -> Void,
         verifyOld: @escaping ([ComponentOperationState]) throws -> Void,
         verifyRecoverable: @escaping ([ComponentOperationState]) throws -> Void,
         verifyNew: @escaping ([ComponentOperationState]) throws -> Void) throws {
        let tokens = try units.map { try $0.token() }
        let plans = units.map { unit -> String in
            switch unit { case .file(let storage): return storage.operation.planSHA256; case .tree(let storage): return storage.operation.planSHA256 }
        }
        let directPlan = FullImageFileOperation.directRuntimePlanSHA256
        let operationLimit = plans.first == directPlan ? 256 : 64
        guard !tokens.isEmpty, tokens.count <= operationLimit, Set(plans).count == 1, Set(tokens.map(\.path)).count == tokens.count,
              Set(tokens.map(\.slot)).count == tokens.count,
              tokens.filter({ $0.target == .head }).count == 1, tokens.last?.target == .head else { throw FullImageFailure.journal }
        self.units = units; operations = tokens; event = writeEvent
        oldView = verifyOld; recoverableView = verifyRecoverable; newView = verifyNew
    }
    private func unit(_ token: ComponentOperation) throws -> Unit {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(token)
        guard let index = try operations.indices.first(where: { try encoder.encode(operations[$0]) == bytes }) else {
            throw FullImageFailure.journal
        }
        return units[index]
    }
    func state(_ operation: ComponentOperation) throws -> ComponentOperationState {
        switch try unit(operation) {
        case .file(let storage): return try storage.state()
        case .tree(let storage): return try storage.state() == .staged ? .staged : .applied
        }
    }
    func apply(_ operation: ComponentOperation) throws {
        switch try unit(operation) { case .file(let storage): try storage.apply(); case .tree(let storage): try storage.apply() }
    }
    func reverse(_ operation: ComponentOperation) throws {
        switch try unit(operation) { case .file(let storage): try storage.reverse(); case .tree(let storage): try storage.reverse() }
    }
    func writeEvent(_ value: String, operation: Int) throws {
        guard ["apply_intent", "applied", "rollback_intent", "rolled_back", "rollback_conflict", "old_image_restored", "new_image_verified_gui_unverified"].contains(value),
              operation == -1 || operations.indices.contains(operation) else { throw FullImageFailure.journal }
        try event(value, operation)
    }
    func verifyOldView() throws {
        let states = try operations.map { try state($0) }
        guard !states.contains(.conflict), states.allSatisfy({ $0 == .staged }) else { throw FullImageFailure.object }
        try oldView(states)
    }
    func verifyRecoverableView() throws {
        let states = try operations.map { try state($0) }
        guard !states.contains(.conflict) else { throw FullImageFailure.object }
        try recoverableView(states)
    }
    func verifyNewView() throws {
        // Head remains staged until ComponentTransition publishes it last.
        let states = try operations.map { try state($0) }
        guard !states.contains(.conflict), operations.indices.filter({ operations[$0].target != .head })
            .allSatisfy({ states[$0] == .applied }) else { throw FullImageFailure.object }
        try newView(states)
    }
    func serviceDidQuiesce() throws {
        for unit in units {
            if case .tree(let storage) = unit { try storage.enableQuiescedFastState() }
        }
    }
}


// One exact migration from the installed build-110 public image to the
// source-current build-120 runtime image. It grants no path authority beyond the
// manifest delta and is kept separate from the general update contracts.
import Foundation

struct DirectRuntimeUpgradeSource: PublicImageTransitionSource {
    // Public-plan failures carry only a source line for fixture diagnosis.
    // Installer entrypoints continue to return their fixed refusal response.
    struct Refused: Error { let line: UInt }
    static let managedBy = "account-access-exact-installed-runtime-delta-v1"
    static let planSHA256 = FullImageFileOperation.directRuntimePlanSHA256
    static let beforeSHA256 = "568c79ca3b45ffc357bc5af2b420d481e729630b0120dc6d0058c1a396ad21b1"
    static let afterSHA256 = "6ab5f90fa72dfed84c295d5df4741d3cb9aaf6a0fa89ed155b4cb76400570874"
    static let sourceCommit = "beda6324d836458a35045ee0d2acd579238d6929"
    static let originalReceipt = "5618053e6f8ed0a8720a9d2f7dde317425cecda6a970abd90c499fbfe27b43a8"

    struct Pins {
        let planSHA256: String
        let beforeSHA256: String
        let afterSHA256: String
        let targetSourceCommit: String
    }
    struct Release {
        let pins: Pins
        let namespace: PublicImageNamespace
        func matches(_ other: Pins) -> Bool {
            pins.planSHA256 == other.planSHA256 && pins.beforeSHA256 == other.beforeSHA256
                && pins.afterSHA256 == other.afterSHA256 && pins.targetSourceCommit == other.targetSourceCommit
        }
    }
    // Each release remains a complete compiled tuple. A package cannot mix a
    // predecessor, source, manifest or namespace from different releases.
    static let releases: [Release] = [
        .init(pins: .init(planSHA256: planSHA256, beforeSHA256: beforeSHA256,
                         afterSHA256: afterSHA256, targetSourceCommit: sourceCommit), namespace: .directRuntimeRecovery),
        .init(pins: .init(planSHA256: FullImageFileOperation.jitRuntimePlanSHA256,
                         beforeSHA256: afterSHA256,
                         afterSHA256: "0eb9a5bfab615f23f9d3d6e98f7895f7bf46e6196ef8a1e5e07115906f4d443c",
                         targetSourceCommit: "08d8f444c65a3a3e26aa94f7ecec5e3372582973"), namespace: .runtimeJITRepair),
        .init(pins: .init(planSHA256: FullImageFileOperation.ownerConnectionPlanSHA256,
                         beforeSHA256: "0eb9a5bfab615f23f9d3d6e98f7895f7bf46e6196ef8a1e5e07115906f4d443c",
                         afterSHA256: "b6537a7617db5a53540adca82023fdbf50ef45e9ca9e9dd1ae46dd682639832d",
                         targetSourceCommit: "26b30499a2da40d66e239563a03289f8066c694e"), namespace: .ownerConnectionRepair),
        .init(pins: .init(planSHA256: FullImageFileOperation.betterloopPlanSHA256,
                         beforeSHA256: "b6537a7617db5a53540adca82023fdbf50ef45e9ca9e9dd1ae46dd682639832d",
                         afterSHA256: "5f3390496afaa436c64e3629cc125cbb4017e9deec8f70e4f5eb06c16e790930",
                         targetSourceCommit: "d16c4263cf4b1e9f4dda2bd9bf9ca7e429f75265"), namespace: .betterloopConnection),
        .init(pins: .init(planSHA256: FullImageFileOperation.lemonSqueezyPlanSHA256,
                         beforeSHA256: "5f3390496afaa436c64e3629cc125cbb4017e9deec8f70e4f5eb06c16e790930",
                         afterSHA256: "37cadaf59502657983f6cdb4a3bec0a755eb5e0dd041b625151ee51608ab2d8f",
                         targetSourceCommit: "276207e2b6f098db0ce860cf6c664d2f6657f4ce"), namespace: .lemonSqueezyConnection),
        .init(pins: .init(planSHA256: FullImageFileOperation.workerStartupPlanSHA256,
                         beforeSHA256: "37cadaf59502657983f6cdb4a3bec0a755eb5e0dd041b625151ee51608ab2d8f",
                         afterSHA256: "8abffd8078832752aa13c59e58834b0a9b669656758dab47d4418ae663c41bcd",
                         targetSourceCommit: "e0d65ce1803295d96dde96e465bd7e3ace18f32d"), namespace: .workerStartupRecovery),
        .init(pins: .init(planSHA256: FullImageFileOperation.automaticSetupPlanSHA256,
                         beforeSHA256: "8abffd8078832752aa13c59e58834b0a9b669656758dab47d4418ae663c41bcd",
                         afterSHA256: "0e1c1f3a2b05f3eb5f9acd32b7a55bea28d775411519d41be0401b43d852d20f",
                         targetSourceCommit: "2ca9de38c09420fbe8643cd07cac77e1d30bbae0"), namespace: .automaticSetup),
        .init(pins: .init(planSHA256: FullImageFileOperation.loginNavigationPlanSHA256,
                         beforeSHA256: "0e1c1f3a2b05f3eb5f9acd32b7a55bea28d775411519d41be0401b43d852d20f",
                         afterSHA256: "82b953e0698ee73468c2cff8aa546c5b94368fbf1fe24036e2623d039fee2f06",
                         targetSourceCommit: "15ef230b90bf89e5ab3179fa8ffa5a3e5240bdda"), namespace: .loginNavigation),
        .init(pins: .init(planSHA256: FullImageFileOperation.harelEmailPlanSHA256,
                         beforeSHA256: "82b953e0698ee73468c2cff8aa546c5b94368fbf1fe24036e2623d039fee2f06",
                         afterSHA256: "7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba",
                         targetSourceCommit: "605a0495345742194a8e82397da25ac9b6bc3e37"), namespace: .harelEmail),
        .init(pins: .init(planSHA256: FullImageFileOperation.opentelemetrySecurityPlanSHA256,
                         beforeSHA256: "7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba",
                         afterSHA256: "eed1dc4089428fae0e9e4323fb12676d49681293ae7ca8d84bad324b53311129",
                         targetSourceCommit: "8aba52dcd91e7b1fcdcebfe128a47c3e42a84167"), namespace: .opentelemetrySecurity),
        .init(pins: .init(planSHA256: FullImageFileOperation.brokerStartupSecurityPlanSHA256,
                         beforeSHA256: "7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba",
                         afterSHA256: "0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                         targetSourceCommit: "dbe99a29fb8e087c6e2265b053872806fe60bcd2"), namespace: .brokerStartupSecurity),
        .init(pins: .init(planSHA256: FullImageFileOperation.harelSmsSecurityPlanSHA256,
                         beforeSHA256: "0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                         afterSHA256: "bcb4a03861f7c9ec0f8f9ca457e1c04bf0b9a65833e532234d9ef54df1d4a84a",
                         targetSourceCommit: "38888a0b855b440b156f1421597ab78e22c3d819"), namespace: .harelSmsSecurity),
        .init(pins: .init(planSHA256: FullImageFileOperation.agentSignInPlanSHA256,
                         beforeSHA256: "0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                         afterSHA256: "f8bfd0bbfb9f69a00db2ef766234646f26efb244dfb3cba47ef5f13884e8ea08",
                         targetSourceCommit: "dce945c3acbef05dd2fbb33df15d3fc294103f3e"), namespace: .agentSignIn),
        .init(pins: .init(planSHA256: FullImageFileOperation.savedSignInPlanSHA256,
                         beforeSHA256: "0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                         afterSHA256: "6e74a0903cf16b7fdcf8ef7b816358e398c5414a08469424315bac6b1a740cb5",
                         targetSourceCommit: "ce90f3203c6fd3329480493e42ffd3c5651da998"), namespace: .savedSignIn),
        .init(pins: .init(planSHA256: FullImageFileOperation.smsRecoveryPlanSHA256,
                         beforeSHA256: "6e74a0903cf16b7fdcf8ef7b816358e398c5414a08469424315bac6b1a740cb5",
                         afterSHA256: "d21c66a12f8a0789a65f6c0091fb7ffd6eabbd2c0ee8ee9a40cf04b1a18e6b64",
                         targetSourceCommit: "7d7e3536599708bc025753e5e7a3ac06c1461825"), namespace: .smsRecovery),
        .init(pins: .init(planSHA256: FullImageFileOperation.verificationSetupPlanSHA256,
                         beforeSHA256: "d21c66a12f8a0789a65f6c0091fb7ffd6eabbd2c0ee8ee9a40cf04b1a18e6b64",
                         afterSHA256: "8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194",
                         targetSourceCommit: "ddc6b21392bc4ce9bb1e86eb75a06d4459df4c8a"), namespace: .verificationSetup),
        .init(pins: .init(planSHA256: FullImageFileOperation.websiteSignInPlanSHA256,
                         beforeSHA256: "8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194",
                         afterSHA256: "b517f4d10cf1eb9ada95134571487395fddc90d49c62b403fb15d1f05bdd6527",
                         targetSourceCommit: "1fa551fef70f711fb04c11e344705f0cbf1fcca3"), namespace: .websiteSignIn),
        .init(pins: .init(planSHA256: FullImageFileOperation.websiteImportPlanSHA256,
                         beforeSHA256: "b517f4d10cf1eb9ada95134571487395fddc90d49c62b403fb15d1f05bdd6527",
                         afterSHA256: "50e34c5feb6a9c52342b7405cb459ee7e1e397f4ad3f00df4457fa02710a5cdf",
                         targetSourceCommit: "209003165de427f7b184517b12623280fb0b4aaa"), namespace: .websiteImport),
        .init(pins: .init(planSHA256: FullImageFileOperation.serviceUpdatePlanSHA256,
                         beforeSHA256: "50e34c5feb6a9c52342b7405cb459ee7e1e397f4ad3f00df4457fa02710a5cdf",
                         afterSHA256: "ef3b212f75709b74622fa9c69002063574bc4666c0c207a40a16fe6212442288",
                         targetSourceCommit: "2593bc7d955cc67bad82e2b514f3cf74c3b002b5"), namespace: .serviceUpdate),
        .init(pins: .init(planSHA256: FullImageFileOperation.serviceResponsePlanSHA256,
                         beforeSHA256: "ef3b212f75709b74622fa9c69002063574bc4666c0c207a40a16fe6212442288",
                         afterSHA256: "f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2",
                         targetSourceCommit: "7a5188f754c5674ea901f490d3f787f42c57ec2f"), namespace: .serviceResponse),
        .init(pins: .init(planSHA256: FullImageFileOperation.secondStepPlanSHA256,
                         beforeSHA256: "f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2",
                         afterSHA256: "ae500a9c0cd1a43cec516678d833a47609554a3ec9e0ace133a613cc662ab3b8",
                         targetSourceCommit: "0e4674530ba4672df2f784e873be15e55cfebd28"), namespace: .secondStep),
        .init(pins: .init(planSHA256: FullImageFileOperation.ownerCheckPlanSHA256,
                         beforeSHA256: "ae500a9c0cd1a43cec516678d833a47609554a3ec9e0ace133a613cc662ab3b8",
                         afterSHA256: "48318d1b41586fb619f43a11c4b984db259e4c7a5f5c102fd80d5ddbb8b13927",
                         targetSourceCommit: "07522a821a787478156a1560b93ec41112872cfb"), namespace: .ownerCheck),
        .init(pins: .init(planSHA256: FullImageFileOperation.authenticatorPlanSHA256,
                         beforeSHA256: "48318d1b41586fb619f43a11c4b984db259e4c7a5f5c102fd80d5ddbb8b13927",
                         afterSHA256: "17ad7d71905b4a1d54ece3e5d392bea0d09894b971721eb78a1800ca2d4a020d",
                         targetSourceCommit: "35220ad9f96e7b17c8b098b6056d623e0e0c26e6"), namespace: .authenticator)
    ]
    static func release(_ pins: Pins) throws -> Release {
        guard let value = releases.first(where: { $0.matches(pins) }) else { throw Refused(line: #line) }
        return value
    }
    let pins: Pins
    var planSHA256: String { pins.planSHA256 }
    var targetSourceCommit: String { pins.targetSourceCommit }
    var directRuntimeDelta: Bool { true }
    let before: InstallerPayloadManifest
    let after: InstallerPayloadManifest
    let oldPeers: [String: ComponentPeerSignature]
    let newPeers: [String: ComponentPeerSignature]
    let units: [FullImageSource.Unit]
    let changed: [String]

    private static let support = InstallerPayloadManifest.support
    private static let application = InstallerPayloadManifest.application
    private static let site = "runtime/lib/python3.12/site-packages/"
    private static let package = site + "account_access"
    private static let fixed: [(String, FullImagePlanFileUnit)] = [
        ("package-identity.json", .packageIdentity), ("package-requirements.txt", .requirements),
        ("runtime-image.json", .runtimeImage), ("runtime-preparation.json", .runtimePreparation),
        ("runtime-ca-refresh.json", .caReplacement), ("broker-repair-identity.json", .repairIdentityRemoval)
    ]
    private static let directRoots: Set<String> = ["owner.app", "python", "runtime", "browsers", "wheels", "bin"]
    private static let privateNames: Set<String> = ["broker", "home", "vault", "run", "control", "owner.json", "install-verification.json"]

    private static func below(_ path: String, _ prefix: String) -> Bool { path == prefix || path.hasPrefix(prefix + "/") }
    private static func node(_ value: InstallerPayloadNode?) -> Any {
        guard let value else { return NSNull() }
        switch value.kind {
        case "file": return ["kind": value.kind, "mode": value.mode!, "size": value.size!, "sha256": value.sha256!] as [String: Any]
        case "directory": return ["kind": value.kind, "mode": value.mode!] as [String: Any]
        default: return ["kind": value.kind, "target": value.target!] as [String: Any]
        }
    }
    private static func rows(_ tree: InstallerPayloadTree, prefix: String) -> [String: Any] {
        tree.nodes.filter { below($0.key, prefix) }.mapValues { node($0) }
    }
    private static func identity(_ raw: Data, tree: InstallerPayloadTree) throws -> [String: ComponentPeerSignature] {
        let value = try FullImageJSON.object(raw, maximum: 8192)
        guard tree.nodes["package-identity.json"]?.sha256 == FullImageJSON.hash(raw),
              tree.nodes["package-identity.json"]?.size == Int64(raw.count),
              Set(value.keys) == ["schema", "managed_by", "signatures"],
              try InstallerPayloadManifest.integer(value["schema"], maximum: 1) == 1,
              value["managed_by"] as? String == "account-access-package-identity-v1",
              let peers = value["signatures"] as? [String: [String: Any]],
              Set(peers.keys) == ["owner", "broker", "bootstrap"] else { throw Refused(line: #line) }
        var result: [String: ComponentPeerSignature] = [:]
        for (kind, peer) in peers {
            let identifier = "com.fainir.accountaccess" + (kind == "owner" ? "" : "." + kind)
            guard Set(peer.keys) == ["team", "identifier", "hashes"], peer["team"] as? String == "WBULD6N4NQ",
                  peer["identifier"] as? String == identifier, let hashes = peer["hashes"] as? [String],
                  (1...2).contains(hashes.count), hashes == Array(Set(hashes)).sorted(),
                  hashes.allSatisfy({ FullImageJSON.hex($0, count: 40) }) else { throw Refused(line: #line) }
            result[kind] = .init(team: "WBULD6N4NQ", identifier: identifier, hashes: hashes)
        }
        return result
    }
    private static func sourceFiles(_ supplied: Any, after: InstallerPayloadTree) throws -> [String: String] {
        guard let files = supplied as? [String: String], !files.isEmpty, files.count <= 1000,
              files.values.allSatisfy({ FullImageJSON.hex($0) }) else { throw Refused(line: #line) }
        var expected: [String: String] = [:]
        for (path, item) in after.nodes where below(path, package) && path.hasSuffix(".py") && item.kind == "file" {
            expected[String(path.dropFirst(site.count))] = item.sha256!
        }
        guard !expected.isEmpty, files == expected else { throw Refused(line: #line) }
        return files
    }
    private static func allChanged(_ old: InstallerPayloadTree, _ new: InstallerPayloadTree) throws -> [String] {
        try Set(old.nodes.keys).union(new.nodes.keys).filter {
            try !FullImageJSON.same(node(old.nodes[$0]), node(new.nodes[$0]))
        }.sorted()
    }
    private static func loadUnits(_ planUnits: [[String: Any]], changed: [String], before: InstallerPayloadManifest,
                                  after: InstallerPayloadManifest) throws -> [FullImageSource.Unit] {
        let old = before.trees[support]!, new = after.trees[support]!
        var units: [FullImageSource.Unit] = [], expected: [[String: Any]] = [], covered: [String] = []
        for unit in PublicTreeUnit.directRuntimeDeltaCases {
            let owned = changed.filter { below($0, unit.path) }
            guard !owned.isEmpty else { continue }
            let a = try PublicTreeInventory(validatedManifest: before, unit: unit)
            let b = try PublicTreeInventory(validatedManifest: after, unit: unit)
            guard unit.accepts(old: a, new: b) else { throw Refused(line: #line) }
            expected.append(["kind": "public_tree", "path": unit.path,
                "before": a.isPresent ? rows(old, prefix: unit.path) : NSNull(),
                "after": b.isPresent ? rows(new, prefix: unit.path) : NSNull(), "changed": owned])
            units.append(.tree(unit, a, b)); covered += owned
        }
        for (path, unit) in fixed {
            let a = old.nodes[path], b = new.nodes[path]
            if try FullImageJSON.same(node(a), node(b)) { continue }
            guard a == nil || a?.kind == "file", b == nil || b?.kind == "file",
                  (a == nil || a?.mode == unit.mode), (b == nil || b?.mode == unit.mode) else { throw Refused(line: #line) }
            expected.append(["kind": "fixed_file", "path": path, "before": node(a), "after": node(b), "changed": [path]])
            units.append(.file(unit, a, b)); covered.append(path)
        }
        for path in changed where !covered.contains(path) && !PublicTreeUnit.directRuntimeDeltaCases.contains(where: { below(path, $0.path) }) {
            guard !path.hasPrefix("/"), !path.contains("\\"),
                  let parts = try? InstallerPayloadManifest.components(path), let root = parts.first, directRoots.contains(root),
                  !privateNames.contains(root.lowercased()) else { throw Refused(line: #line) }
            let a = old.nodes[path], b = new.nodes[path]
            guard a == nil || a?.kind == "file", b == nil || b?.kind == "file",
                  a != nil || b != nil, (a == nil || b == nil || a?.mode == b?.mode),
                  let mode = (a ?? b)?.mode, mode == 0o644 || mode == 0o755 else { throw Refused(line: #line) }
            expected.append(["kind": "direct_file", "path": path, "mode": mode,
                "before": node(a), "after": node(b), "changed": [path]])
            units.append(.directFile(path, mode, a, b)); covered.append(path)
        }
        guard try FullImageJSON.same(planUnits, expected), covered.sorted() == changed,
              Set(covered).count == covered.count, units.count <= 240 else { throw Refused(line: #line) }
        return units
    }
    static func load(plan raw: Data, before beforeRaw: Data, after afterRaw: Data,
                     oldIdentity: Data, newIdentity: Data, pins: Pins) throws -> Self {
        let selected = try release(pins).pins
        let planSHA256 = selected.planSHA256, beforeSHA256 = selected.beforeSHA256
        let afterSHA256 = selected.afterSHA256, sourceCommit = selected.targetSourceCommit
        guard pins.planSHA256 == planSHA256, pins.beforeSHA256 == beforeSHA256,
              pins.afterSHA256 == afterSHA256, pins.targetSourceCommit == sourceCommit,
              FullImageJSON.hash(raw) == planSHA256, FullImageJSON.hash(beforeRaw) == beforeSHA256,
              FullImageJSON.hash(afterRaw) == afterSHA256 else { throw Refused(line: #line) }
        let plan = try FullImageJSON.object(raw, maximum: 2 * InstallerPayloadManifest.maximumManifest + 256 * 1024)
        var canonical = try FullImageJSON.canonical(plan); canonical.append(10)
        guard canonical == raw, Set(plan.keys) == ["schema", "managed_by", "before_manifest_sha256", "after_manifest_sha256",
            "original_install_receipt_manifest_sha256", "target_source", "target_source_files", "old_peers", "new_peers",
            "project_wheel_sha256", "changed", "units", "delta_payload_bytes", "exact_installed_predecessor_required",
            "original_receipt_required", "native_signatures_required", "private_store_unchanged",
            "support_and_alias_inodes_preserved", "rollback_and_retry_required", "production_ready"],
              try InstallerPayloadManifest.integer(plan["schema"], maximum: 1) == 1,
              plan["managed_by"] as? String == managedBy,
              plan["before_manifest_sha256"] as? String == beforeSHA256,
              plan["after_manifest_sha256"] as? String == afterSHA256,
              plan["original_install_receipt_manifest_sha256"] as? String == originalReceipt,
              plan["target_source"] as? String == sourceCommit,
              FullImageJSON.bool(plan["exact_installed_predecessor_required"], true),
              FullImageJSON.bool(plan["original_receipt_required"], true),
              FullImageJSON.bool(plan["native_signatures_required"], true),
              FullImageJSON.bool(plan["private_store_unchanged"], true),
              FullImageJSON.bool(plan["support_and_alias_inodes_preserved"], true),
              FullImageJSON.bool(plan["rollback_and_retry_required"], true),
              FullImageJSON.bool(plan["production_ready"], false) else { throw Refused(line: #line) }
        let before = try InstallerPayloadManifest(beforeRaw), after = try InstallerPayloadManifest(afterRaw)
        let old = before.trees[support]!, new = after.trees[support]!
        guard try FullImageJSON.same(node(old.nodes[""]), ["kind": "directory", "mode": 0o755]),
              try FullImageJSON.same(node(new.nodes[""]), node(old.nodes[""])),
              try FullImageJSON.same(node(before.trees[application]!.nodes[""]), node(after.trees[application]!.nodes[""])) else {
            throw Refused(line: #line)
        }
        for path in Set(old.nodes.keys).union(new.nodes.keys) where !path.isEmpty {
            guard !privateNames.contains(String(path.split(separator: "/")[0]).lowercased()) else { throw Refused(line: #line) }
        }
        let oldPeers = try identity(oldIdentity, tree: old), newPeers = try identity(newIdentity, tree: new)
        guard oldPeers != newPeers else { throw Refused(line: #line) }
        guard let sourceFilesValue = plan["target_source_files"] else { throw Refused(line: #line) }
        _ = try sourceFiles(sourceFilesValue, after: new)
        let changed = try allChanged(old, new)
        guard let suppliedChanged = plan["changed"] as? [String], suppliedChanged == changed,
              let suppliedUnits = plan["units"] as? [[String: Any]], !changed.isEmpty else { throw Refused(line: #line) }
        let units = try loadUnits(suppliedUnits, changed: changed, before: before, after: after)
        var bytes: Int64 = 0
        for path in changed {
            if let item = new.nodes[path], item.kind == "file" {
                let next = bytes.addingReportingOverflow(item.size!)
                guard !next.overflow else { throw Refused(line: #line) }; bytes = next.partialValue
            }
        }
        let wheel = new.nodes["wheels/account_access-0.8.0-py3-none-any.whl"]
        guard wheel?.kind == "file", plan["project_wheel_sha256"] as? String == wheel?.sha256,
              try InstallerPayloadManifest.integer(plan["delta_payload_bytes"], maximum: Int64.max) == bytes else {
            throw Refused(line: #line)
        }
        return Self(pins: pins, before: before, after: after, oldPeers: oldPeers, newPeers: newPeers,
            units: units, changed: changed)
    }
}

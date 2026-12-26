"""One-machine, exact-predecessor delta plan for the installed Mac recovery.

This planner has no installation, filesystem, service, signing or credential
authority. It only accepts the exact predecessor and signed target in each
reviewed release. The native controller independently
checks both complete manifests and every changed file before it moves anything.
"""

from __future__ import annotations

from macos import full_image_update as image


BEFORE = "568c79ca3b45ffc357bc5af2b420d481e729630b0120dc6d0058c1a396ad21b1"
AFTER = "6ab5f90fa72dfed84c295d5df4741d3cb9aaf6a0fa89ed155b4cb76400570874"
TARGET_SOURCE = "beda6324d836458a35045ee0d2acd579238d6929"
RELEASES = {"120": (BEFORE, AFTER, TARGET_SOURCE),
            "121": (AFTER, "0eb9a5bfab615f23f9d3d6e98f7895f7bf46e6196ef8a1e5e07115906f4d443c",
                    "08d8f444c65a3a3e26aa94f7ecec5e3372582973"),
            "122": ("0eb9a5bfab615f23f9d3d6e98f7895f7bf46e6196ef8a1e5e07115906f4d443c",
                    "b6537a7617db5a53540adca82023fdbf50ef45e9ca9e9dd1ae46dd682639832d",
                    "26b30499a2da40d66e239563a03289f8066c694e"),
            "123": ("b6537a7617db5a53540adca82023fdbf50ef45e9ca9e9dd1ae46dd682639832d",
                    "5f3390496afaa436c64e3629cc125cbb4017e9deec8f70e4f5eb06c16e790930",
                    "d16c4263cf4b1e9f4dda2bd9bf9ca7e429f75265"),
            "124": ("5f3390496afaa436c64e3629cc125cbb4017e9deec8f70e4f5eb06c16e790930",
                    "37cadaf59502657983f6cdb4a3bec0a755eb5e0dd041b625151ee51608ab2d8f",
                    "276207e2b6f098db0ce860cf6c664d2f6657f4ce"),
            "125": ("37cadaf59502657983f6cdb4a3bec0a755eb5e0dd041b625151ee51608ab2d8f",
                    "8abffd8078832752aa13c59e58834b0a9b669656758dab47d4418ae663c41bcd",
                    "e0d65ce1803295d96dde96e465bd7e3ace18f32d"),
            "126": ("8abffd8078832752aa13c59e58834b0a9b669656758dab47d4418ae663c41bcd",
                    "0e1c1f3a2b05f3eb5f9acd32b7a55bea28d775411519d41be0401b43d852d20f",
                    "2ca9de38c09420fbe8643cd07cac77e1d30bbae0"),
            "127": ("0e1c1f3a2b05f3eb5f9acd32b7a55bea28d775411519d41be0401b43d852d20f",
                    "82b953e0698ee73468c2cff8aa546c5b94368fbf1fe24036e2623d039fee2f06",
                    "15ef230b90bf89e5ab3179fa8ffa5a3e5240bdda"),
            "128": ("82b953e0698ee73468c2cff8aa546c5b94368fbf1fe24036e2623d039fee2f06",
                    "7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba",
                    "605a0495345742194a8e82397da25ac9b6bc3e37"),
            "129": ("7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba",
                    "eed1dc4089428fae0e9e4323fb12676d49681293ae7ca8d84bad324b53311129",
                    "8aba52dcd91e7b1fcdcebfe128a47c3e42a84167"),
            "130": ("7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba",
                    "0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                    "dbe99a29fb8e087c6e2265b053872806fe60bcd2"),
            "131": ("0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                    "bcb4a03861f7c9ec0f8f9ca457e1c04bf0b9a65833e532234d9ef54df1d4a84a",
                    "38888a0b855b440b156f1421597ab78e22c3d819"),
            "132": ("0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                    "f8bfd0bbfb9f69a00db2ef766234646f26efb244dfb3cba47ef5f13884e8ea08",
                    "dce945c3acbef05dd2fbb33df15d3fc294103f3e"),
            "136": ("0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3",
                    "6e74a0903cf16b7fdcf8ef7b816358e398c5414a08469424315bac6b1a740cb5",
                    "ce90f3203c6fd3329480493e42ffd3c5651da998"),
            "137": ("6e74a0903cf16b7fdcf8ef7b816358e398c5414a08469424315bac6b1a740cb5",
                    "d21c66a12f8a0789a65f6c0091fb7ffd6eabbd2c0ee8ee9a40cf04b1a18e6b64",
                    "7d7e3536599708bc025753e5e7a3ac06c1461825"),
            "138": ("d21c66a12f8a0789a65f6c0091fb7ffd6eabbd2c0ee8ee9a40cf04b1a18e6b64",
                    "8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194",
                    "ddc6b21392bc4ce9bb1e86eb75a06d4459df4c8a"),
            "139": ("8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194",
                    "b517f4d10cf1eb9ada95134571487395fddc90d49c62b403fb15d1f05bdd6527",
                    "1fa551fef70f711fb04c11e344705f0cbf1fcca3"),
            "140": ("b517f4d10cf1eb9ada95134571487395fddc90d49c62b403fb15d1f05bdd6527",
                    "50e34c5feb6a9c52342b7405cb459ee7e1e397f4ad3f00df4457fa02710a5cdf",
                    "209003165de427f7b184517b12623280fb0b4aaa"),
            "141": ("50e34c5feb6a9c52342b7405cb459ee7e1e397f4ad3f00df4457fa02710a5cdf",
                    "ef3b212f75709b74622fa9c69002063574bc4666c0c207a40a16fe6212442288",
                    "2593bc7d955cc67bad82e2b514f3cf74c3b002b5"),
            "142": ("ef3b212f75709b74622fa9c69002063574bc4666c0c207a40a16fe6212442288",
                    "f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2",
                    "7a5188f754c5674ea901f490d3f787f42c57ec2f"),
            "143": ("f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2",
                    "ae500a9c0cd1a43cec516678d833a47609554a3ec9e0ace133a613cc662ab3b8",
                    "0e4674530ba4672df2f784e873be15e55cfebd28"),
            "144": ("ae500a9c0cd1a43cec516678d833a47609554a3ec9e0ace133a613cc662ab3b8",
                    "48318d1b41586fb619f43a11c4b984db259e4c7a5f5c102fd80d5ddbb8b13927",
                    "07522a821a787478156a1560b93ec41112872cfb"),
            "145": ("48318d1b41586fb619f43a11c4b984db259e4c7a5f5c102fd80d5ddbb8b13927",
                    "17ad7d71905b4a1d54ece3e5d392bea0d09894b971721eb78a1800ca2d4a020d",
                    "35220ad9f96e7b17c8b098b6056d623e0e0c26e6")}
ORIGINAL_RECEIPT_MANIFEST = image.ORIGINAL_MANIFEST
MARKER = "account-access-exact-installed-runtime-delta-v1"
SUPPORT = image.SUPPORT
APPLICATION = image.APPLICATION
OPENTELEMETRY = image.SITE + "opentelemetry"
OPENTELEMETRY_OLD = image.SITE + "opentelemetry_api-1.45.1.dist-info"
OPENTELEMETRY_NEW = image.SITE + "opentelemetry_api-1.45.2.dist-info"
FILELOCK = image.SITE + "filelock"
FILELOCK_OLD = image.SITE + "filelock-4.2.4.dist-info"
FILELOCK_NEW = image.SITE + "filelock-4.3.0.dist-info"
DIRECT_TREES = (
    "runtime/lib/python3.12/site-packages/account_access",
    "runtime/lib/python3.12/site-packages/account_access-0.8.0.dist-info",
    "runtime/lib/python3.12/site-packages/authlib-1.8.0.dist-info",
    "runtime/lib/python3.12/site-packages/authlib-1.9.1.dist-info",
    "runtime/lib/python3.12/site-packages/authlib/oauth2/drafts",
    OPENTELEMETRY,
    OPENTELEMETRY_OLD,
    OPENTELEMETRY_NEW,
    FILELOCK,
    FILELOCK_OLD,
    FILELOCK_NEW,
    "runtime/lib/python3.12/site-packages/joserfc",
    "runtime/lib/python3.12/site-packages/joserfc-1.7.5.dist-info",
    "runtime/lib/python3.12/site-packages/joserfc-1.7.7.dist-info",
)
FIXED_FILES = (
    "package-identity.json",
    "package-requirements.txt",
    "runtime-image.json",
    "runtime-preparation.json",
    "runtime-ca-refresh.json",
    "broker-repair-identity.json",
)
PUBLIC_ROOTS = ("owner.app", "python", "runtime", "browsers", "wheels", "bin")


class Refused(ValueError):
    """A direct migration input failed its closed contract."""


def require(value: bool) -> None:
    if not value:
        raise Refused("direct_runtime_upgrade_refused")


def node(value):
    if value is None:
        return None
    if value["kind"] == "file":
        return {"kind": "file", "mode": value["mode"], "size": value["size"], "sha256": value["sha256"]}
    if value["kind"] == "directory":
        return {"kind": "directory", "mode": value["mode"]}
    return {"kind": "symlink", "target": value["target"]}


def _rows(manifest, root):
    return manifest["roots"][root]


def _below(path, prefix):
    return path == prefix or path.startswith(prefix + "/")


def _path_ok(path):
    if type(path) is not str or not path or path.startswith("/") or "\\" in path:
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _units(before, after):
    """Cover exact changed nodes with disjoint small trees and file renames."""
    old, new = _rows(before, SUPPORT), _rows(after, SUPPORT)
    changed = sorted(path for path in old.keys() | new.keys() if old.get(path) != new.get(path))
    units, covered = [], set()

    for path in DIRECT_TREES:
        old_rows = {name: value for name, value in old.items() if _below(name, path)}
        new_rows = {name: value for name, value in new.items() if _below(name, path)}
        owned = [name for name in changed if _below(name, path)]
        if not owned:
            continue
        if path in {image.PACKAGE, image.DIST_INFO, OPENTELEMETRY, FILELOCK,
                    "runtime/lib/python3.12/site-packages/joserfc"}:
            require(bool(old_rows) and bool(new_rows))
        elif path in {OPENTELEMETRY_OLD, FILELOCK_OLD}:
            require(bool(old_rows) and not new_rows)
        elif path in {OPENTELEMETRY_NEW, FILELOCK_NEW}:
            require(not old_rows and bool(new_rows))
        else:
            require(bool(old_rows) != bool(new_rows))
        for rows in (old_rows, new_rows):
            if rows:
                require(rows.get(path) == {"kind": "directory", "mode": 0o755})
        units.append({"kind": "public_tree", "path": path,
            "before": old_rows or None, "after": new_rows or None, "changed": owned})
        covered.update(owned)

    for path in FIXED_FILES:
        left, right = old.get(path), new.get(path)
        if left == right:
            continue
        require(left is None or left["kind"] == "file")
        require(right is None or right["kind"] == "file")
        require(left is not None or right is not None)
        mode = (left or right)["mode"]
        require(mode in (0o644, 0o755) and (left is None or left["mode"] == mode)
                and (right is None or right["mode"] == mode))
        units.append({"kind": "fixed_file", "path": path, "before": node(left), "after": node(right),
                      "changed": [path]})
        covered.add(path)

    for path in changed:
        if path in covered or any(_below(path, tree) for tree in DIRECT_TREES):
            continue
        left, right = old.get(path), new.get(path)
        require(_path_ok(path) and any(_below(path, root) for root in PUBLIC_ROOTS))
        require(left is None or left["kind"] == "file")
        require(right is None or right["kind"] == "file")
        require(left is not None or right is not None)
        mode = (left or right)["mode"]
        require(mode in (0o644, 0o755) and (left is None or left["mode"] == mode)
                and (right is None or right["mode"] == mode))
        units.append({"kind": "direct_file", "path": path, "mode": mode,
                      "before": node(left), "after": node(right), "changed": [path]})
        covered.add(path)

    require(changed and sorted(covered) == changed and len(covered) == len(set(covered)))
    require(len(units) <= 240)
    return changed, units


def derive(*, before_manifest: bytes, after_manifest: bytes, old_identity: bytes,
           new_identity: bytes, source_files: dict[str, str], release: str = "120") -> bytes:
    require(type(release) is str and release in RELEASES)
    before_pin, after_pin, target_source = RELEASES[release]
    require(type(before_manifest) is bytes and image.digest(before_manifest) == before_pin)
    require(type(after_manifest) is bytes and image.digest(after_manifest) == after_pin)
    before, after = image._manifest(before_manifest), image._manifest(after_manifest)
    old, new = _rows(before, SUPPORT), _rows(after, SUPPORT)
    require(before["roots"][APPLICATION] == after["roots"][APPLICATION]
            and old[""] == new[""] == {"kind": "directory", "mode": 0o755})
    old_peers, new_peers = image._identity(old_identity, old), image._identity(new_identity, new)
    require(old_peers["owner"] != new_peers["owner"])
    require(all(type(k) is str and image._hex(v) for k, v in source_files.items()))
    expected_sources = {
        name[len(image.SITE):]: row["sha256"]
        for name, row in new.items()
        if image._below(name, image.PACKAGE) and name.endswith(".py") and row["kind"] == "file"
    }
    require(expected_sources and set(source_files) == set(expected_sources)
            and all(source_files[name] == digest for name, digest in expected_sources.items()))
    changed, units = _units(before, after)
    target_bytes = 0
    for path in changed:
        row = new.get(path)
        if row and row["kind"] == "file":
            target_bytes += row["size"]
    value = {
        "schema": 1,
        "managed_by": MARKER,
        "before_manifest_sha256": before_pin,
        "after_manifest_sha256": after_pin,
        "original_install_receipt_manifest_sha256": ORIGINAL_RECEIPT_MANIFEST,
        "target_source": target_source,
        "target_source_files": source_files,
        "old_peers": old_peers,
        "new_peers": new_peers,
        "project_wheel_sha256": new[image.PROJECT_WHEEL]["sha256"],
        "changed": changed,
        "units": units,
        "delta_payload_bytes": target_bytes,
        "exact_installed_predecessor_required": True,
        "original_receipt_required": True,
        "native_signatures_required": True,
        "private_store_unchanged": True,
        "support_and_alias_inodes_preserved": True,
        "rollback_and_retry_required": True,
        "production_ready": False,
    }
    return image.encoded(value)


def parse(raw: bytes, *, expected_sha256: str, **inputs):
    require(type(raw) is bytes and image._hex(expected_sha256)
            and image.digest(raw) == expected_sha256 and raw == derive(**inputs))
    return image._json(raw, image.MAX_PLAN_BYTES)

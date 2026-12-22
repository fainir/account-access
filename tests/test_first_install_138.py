"""The 138 first installer must match the program in the signed 138 update."""

import pytest

from macos import system_package
from scripts import build_direct_runtime_upgrade_candidate as update


def test_first_install_uses_only_the_qualified_138_image(tmp_path):
    expected = update.RELEASE138.after
    assert expected == system_package.PREASSEMBLED_BUILD138_MANIFEST_SHA256
    assert expected != update.RELEASE137.after == system_package.PREASSEMBLED_BUILD137_MANIFEST_SHA256
    manifest = tmp_path / "manifest"
    with pytest.raises(ValueError, match="reviewed_preassembled_image_required"):
        system_package.preassembled_manifest(manifest, expected[:-1] + "0")
    with pytest.raises(FileNotFoundError):
        system_package.preassembled_manifest(manifest, expected)
    manifest.write_bytes(b"{}")
    with pytest.raises(ValueError, match="preassembled_manifest_changed"):
        system_package.preassembled_manifest(manifest, expected)

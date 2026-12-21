"""Build 138 keeps the existing agents and read-only startup check."""

import hashlib
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from account_access import integration
from scripts import build_signin_companion, install_site_signin as updater
from scripts.build_signin_update_image import candidate
from test_agent_readiness import OK, replies
from test_agent_upgrade_guidance import host


def test_automatic_setup_pin_matches_the_qualified_companion(tmp_path):
    assert updater.AUTOMATIC_SETUP_WHEEL == candidate(138).wheel
    assert updater.COMBINED_GUIDANCE == {candidate(build).wheel for build in (136, 137)}
    archive = tmp_path / "agent.pyz"
    build_signin_companion.build(archive)
    with ZipFile(archive) as package:
        entry = package.read("__main__.py")
        for build in (136, 137, 138):
            assert candidate(build).wheel.encode() in entry
        assert candidate(132).wheel.encode() not in entry


@pytest.mark.parametrize("client,document", [("codex", ".codex/AGENTS.md"), ("claude", ".claude/CLAUDE.md")])
def test_automatic_setup_still_requires_matching_public_files(tmp_path, monkeypatch, client, document):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(updater, "MAC", tmp_path / "app")
    wheel = updater.MAC / "owner.app/Contents/Resources/account_access.whl"
    wheel.parent.mkdir(parents=True)
    with ZipFile(wheel, "w") as package:
        package.writestr("account_access/skills/account-access/scripts/access.py", b"fixture")
    monkeypatch.setattr(updater, "AUTOMATIC_SETUP_WHEEL", hashlib.sha256(wheel.read_bytes()).hexdigest())
    guide, skill = host(tmp_path, updater.CLIENTS[client], document)
    source = skill / "scripts/access.py"
    source.write_bytes(b"fixture")
    assert not updater.current_mac_client(skill)  # The unprivileged test wheel has the right hash.

    # Model only the root-owned public wheel, never a real installation.
    lstat = Path.lstat

    def installed_metadata(path):
        info = lstat(path)
        if path == wheel:
            return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_size=info.st_size)
        return info

    monkeypatch.setattr(Path, "lstat", installed_metadata)
    assert updater.current_mac_client(skill)
    updater.install(tmp_path)
    assert integration.session_guidance(skill) in guide.read_text()
    calls = replies(monkeypatch, tmp_path, client, OK)
    assert updater.wait_ready(tmp_path, client) == "READY"
    source.write_bytes(b"changed")
    assert updater.wait_ready(tmp_path, client) == "UNAVAILABLE"
    source.write_bytes(b"fixture")
    wheel.chmod(0o666)
    assert updater.wait_ready(tmp_path, client) == "UNAVAILABLE"
    wheel.chmod(0o644)
    wheel.write_bytes(wheel.read_bytes() + b"unreviewed")
    assert updater.wait_ready(tmp_path, client) == "UNAVAILABLE"
    assert len(calls) == 1

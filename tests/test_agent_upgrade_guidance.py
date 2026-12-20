"""The optional agent updater must never invalidate the installed Mac setup."""

from pathlib import Path

import pytest

from account_access import integration
from account_access.install import launcher_text
from scripts import install_site_signin as updater


def host(home, family, filename, *, supplement=True):
    skill = home / family / "skills/account-access"
    launcher = skill / "scripts/access"
    launcher.parent.mkdir(parents=True)
    launcher.write_text(launcher_text(skill, updater.MAC / "runtime/bin/python"))
    launcher.chmod(0o700)
    guide = home / filename
    guide.parent.mkdir(exist_ok=True)
    block = integration.session_guidance(skill, legacy=True)
    if supplement:
        block += "\n\n" + integration.legacy_supplement(skill)
    guide.write_text("My preferences\n" + block + "\nMy other settings\n")
    guide.chmod(0o600)
    return guide, skill


@pytest.mark.parametrize("supplement", [True, False])
def test_upgraded_mac_recognizes_existing_setup_on_both_hosts(tmp_path, monkeypatch, supplement):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(updater, "current_mac_client", lambda _: True)
    pairs = [host(tmp_path, family, name, supplement=supplement)
             for family, name in [(".agents", ".codex/AGENTS.md"), (".claude", ".claude/CLAUDE.md")]]
    before = {path: path.read_bytes() for path, _ in pairs}
    assert len(updater.install(tmp_path)) == 2
    for path, skill in pairs:
        expected = before[path].replace(integration.session_guidance(skill, legacy=True).encode(),
                                        integration.session_guidance(skill).encode())
        assert path.read_bytes() == expected
        assert path.stat().st_mode & 0o777 == 0o600
    stats = [path.stat().st_ino for path, _ in pairs]
    updater.install(tmp_path)
    assert stats == [path.stat().st_ino for path, _ in pairs]


def test_upgrade_preserves_custom_text_and_rolls_back_earlier_host(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(updater, "current_mac_client", lambda _: True)
    one, _ = host(tmp_path, ".agents", ".codex/AGENTS.md")
    two, _ = host(tmp_path, ".claude", ".claude/CLAUDE.md")
    two.write_text(two.read_text().replace("## Website sign-in", "## My changes"))
    before = [p.read_bytes() for p in (one, two)]
    with pytest.raises(ValueError, match="left unchanged"):
        updater.install(tmp_path)
    assert before == [p.read_bytes() for p in (one, two)]
    assert not list(tmp_path.glob("*/skills/account-signin"))


def test_older_app_or_unrecognized_launcher_keeps_original_guidance(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(updater, "MAC", tmp_path / "private app")
    path, skill = host(tmp_path, ".agents", ".codex/AGENTS.md")
    original = path.read_bytes()
    wheel = updater.MAC / "owner.app/Contents/Resources/account_access.whl"
    wheel.parent.mkdir(parents=True)
    wheel.write_bytes(b"some other version")
    assert not updater.current_mac_client(skill)
    updater.install(tmp_path)
    assert path.read_bytes() == original
    (skill / "scripts/access").write_text(launcher_text(skill, Path("/some/other/python")))
    assert not updater.current_mac_client(skill)


def test_reviewed_combined_versions_match_the_publisher():
    from scripts.build_signin_update_image import candidate

    assert {candidate(build).wheel for build in [136, 137]} == updater.COMBINED_GUIDANCE

"""Build 139 needs its own approval and complete website checks. Nothing is signed here."""

from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from scripts import build_signin_companion, build_signin_update_image as publisher, install_site_signin


def test_website_build_requires_the_qualified_138_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(publisher, "ROOT", tmp_path)
    donor, baseline = publisher.dependency_image(139, False)
    assert donor == tmp_path / "dist/agent-signin-release138/publisher/target-image"
    assert baseline == publisher.RELEASE138
    with pytest.raises(ValueError, match="unexpected_runtime_baseline"):
        publisher.dependency_image(139, True)
    previous, current = publisher.candidate(138), publisher.candidate(139)
    assert all(old != new for old, new in zip(previous, current, strict=True))
    monkeypatch.setattr(publisher, "inventory_digest", lambda _: previous.owner)
    with pytest.raises(ValueError, match="unreviewed_signin_app"):
        publisher.checked_app(tmp_path.resolve(), 139)


@pytest.mark.parametrize("output,status,approved", [
    (b"APPROVED_ACCOUNT_ACCESS_138\n", 0, None),
    (b"APPROVED_INSTALLER_137_TO_138\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_139\n", 2, False),
    (b"APPROVED_ACCOUNT_ACCESS_139\nextra\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_139\n", 0, True),
])
def test_only_the_139_approval_can_sign_the_139_app(monkeypatch, output, status, approved):
    def native(argv, **options):
        assert argv == ["/usr/bin/xcrun", "swift", str(publisher.ROOT / "scripts/PublisherReview.swift"), "--app-139"]
        assert options["stdin"] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher, "command", lambda *args, **kwargs: None)
    monkeypatch.setattr(publisher.subprocess, "run", native)
    if approved is None:
        with pytest.raises(ValueError, match="publisher_review_failed"):
            publisher.review_window(build=139)
    else:
        assert publisher.review_window(build=139) is approved


def test_no_installer_for_139_before_its_update_plan_is_reviewed(tmp_path):
    with pytest.raises((KeyError, ValueError)):
        publisher.review_window(installer=True, build=139, installer_plan=tmp_path / "RuntimeUpgradePlan.json")


def test_no_139_signature_by_typing_text(monkeypatch):
    monkeypatch.setattr(publisher.sys, "argv", ["builder", "--build", "139", "--sign"])
    monkeypatch.setattr(publisher, "publisher_revision", lambda: pytest.fail("unexpected signing"))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


@pytest.mark.parametrize("summary,complete", [
    (b"", False), (b"119 passed in 300.01s (0:05:00)\n", False), (b"120 passed, 1 skipped in 300.01s (0:05:00)\n", False),
    (b"1 failed, 119 passed in 300.01s (0:05:00)\n", False), (b"120 passed in 300.01s (0:05:00)\n", True),
])
def test_incomplete_website_checks_cannot_open_publisher_review(tmp_path, monkeypatch, summary, complete):
    def fixture(command, **kwargs):
        assert command[0] == tmp_path / "payload/runtime/bin/python"
        assert command[1:4] == ["-I", "-B", "-c"]
        assert "test_website_login.py" in command[4] and "test_website_rules.py" in command[4]
        assert kwargs["env"]["HOME"] == str(tmp_path / "website-home")
        assert kwargs["env"]["PLAYWRIGHT_BROWSERS_PATH"] == str(tmp_path / "payload/browsers")
        return SimpleNamespace(stdout=summary)

    monkeypatch.setattr(publisher, "command", fixture)
    if complete:
        return publisher.check_websites(tmp_path / "payload", tmp_path)
    with pytest.raises(ValueError, match="incomplete_website_checks"):
        publisher.check_websites(tmp_path / "payload", tmp_path)


def test_both_agents_recognize_the_139_program(tmp_path):
    assert install_site_signin.WEBSITE_SIGNIN_WHEEL == publisher.candidate(139).wheel
    archive = tmp_path / "agent.pyz"
    build_signin_companion.build(archive)
    with ZipFile(archive) as package:
        entry = package.read("__main__.py")
    assert all(publisher.candidate(build).wheel.encode() in entry for build in (136, 137, 138, 139))

"""Build 140 needs its own approval and complete website checks. Nothing is signed here."""

from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from scripts import build_signin_companion, build_signin_update_image as publisher, install_site_signin


def test_website_build_requires_the_qualified_139_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(publisher, "ROOT", tmp_path)
    donor, baseline = publisher.dependency_image(140, False)
    assert donor == tmp_path / "dist/agent-signin-release139/publisher/target-image"
    assert baseline == publisher.RELEASE139
    with pytest.raises(ValueError, match="unexpected_runtime_baseline"):
        publisher.dependency_image(140, True)
    previous, current = publisher.candidate(139), publisher.candidate(140)
    assert all(old != new for old, new in zip(previous, current, strict=True))
    monkeypatch.setattr(publisher, "inventory_digest", lambda _: previous.owner)
    with pytest.raises(ValueError, match="unreviewed_signin_app"):
        publisher.checked_app(tmp_path.resolve(), 140)


@pytest.mark.parametrize("output,status,approved", [
    (b"APPROVED_ACCOUNT_ACCESS_139\n", 0, None),
    (b"APPROVED_INSTALLER_138_TO_139\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_140\n", 2, False),
    (b"APPROVED_ACCOUNT_ACCESS_140\nextra\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_140\n", 0, True),
])
def test_only_the_140_approval_can_sign_the_140_app(monkeypatch, output, status, approved):
    def native(argv, **options):
        assert argv == ["/usr/bin/xcrun", "swift", str(publisher.ROOT / "scripts/PublisherReview.swift"), "--app-140"]
        assert options["stdin"] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher, "command", lambda *args, **kwargs: None)
    monkeypatch.setattr(publisher.subprocess, "run", native)
    if approved is None:
        with pytest.raises(ValueError, match="publisher_review_failed"):
            publisher.review_window(build=140)
    else:
        assert publisher.review_window(build=140) is approved


def test_no_140_signature_by_typing_text(monkeypatch):
    monkeypatch.setattr(publisher.sys, "argv", ["builder", "--build", "140", "--sign"])
    monkeypatch.setattr(publisher, "publisher_revision", lambda: pytest.fail("unexpected signing"))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


@pytest.mark.parametrize("summary,complete", [
    (b"", False), (b"170 passed in 300.01s (0:05:00)\n", False), (b"171 passed, 1 skipped in 300.01s (0:05:00)\n", False),
    (b"1 failed, 170 passed in 300.01s (0:05:00)\n", False), (b"171 passed in 300.01s (0:05:00)\n", True),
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
        return publisher.check_websites(tmp_path / "payload", tmp_path, 140)
    with pytest.raises(ValueError, match="incomplete_website_checks"):
        publisher.check_websites(tmp_path / "payload", tmp_path, 140)


def test_both_agents_recognize_the_140_program(tmp_path):
    assert install_site_signin.WEBSITE_IMPORT_WHEEL == publisher.candidate(140).wheel
    archive = tmp_path / "agent.pyz"
    build_signin_companion.build(archive)
    with ZipFile(archive) as package:
        entry = package.read("__main__.py")
    assert all(publisher.candidate(build).wheel.encode() in entry for build in (136, 137, 138, 139, 140))

"""No real signing, Keychain access, installer or private verification sources."""

from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as publisher


def test_automatic_setup_requires_the_qualified_137_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(publisher, "ROOT", tmp_path)
    donor, baseline = publisher.dependency_image(138, False)
    assert donor == tmp_path / "dist/agent-signin-release137/publisher/target-image"
    assert baseline == publisher.RELEASE137
    with pytest.raises(ValueError, match="unexpected_runtime_baseline"):
        publisher.dependency_image(138, True)
    previous = publisher.candidate(137)
    current = publisher.candidate(138)
    assert all(old != new for old, new in zip(previous, current, strict=True))
    monkeypatch.setattr(publisher, "inventory_digest", lambda _: previous.owner)
    with pytest.raises(ValueError, match="unreviewed_signin_app"):
        publisher.checked_app(tmp_path.resolve(), 138)


@pytest.mark.parametrize("output,status,approved", [
    (b"APPROVED_ACCOUNT_ACCESS_137\n", 0, None),
    (b"APPROVED_INSTALLER_136_TO_137\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_138\n", 2, False),
    (b"APPROVED_ACCOUNT_ACCESS_138\nextra\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_138\n", 0, True),
])
def test_only_the_specific_owner_approval_can_sign_the_new_app(monkeypatch, output, status, approved):
    def native(argv, **options):
        assert argv == ["/usr/bin/xcrun", "swift", str(publisher.ROOT / "scripts/PublisherReview.swift"), "--app-138"]
        assert options["stdin"] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher, "command", lambda *args, **kwargs: None)
    monkeypatch.setattr(publisher.subprocess, "run", native)
    if approved is None:
        with pytest.raises(ValueError, match="publisher_review_failed"):
            publisher.review_window(build=138)
    else:
        assert publisher.review_window(build=138) is approved
    with pytest.raises(ValueError, match="unqualified_signin_installer"):
        publisher.review_window(installer=True, build=138)


def test_no_signing_by_typing_text(monkeypatch):
    monkeypatch.setattr(publisher.sys, "argv", ["builder", "--build", "138", "--sign"])
    monkeypatch.setattr(publisher, "publisher_revision", lambda: pytest.fail("unexpected signing"))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


@pytest.mark.parametrize("summary", [
    b"", b"44 passed in 70.01s\n", b"45 passed, 1 skipped in 80.09s\n", b"45 passed in 75.09s\nunexpected\n",
])
def test_incomplete_agent_checks_cannot_open_publisher_review(tmp_path, monkeypatch, summary):
    def fixture(command, **kwargs):
        assert command[0] == tmp_path / "payload/runtime/bin/python"
        assert command[1:4] == ["-I", "-B", "-c"]
        assert "test_standard_site_journey.py" in command[4]
        assert kwargs["env"]["HOME"] == str(tmp_path / "standard-home")
        return SimpleNamespace(stdout=summary)

    monkeypatch.setattr(publisher, "command", fixture)
    with pytest.raises(ValueError, match="incomplete_standard_site_checks"):
        publisher.check_standard_sites(tmp_path / "payload", tmp_path)

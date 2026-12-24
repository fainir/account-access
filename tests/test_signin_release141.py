"""Build 141 replaces the background service together with the app. Nothing is signed here."""

from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as publisher


def test_the_new_service_needs_the_qualified_140_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(publisher, "ROOT", tmp_path)
    donor, baseline = publisher.dependency_image(141, False)
    assert donor == tmp_path / "dist/agent-signin-release140/publisher/target-image"
    assert baseline == publisher.RELEASE140
    with pytest.raises(ValueError, match="unexpected_runtime_baseline"):
        publisher.dependency_image(141, True)


@pytest.mark.parametrize("output,status,approved", [
    (b"APPROVED_ACCOUNT_ACCESS_140\n", 0, None),
    (b"APPROVED_INSTALLER_139_TO_140\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_141\n", 2, False),
    (b"APPROVED_ACCOUNT_ACCESS_141\nextra\n", 0, None),
    (b"APPROVED_ACCOUNT_ACCESS_141\n", 0, True),
])
def test_only_the_141_approval_can_sign_the_141_app(monkeypatch, output, status, approved):
    def native(argv, **options):
        assert argv == ["/usr/bin/xcrun", "swift", str(publisher.ROOT / "scripts/PublisherReview.swift"), "--app-141"]
        assert options["stdin"] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher, "candidate", lambda build: None)
    monkeypatch.setattr(publisher, "command", lambda *args, **kwargs: None)
    monkeypatch.setattr(publisher.subprocess, "run", native)
    if approved is None:
        with pytest.raises(ValueError, match="publisher_review_failed"):
            publisher.review_window(build=141)
    else:
        assert publisher.review_window(build=141) is approved


def test_no_141_signature_by_typing_text(monkeypatch):
    monkeypatch.setattr(publisher.sys, "argv", ["builder", "--build", "141", "--sign"])
    monkeypatch.setattr(publisher, "publisher_revision", lambda: pytest.fail("unexpected signing"))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


@pytest.mark.parametrize("summary,complete", [(b"171 passed in 300.01s (0:05:00)\n", False), (b"555 passed in 300.01s (0:05:00)\n", True)])
def test_the_packaged_checks_include_one_phone_for_every_website(tmp_path, monkeypatch, summary, complete):
    def fixture(command, **kwargs):
        assert all(name in command[4] for name in ("test_website_login.py", "test_website_rules.py", "test_website_phone.py"))
        return SimpleNamespace(stdout=summary)

    monkeypatch.setattr(publisher, "command", fixture)
    if complete:
        return publisher.check_websites(tmp_path / "payload", tmp_path, 141)
    with pytest.raises(ValueError, match="incomplete_website_checks"):
        publisher.check_websites(tmp_path / "payload", tmp_path, 141)


def service(folder, monkeypatch, content=b"program"):
    folder.mkdir()
    for role in publisher.ROLES:
        (folder / ("AccountAccess-" + role)).write_bytes(content + role.encode())
    pins = tuple(publisher.sha(folder / ("AccountAccess-" + role)) for role in publisher.ROLES)
    monkeypatch.setattr(publisher, "service_programs", lambda build: pins)
    monkeypatch.setattr(publisher, "command", lambda *a, **k: SimpleNamespace(stdout=b"x86_64 arm64"))
    monkeypatch.setattr(publisher.subprocess, "run", lambda argv, **k: SimpleNamespace(returncode=78))
    return folder.resolve()


@pytest.mark.parametrize("role", publisher.ROLES)
def test_one_changed_service_program_is_refused(tmp_path, monkeypatch, role):
    folder = service(tmp_path / "service", monkeypatch)
    monkeypatch.setattr(publisher, "check_service_actions", lambda program: None)
    assert publisher.checked_service(folder, 141) == folder
    (folder / ("AccountAccess-" + role)).write_bytes(b"another program")
    with pytest.raises(ValueError, match="unreviewed_service_program"):
        publisher.checked_service(folder, 141)


def test_a_service_that_cannot_start_is_refused(tmp_path, monkeypatch):
    folder = service(tmp_path / "service", monkeypatch)
    monkeypatch.setattr(publisher, "check_service_actions", lambda program: None)
    monkeypatch.setattr(publisher.subprocess, "run", lambda argv, **k: SimpleNamespace(returncode=-9))
    with pytest.raises(ValueError, match="service_program_cannot_start"):
        publisher.checked_service(folder, 141)


def test_a_reviewed_but_older_service_is_refused(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="service_older_than_app"):
        publisher.checked_service(service(tmp_path / "service", monkeypatch), 141)


def test_the_app_is_not_prepared_without_its_service(tmp_path, monkeypatch):
    monkeypatch.setattr(publisher, "candidate", lambda build: None)
    monkeypatch.setattr(publisher, "service_programs", lambda build: ("a", "b", "c"))
    with pytest.raises(ValueError, match="service_programs_required"):
        publisher.prepare(tmp_path, tmp_path, tmp_path, 141)

"""Builds 141 to 145 replace the background service together with the app. Nothing is signed here."""

import plistlib
import shutil
from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as publisher


@pytest.fixture(params=[141, 142, 143, 144, 145])
def build(request):
    return request.param


def test_the_new_service_needs_the_qualified_earlier_runtime(tmp_path, monkeypatch, build):
    monkeypatch.setattr(publisher, "ROOT", tmp_path)
    donor, baseline = publisher.dependency_image(build, False)
    assert donor == tmp_path / f"dist/agent-signin-release{build - 1}/publisher/target-image"
    assert baseline == {141: publisher.RELEASE140, 142: publisher.RELEASE141, 143: publisher.RELEASE142, 144: publisher.RELEASE143,
                        145: publisher.RELEASE144}[build]
    with pytest.raises(ValueError, match="unexpected_runtime_baseline"):
        publisher.dependency_image(build, True)


@pytest.mark.parametrize("answer,status,approved", [
    ("APPROVED_ACCOUNT_ACCESS_{earlier}\n", 0, None),
    ("APPROVED_INSTALLER_{earlier}_TO_{build}\n", 0, None),
    ("APPROVED_ACCOUNT_ACCESS_{build}\n", 2, False),
    ("APPROVED_ACCOUNT_ACCESS_{build}\nextra\n", 0, None),
    ("APPROVED_ACCOUNT_ACCESS_{build}\n", 0, True),
])
def test_only_its_own_approval_can_sign_the_app(monkeypatch, build, answer, status, approved):
    output = answer.format(build=build, earlier=build - 1).encode()

    def native(argv, **options):
        assert argv == ["/usr/bin/xcrun", "swift", str(publisher.ROOT / "scripts/PublisherReview.swift"), f"--app-{build}"]
        assert options["stdin"] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher, "candidate", lambda build: None)
    monkeypatch.setattr(publisher, "command", lambda *args, **kwargs: None)
    monkeypatch.setattr(publisher.subprocess, "run", native)
    if approved is None:
        with pytest.raises(ValueError, match="publisher_review_failed"):
            publisher.review_window(build=build)
    else:
        assert publisher.review_window(build=build) is approved


@pytest.mark.parametrize("app,helper,reason,refusal", [
    (True, False, True, None), (False, False, True, "unexpected_app_permissions"), (True, True, True, "unexpected_app_permissions"),
    (True, False, False, "camera_reason_required"), ("more", False, True, "unexpected_app_permissions")])
def test_only_the_app_gets_only_the_camera(tmp_path, monkeypatch, app, helper, reason, refusal):
    bundle = tmp_path / "Account Access.app"
    (bundle / "Contents").mkdir(parents=True)
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps({"NSCameraUsageDescription": "Fictional reason"} if reason else {}))
    granted = {"com.apple.security.device.camera": True} | ({"com.apple.security.get-task-allow": True} if app == "more" else {})

    def signed(argv, **kwargs):
        assert argv[:-1] == ["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml"]
        return SimpleNamespace(stdout=plistlib.dumps(granted) if (helper if argv[-1].name == "AccountAccessBackground" else app) else b"")

    monkeypatch.setattr(publisher, "command", signed)
    assert publisher.app_permissions(144) == [] and publisher.app_permissions(145)[1].is_file()
    assert plistlib.loads(publisher.app_permissions(145)[1].read_bytes()) == publisher.CAMERA
    if refusal:
        with pytest.raises(ValueError, match=refusal):
            publisher.check_app_permissions(bundle)
    else:
        publisher.check_app_permissions(bundle)


def test_no_signature_by_typing_text(monkeypatch, build):
    monkeypatch.setattr(publisher.sys, "argv", ["builder", "--build", str(build), "--sign"])
    monkeypatch.setattr(publisher, "publisher_revision", lambda: pytest.fail("unexpected signing"))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


def test_the_packaged_checks_include_one_phone_for_every_website(tmp_path, monkeypatch, build):
    count = {141: 575, 142: 582, 143: 638, 144: 649, 145: 794}

    def fixture(command, **kwargs):
        assert all(name in command[4] for name in ("test_website_login.py", "test_website_rules.py", "test_website_phone.py"))
        assert ("test_authenticator_import.py" in command[4]) == (build >= 145)
        part, parts = command[-2:]
        shares.append(range(part, passed, parts))
        homes.add(kwargs["cwd"])
        return SimpleNamespace(stdout=b"%d passed in 300.01s (0:05:00)\n" % len(shares[-1]))

    monkeypatch.setattr(publisher, "command", fixture)
    passed, shares, homes = count[build], [], set()
    publisher.check_websites(tmp_path / "payload", tmp_path, build)
    assert sorted(number for share in shares for number in share) == list(range(count[build]))  # Each test runs once.
    assert len(shares) == len(homes) == (4 if build >= 145 else 1)
    for passed in (171, count[build] - 1):
        shutil.rmtree(tmp_path / "website-home")
        with pytest.raises(ValueError, match="incomplete_website_checks"):
            publisher.check_websites(tmp_path / "payload", tmp_path, build)


@pytest.mark.parametrize("output,reason", [
    (b"F.F\nFAILED ../../a folder/dev::test_one[passkey-first] - AssertionError: {'fictional': 'secret'}\n"
     b"FAILED tests/test_website_rules.py::test_two - assert 1 == 2\n2 failed, 1 passed in 3.00s\n",
     "candidate_check_failed:test_one[passkey-first], test_two"),
    (b"stopped", "candidate_check_failed:python"),
])
def test_a_failed_packaged_check_names_its_tests_and_nothing_they_compared(monkeypatch, output, reason):
    monkeypatch.setattr(publisher.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout=output, stderr=b""))
    with pytest.raises(ValueError) as error:
        publisher.command(["/image/bin/python", "-c", "checks"])
    assert str(error.value) == reason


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

"""The 137 first installer must match the program in the signed update."""

from types import SimpleNamespace

import pytest

from macos import system_package
from scripts import build_direct_runtime_upgrade_candidate as update
from scripts import check_clean_install as clean
from scripts import review_first_installer as first


def test_first_install_uses_only_the_qualified_137_image(tmp_path):
    expected = update.RELEASE137.after
    assert expected == system_package.PREASSEMBLED_BUILD137_MANIFEST_SHA256
    assert expected != update.RELEASE136.after == system_package.PREASSEMBLED_BUILD136_MANIFEST_SHA256
    manifest = tmp_path / "manifest"
    with pytest.raises(ValueError, match="reviewed_preassembled_image_required"):
        system_package.preassembled_manifest(manifest, expected[:-1] + "0")
    with pytest.raises(FileNotFoundError):
        system_package.preassembled_manifest(manifest, expected)
    manifest.write_bytes(b"{}")
    with pytest.raises(ValueError, match="preassembled_manifest_changed"):
        system_package.preassembled_manifest(manifest, expected)


@pytest.mark.parametrize("build", [True, 136.0, 132, 138, "137", None])
def test_new_install_review_does_not_accept_arbitrary_builds(build):
    with pytest.raises(ValueError, match="unknown_first_installer"):
        first.candidate(build)


@pytest.fixture
def staged137(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setattr(first, "STAGE137", root)
    plan = first.candidate(137)
    plan.source.parent.mkdir(mode=0o700)
    plan.source.write_bytes(b"test-only outer package")
    monkeypatch.setattr(first, "EXPECTED137", first.file_digest(plan.source))
    monkeypatch.setattr(first.publisher, "publisher_revision", lambda: "reviewed")
    monkeypatch.setattr(first.publisher, "native_decision", lambda *_: pytest.fail("unexpected review"))
    monkeypatch.setattr(first, "checked", lambda args, **kw: None if args[0] == "git"
                        else pytest.fail("unexpected external operation"))
    return first.candidate(137)


def test_declined_137_approval_cannot_reuse_prior_approvals(staged137, monkeypatch):
    def inspect(package, digest, *, stage, image):
        assert stage == staged137.stage and image == update.RELEASE137.after
        assert digest == staged137.digest == first.file_digest(package)
        return {"fixture": True}

    def cancel(options, response):
        assert options == ["--fresh-137"] and response == b"APPROVED_FRESH_INSTALLER_137\n"
        return False

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first.publisher, "native_decision", cancel)
    with pytest.raises(ValueError, match="wrong_first_installer_path"):
        first.sign_and_submit(staged137.source)
    with pytest.raises(ValueError, match="publisher_cancelled"):
        first.sign_and_submit(staged137.source, build=137)
    assert not (staged137.work / first.SIGNED).exists()


@pytest.mark.parametrize("reply", [
    b"APPROVED_FRESH_INSTALLER_136\n", b"APPROVED_INSTALLER_136_TO_137\n",
    b"APPROVED_ACCOUNT_ACCESS_137\n", b"APPROVED_FRESH_INSTALLER_137\nmore",
])
def test_137_requires_its_own_exact_native_reply(monkeypatch, reply):
    monkeypatch.setattr(first.publisher, "command", lambda *_args, **_kw: None)
    monkeypatch.setattr(first.publisher.subprocess, "run",
                        lambda *_args, **_kw: SimpleNamespace(stdout=reply, returncode=0))
    with pytest.raises(ValueError, match="publisher_review_failed"):
        first.publisher.native_decision(["--fresh-137"], b"APPROVED_FRESH_INSTALLER_137\n")


def test_local_payload_check_never_claims_apple_approval(staged137, monkeypatch):
    monkeypatch.setattr(update, "verify_notarized_installer", lambda *_: pytest.fail("unexpected lookup"))
    assert clean.selected_package("--candidate-137") == (staged137.source, staged137.digest, update.RELEASE137)
    staged137.source.write_bytes(b"different package")
    with pytest.raises(ValueError, match="unqualified_first_installer"):
        clean.selected_package("--candidate-137")


@pytest.mark.parametrize("change_after_review", [False, True])
def test_137_submits_only_the_exact_approved_first_installer_once(staged137, monkeypatch, change_after_review):
    events = []

    def inspect(path, digest, *, stage, image):
        assert image == update.RELEASE137.after and stage == staged137.stage
        assert first.file_digest(path) == digest
        return {"payload": "original"}

    def approve(options, response):
        assert options == ["--fresh-137"] and response == b"APPROVED_FRESH_INSTALLER_137\n"
        events.append("approve")
        if change_after_review:
            staged137.source.write_bytes(b"changed input")
        return True

    def command(args, **kwargs):
        if args[0] == "git":
            return
        if args[0] == "/usr/bin/productsign":
            assert args[1:3] == ["--sign", update.INSTALLER_IDENTITY]
            assert first.file_digest(args[3]) == staged137.digest and args[4] == staged137.work / first.SIGNED
            events.append("sign")
            args[4].write_bytes(b"signed fixture")
            return
        assert args == ["/usr/sbin/pkgutil", "--check-signature", staged137.work / first.SIGNED]
        return ("1. " + update.INSTALLER_IDENTITY).encode()

    def prepare(task, signed, team):
        assert task.root == staged137.work and team == update.TEAM
        task.state_path.write_bytes(b"prepared")
        events.append("prepare")
        return {"archive_sha256": first.file_digest(signed)}

    def submit(task, profile):
        assert profile == update.NOTARY_PROFILE and task.root == staged137.work
        events.append("submit")
        return {"status": "SUBMITTED"}

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first.publisher, "native_decision", approve)
    monkeypatch.setattr(first, "checked", command)
    monkeypatch.setattr(first.PackageNotarization, "prepare", prepare)
    monkeypatch.setattr(first.PackageNotarization, "submit", submit)
    if change_after_review:
        with pytest.raises(ValueError, match="unqualified_first_installer"):
            first.sign_and_submit(staged137.source, build=137)
        assert events == ["approve"]
    else:
        assert first.sign_and_submit(staged137.source, build=137) == "SUBMITTED"
        with pytest.raises(ValueError, match="existing_first_installer_use_notary_status"):
            first.sign_and_submit(staged137.source, build=137)
        assert events == ["approve", "sign", "prepare", "submit"]


@pytest.mark.parametrize("trust", [True, False])
def test_signed_137_requires_identical_files_and_apple_validation(staged137, monkeypatch, trust):
    signed = staged137.work / "Account-Access-arm64-notarized.pkg"
    signed.parent.mkdir(mode=0o700)
    signed.write_bytes(b"fixture after signing")
    inspected = []

    def inspect(path, digest, **kwargs):
        assert kwargs["image"] == update.RELEASE137.after and digest == first.file_digest(path)
        inspected.append(path)
        return {"same": True}

    def apple(command, package, release):
        assert package == signed and release == update.RELEASE137
        assert inspected == [staged137.source, signed]
        return first.file_digest(signed) if trust else "untrusted"

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first, "checked", lambda args: ("1. " + update.INSTALLER_IDENTITY).encode())
    monkeypatch.setattr(update, "verify_notarized_installer", apple)
    if trust:
        assert clean.selected_package("--notarized-137") == (signed, first.file_digest(signed), update.RELEASE137)
    else:
        with pytest.raises(ValueError, match="wrong_signed_package"):
            clean.selected_package("--notarized-137")


@pytest.mark.parametrize("arg", ["--candidate-136", "--target", "--sign-and-submit", "--notarized-138"])
def test_exercise_accepts_no_other_package_target_or_signing_option(monkeypatch, arg):
    monkeypatch.setattr(clean.sys, "argv", ["check", arg])
    monkeypatch.setattr(clean, "run", lambda *_: pytest.fail("unexpected test"))
    with pytest.raises(ValueError, match="ordinary_mac_test_only"):
        clean.main()

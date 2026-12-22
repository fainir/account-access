"""The 138 first installer must match the program in the signed 138 update."""

from types import SimpleNamespace

import pytest

from macos import system_package
from scripts import build_direct_runtime_upgrade_candidate as update
from scripts import check_clean_install as clean
from scripts import review_first_installer as first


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


@pytest.fixture
def staged138(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setattr(first, "STAGE138", root)
    plan = first.candidate(138)
    plan.source.parent.mkdir(mode=0o700)
    plan.source.write_bytes(b"test-only outer package")
    monkeypatch.setattr(first, "EXPECTED138", first.file_digest(plan.source))
    monkeypatch.setattr(first.publisher, "publisher_revision", lambda: "reviewed")
    monkeypatch.setattr(first.publisher, "native_decision", lambda *_: pytest.fail("unexpected review"))
    monkeypatch.setattr(first, "checked", lambda args, **kw: None if args[0] == "git"
                        else pytest.fail("unexpected external operation"))
    return first.candidate(138)


def test_each_build_keeps_its_own_package_folder_and_digest():
    earlier, current = first.candidate(137), first.candidate(138)
    assert earlier.source.parent.name == "fresh-check-137" and current.source.parent.name == "fresh-check-138"
    assert earlier.work.name == "fresh-notary-137" and current.work.name == "fresh-notary-138"
    assert earlier.stage != current.stage and earlier.digest != current.digest


def test_138_materializes_only_its_own_manifest_and_counts():
    assert clean.MANIFESTS[138] == update.RELEASE138.after
    assert clean.MANIFESTS[137] == update.RELEASE137.after and clean.MANIFESTS[136] == update.RELEASE136.after
    assert clean.counts(138) == dict(files=25230, directories=2312, aliases=21)
    assert clean.counts(137) == clean.counts(136) == dict(files=25229, directories=2312, aliases=21)


@pytest.mark.parametrize("build, files, accepted", [
    (138, 25230, True), (138, 25229, False), (137, 25229, True), (137, 25230, False),
])
def test_install_exercise_requires_the_file_count_of_its_own_build(tmp_path, monkeypatch, build, files, accepted):
    from account_access import install_image

    work = tmp_path.resolve()
    scripts = work / "expanded/payload.pkg/Scripts"
    (scripts / "PublicImage" / clean.BASE).mkdir(parents=True)
    (scripts / "PublicImage/Applications").mkdir()
    (scripts / "RecoveryManifest.json").write_bytes(b"fixture")
    pinned, finished = [], []

    class Recovery:
        was_complete = False

        def __init__(self, *_args, **_options):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def materialize(self):
            return dict(status="VERIFIED", files=files, directories=2312, aliases=21)

        def publish_verification(self, proof):
            finished.append(proof["files"])

        def mark_complete(self):
            finished.append("complete")

    monkeypatch.setattr(install_image, "ImageManifest", lambda raw, expected: pinned.append(expected))
    monkeypatch.setattr(install_image, "ImageRecovery", Recovery)
    if accepted:
        clean.materialize(work, repair=False, build=build)
        assert finished == [files, "complete"]
    else:
        with pytest.raises(ValueError, match="wrong_install_phase"):
            clean.materialize(work, repair=False, build=build)
        assert not finished
    assert pinned == [update.RELEASES[str(build)].after]


@pytest.mark.parametrize("reply", [
    b"APPROVED_FRESH_INSTALLER_137\n", b"APPROVED_INSTALLER_137_TO_138\n",
    b"APPROVED_ACCOUNT_ACCESS_138\n", b"APPROVED_FRESH_INSTALLER_138\nmore",
])
def test_138_requires_its_own_exact_native_reply(monkeypatch, reply):
    monkeypatch.setattr(first.publisher, "command", lambda *_args, **_kw: None)
    monkeypatch.setattr(first.publisher.subprocess, "run",
                        lambda *_args, **_kw: SimpleNamespace(stdout=reply, returncode=0))
    with pytest.raises(ValueError, match="publisher_review_failed"):
        first.publisher.native_decision(["--fresh-138"], b"APPROVED_FRESH_INSTALLER_138\n")


def test_native_dialog_defines_the_exact_138_reply():
    source = (first.publisher.ROOT / "scripts/PublisherReview.swift").read_text()
    section = source.split('case ["--fresh-138"]:')[1].split("default:")[0]
    assert 'response = "APPROVED_FRESH_INSTALLER_138"' in section and "does not publish" in section


@pytest.mark.parametrize("decision", ["cancel", "changed", "approve"])
def test_138_signs_and_submits_only_the_approved_package_once(staged138, monkeypatch, decision):
    events = []

    def inspect(path, digest, *, stage, image):
        assert image == update.RELEASE138.after and stage == staged138.stage
        assert first.file_digest(path) == digest
        return {"payload": "original"}

    def approve(options, response):
        assert options == ["--fresh-138"] and response == b"APPROVED_FRESH_INSTALLER_138\n"
        events.append(decision)
        if decision == "changed":
            staged138.source.write_bytes(b"changed input")
        return decision != "cancel"

    def command(args, **kwargs):
        if args[0] == "git":
            return
        if args[0] == "/usr/bin/productsign":
            assert args[1:3] == ["--sign", update.INSTALLER_IDENTITY]
            assert first.file_digest(args[3]) == staged138.digest and args[4] == staged138.work / first.SIGNED
            events.append("sign")
            args[4].write_bytes(b"signed fixture")
            return
        assert args == ["/usr/sbin/pkgutil", "--check-signature", staged138.work / first.SIGNED]
        return ("1. " + update.INSTALLER_IDENTITY).encode()

    def prepare(task, signed, team):
        assert task.root == staged138.work and team == update.TEAM
        task.state_path.write_bytes(b"prepared")
        events.append("prepare")
        return {"archive_sha256": first.file_digest(signed)}

    def submit(task, profile):
        assert profile == update.NOTARY_PROFILE and task.root == staged138.work
        events.append("submit")
        return {"status": "SUBMITTED"}

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first.publisher, "native_decision", approve)
    monkeypatch.setattr(first, "checked", command)
    monkeypatch.setattr(first.PackageNotarization, "prepare", prepare)
    monkeypatch.setattr(first.PackageNotarization, "submit", submit)
    with pytest.raises(ValueError, match="wrong_first_installer_path"):
        first.sign_and_submit(staged138.source, build=137)
    if decision == "approve":
        assert first.sign_and_submit(staged138.source, build=138) == "SUBMITTED"
        with pytest.raises(ValueError, match="existing_first_installer_use_notary_status"):
            first.sign_and_submit(staged138.source, build=138)
        assert events == ["approve", "sign", "prepare", "submit"]
    else:
        reason = "publisher_cancelled" if decision == "cancel" else "unqualified_first_installer"
        with pytest.raises(ValueError, match=reason):
            first.sign_and_submit(staged138.source, build=138)
        assert events == [decision] and not (staged138.work / first.SIGNED).exists()


def test_local_138_check_never_claims_apple_approval(staged138, monkeypatch):
    monkeypatch.setattr(update, "verify_notarized_installer", lambda *_: pytest.fail("unexpected lookup"))
    assert clean.selected_package("--candidate-138") == (staged138.source, staged138.digest, update.RELEASE138)
    staged138.source.write_bytes(b"different package")
    with pytest.raises(ValueError, match="unqualified_first_installer"):
        clean.selected_package("--candidate-138")


@pytest.mark.parametrize("trust", [True, False])
def test_signed_138_requires_identical_files_and_apple_validation(staged138, monkeypatch, trust):
    signed = staged138.work / "Account-Access-arm64-notarized.pkg"
    signed.parent.mkdir(mode=0o700)
    signed.write_bytes(b"fixture after signing")
    inspected = []

    def inspect(path, digest, **kwargs):
        assert kwargs["image"] == update.RELEASE138.after and digest == first.file_digest(path)
        inspected.append(path)
        return {"same": True}

    def apple(command, package, release):
        assert package == signed and release == update.RELEASE138
        assert inspected == [staged138.source, signed]
        return first.file_digest(signed) if trust else "untrusted"

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first, "checked", lambda args: ("1. " + update.INSTALLER_IDENTITY).encode())
    monkeypatch.setattr(update, "verify_notarized_installer", apple)
    if trust:
        assert clean.selected_package("--notarized-138") == (signed, first.file_digest(signed), update.RELEASE138)
    else:
        with pytest.raises(ValueError, match="wrong_signed_package"):
            clean.selected_package("--notarized-138")

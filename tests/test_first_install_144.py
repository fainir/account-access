"""The 144 first installer must match the program in the signed 144 update."""

from types import SimpleNamespace

import pytest

from macos import system_package
from scripts import build_direct_runtime_upgrade_candidate as update
from scripts import check_clean_install as clean
from scripts import review_first_installer as first


def test_first_install_uses_only_the_qualified_144_image(tmp_path):
    expected = update.RELEASE144.after
    assert expected == system_package.PREASSEMBLED_BUILD144_MANIFEST_SHA256
    assert expected != update.RELEASE142.after == system_package.PREASSEMBLED_BUILD142_MANIFEST_SHA256
    manifest = tmp_path / "manifest"
    with pytest.raises(ValueError, match="reviewed_preassembled_image_required"):
        system_package.preassembled_manifest(manifest, expected[:-1] + "0")
    with pytest.raises(FileNotFoundError):
        system_package.preassembled_manifest(manifest, expected)
    manifest.write_bytes(b"{}")
    with pytest.raises(ValueError, match="preassembled_manifest_changed"):
        system_package.preassembled_manifest(manifest, expected)


@pytest.fixture
def staged144(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setattr(first, "STAGE144", root)
    plan = first.candidate(144)
    plan.source.parent.mkdir(mode=0o700)
    plan.source.write_bytes(b"test-only outer package")
    monkeypatch.setattr(first, "EXPECTED144", first.file_digest(plan.source))
    monkeypatch.setattr(first.publisher, "publisher_revision", lambda: "reviewed")
    monkeypatch.setattr(first.publisher, "native_decision", lambda *_: pytest.fail("unexpected review"))
    monkeypatch.setattr(first, "checked", lambda args, **kw: None if args[0] == "git"
                        else pytest.fail("unexpected external operation"))
    return first.candidate(144)


def test_each_build_keeps_its_own_package_folder_and_digest():
    earlier, current = first.candidate(142), first.candidate(144)
    assert earlier.source.parent.name == "fresh-check-142" and current.source.parent.name == "fresh-check-144"
    assert earlier.work.name == "fresh-notary-142" and current.work.name == "fresh-notary-144"
    assert earlier.stage != current.stage and earlier.digest != current.digest


def test_144_materializes_only_its_own_manifest_and_counts():
    assert clean.MANIFESTS[144] == update.RELEASE144.after
    assert clean.MANIFESTS[142] == update.RELEASE142.after and clean.MANIFESTS[138] == update.RELEASE138.after
    assert clean.counts(144) == dict(files=25235, directories=2312, aliases=21)
    assert clean.counts(142) == dict(files=25235, directories=2312, aliases=21)


@pytest.mark.parametrize("build, files, accepted", [
    (144, 25235, True), (144, 25234, False), (142, 25235, True), (142, 25234, False),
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
            return dict(clean.counts(build), status="VERIFIED", files=files)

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
    b"APPROVED_FRESH_INSTALLER_142\n", b"APPROVED_INSTALLER_143_TO_144\n",
    b"APPROVED_ACCOUNT_ACCESS_144\n", b"APPROVED_FRESH_INSTALLER_144\nmore",
])
def test_144_requires_its_own_exact_native_reply(monkeypatch, reply):
    monkeypatch.setattr(first.publisher, "command", lambda *_args, **_kw: None)
    monkeypatch.setattr(first.publisher.subprocess, "run",
                        lambda *_args, **_kw: SimpleNamespace(stdout=reply, returncode=0))
    with pytest.raises(ValueError, match="publisher_review_failed"):
        first.publisher.native_decision(["--fresh-144"], b"APPROVED_FRESH_INSTALLER_144\n")


def test_native_dialog_defines_the_exact_144_reply():
    source = (first.publisher.ROOT / "scripts/PublisherReview.swift").read_text()
    section = source.split('case ["--fresh-144"]:')[1].split("default:")[0]
    assert 'response = "APPROVED_FRESH_INSTALLER_144"' in section and "does not publish" in section


@pytest.mark.parametrize("decision", ["cancel", "changed", "approve"])
def test_144_signs_and_submits_only_the_approved_package_once(staged144, monkeypatch, decision):
    events = []

    def inspect(path, digest, *, stage, image):
        assert image == update.RELEASE144.after and stage == staged144.stage
        assert first.file_digest(path) == digest
        return {"payload": "original"}

    def approve(options, response):
        assert options == ["--fresh-144"] and response == b"APPROVED_FRESH_INSTALLER_144\n"
        events.append(decision)
        if decision == "changed":
            staged144.source.write_bytes(b"changed input")
        return decision != "cancel"

    def command(args, **kwargs):
        if args[0] == "git":
            return
        if args[0] == "/usr/bin/productsign":
            assert args[1:3] == ["--sign", update.INSTALLER_IDENTITY]
            assert first.file_digest(args[3]) == staged144.digest and args[4] == staged144.work / first.SIGNED
            events.append("sign")
            args[4].write_bytes(b"signed fixture")
            return
        assert args == ["/usr/sbin/pkgutil", "--check-signature", staged144.work / first.SIGNED]
        return ("1. " + update.INSTALLER_IDENTITY).encode()

    def prepare(task, signed, team):
        assert task.root == staged144.work and team == update.TEAM
        task.state_path.write_bytes(b"prepared")
        events.append("prepare")
        return {"archive_sha256": first.file_digest(signed)}

    def submit(task, profile):
        assert profile == update.NOTARY_PROFILE and task.root == staged144.work
        events.append("submit")
        return {"status": "SUBMITTED"}

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first.publisher, "native_decision", approve)
    monkeypatch.setattr(first, "checked", command)
    monkeypatch.setattr(first.PackageNotarization, "prepare", prepare)
    monkeypatch.setattr(first.PackageNotarization, "submit", submit)
    with pytest.raises(ValueError, match="wrong_first_installer_path"):
        first.sign_and_submit(staged144.source, build=142)
    if decision == "approve":
        assert first.sign_and_submit(staged144.source, build=144) == "SUBMITTED"
        with pytest.raises(ValueError, match="existing_first_installer_use_notary_status"):
            first.sign_and_submit(staged144.source, build=144)
        assert events == ["approve", "sign", "prepare", "submit"]
    else:
        reason = "publisher_cancelled" if decision == "cancel" else "unqualified_first_installer"
        with pytest.raises(ValueError, match=reason):
            first.sign_and_submit(staged144.source, build=144)
        assert events == [decision] and not (staged144.work / first.SIGNED).exists()


def test_local_144_check_never_claims_apple_approval(staged144, monkeypatch):
    monkeypatch.setattr(update, "verify_notarized_installer", lambda *_: pytest.fail("unexpected lookup"))
    assert clean.selected_package("--candidate-144") == (staged144.source, staged144.digest, update.RELEASE144)
    staged144.source.write_bytes(b"different package")
    with pytest.raises(ValueError, match="unqualified_first_installer"):
        clean.selected_package("--candidate-144")


@pytest.mark.parametrize("trust", [True, False])
def test_signed_144_requires_identical_files_and_apple_validation(staged144, monkeypatch, trust):
    signed = staged144.work / "Account-Access-arm64-notarized.pkg"
    signed.parent.mkdir(mode=0o700)
    signed.write_bytes(b"fixture after signing")
    inspected = []

    def inspect(path, digest, **kwargs):
        assert kwargs["image"] == update.RELEASE144.after and digest == first.file_digest(path)
        inspected.append(path)
        return {"same": True}

    def apple(command, package, release):
        assert package == signed and release == update.RELEASE144
        assert inspected == [staged144.source, signed]
        return first.file_digest(signed) if trust else "untrusted"

    monkeypatch.setattr(first, "expanded", inspect)
    monkeypatch.setattr(first, "checked", lambda args: ("1. " + update.INSTALLER_IDENTITY).encode())
    monkeypatch.setattr(update, "verify_notarized_installer", apple)
    if trust:
        assert clean.selected_package("--notarized-144") == (signed, first.file_digest(signed), update.RELEASE144)
    else:
        with pytest.raises(ValueError, match="wrong_signed_package"):
            clean.selected_package("--notarized-144")

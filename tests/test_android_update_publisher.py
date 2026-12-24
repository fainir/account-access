"""The archived October build is test provenance. Never touch a real publisher in this suite."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
from types import SimpleNamespace

import pytest

from scripts import android_update_publisher as publisher


def fixture_identity(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    identity = home / "publisher"
    identity.mkdir(mode=0o700)
    home.chmod(0o700)
    monkeypatch.setattr(publisher, "IDENTITY", identity)
    monkeypatch.setattr(publisher, "MacKeychain", lambda: pytest.fail("unexpected Keychain read"))
    monkeypatch.setattr(publisher, "native_decision", lambda *args: pytest.fail("unexpected owner dialog"))
    monkeypatch.setattr(publisher, "reviewed_revision", lambda: "reviewed")
    return identity, home / "android-phone-3"


@pytest.mark.parametrize("tty", [True, False])
def test_review_is_explicit_and_cancellation_never_reaches_private_files(monkeypatch, tmp_path, tty):
    _, output = fixture_identity(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(publisher, "sys", SimpleNamespace(platform="darwin",
                        stdin=SimpleNamespace(isatty=lambda: tty)))
    monkeypatch.setattr(publisher, "check_plan", lambda path: calls.append(path))
    monkeypatch.setattr(publisher, "private_keystore", lambda *args: pytest.fail("opened a keystore"))
    monkeypatch.setattr(publisher, "native_decision", lambda options, response:
                        calls.append((options, response)) or False)
    if tty and os.getuid() == os.geteuid() != 0:
        assert publisher.publisher_update(output) == "CANCELLED"
        assert calls == [output, (["--phone-3"], b"APPROVED_PHONE_REFERENCE_2_AND_UPDATE_3\n")]
    else:
        with pytest.raises(ValueError):
            publisher.publisher_update(output)
        assert not calls
    assert not output.exists()


def test_changed_checkout_during_native_review_stops_before_key_access(monkeypatch, tmp_path):
    _, output = fixture_identity(monkeypatch, tmp_path)
    monkeypatch.setattr(publisher, "sys", SimpleNamespace(platform="darwin",
                        stdin=SimpleNamespace(isatty=lambda: True)))
    monkeypatch.setattr(publisher, "check_plan", lambda path: None)
    monkeypatch.setattr(publisher, "native_decision", lambda *args: True)
    monkeypatch.setattr(publisher, "private_keystore", lambda *args: pytest.fail("opened a keystore"))
    revisions = iter(["old", "new"])
    monkeypatch.setattr(publisher, "reviewed_revision", lambda: next(revisions))
    with pytest.raises(ValueError):
        publisher.publisher_update(output)
    assert not output.exists()


def test_public_certificate_must_belong_to_the_actual_alias(monkeypatch, tmp_path):
    def wrong_certificate(args, **options):
        assert "-exportcert" in args and "-alias" in args and "phone" in args
        assert "fixture-only" not in args and options["capture_output"] is True
        return SimpleNamespace(returncode=0, stdout=b"unrelated")

    monkeypatch.setattr(publisher.subprocess, "run", wrong_certificate)
    with pytest.raises(ValueError):
        publisher.check_signing_identity(tmp_path / "fake", publisher.PUBLISHER, "fixture-only")


@pytest.mark.parametrize("obstacle", ["prior", "new", "symlink", "existing", "wrong_public_cert"])
def test_refuse_an_existing_package_destination_or_another_publisher(monkeypatch, tmp_path, obstacle):
    identity, output = fixture_identity(monkeypatch, tmp_path)
    public = identity / "phone-certificate.der"
    public.write_bytes(b"fictional public certificate")
    if obstacle != "wrong_public_cert":
        monkeypatch.setattr(publisher, "PUBLISHER", publisher.digest(public))
    if obstacle in {"prior", "new"}:
        folder = output.parent / ("android-publisher-2" if obstacle == "prior" else "android-publisher-3")
        folder.mkdir()
        (folder / publisher.APK).touch()
    if obstacle == "existing":
        output.mkdir()
    if obstacle == "symlink":
        output.symlink_to(tmp_path / "missing")
    monkeypatch.setattr(publisher.subprocess, "run", lambda *a, **k: pytest.fail("started build commands"))
    with pytest.raises(ValueError):
        publisher.check_plan(output)


def test_reject_an_unreviewed_source_without_creating_a_checkout(tmp_path):
    with pytest.raises(ValueError):
        publisher.checked_builder(tmp_path / "copy", "HEAD")
    assert not (tmp_path / "copy").exists()


@pytest.mark.skipif(os.environ.get("ACCOUNT_ACCESS_ANDROID_RELEASE_FIXTURE") != "1",
                    reason="explicit isolated Android release fixture")
def test_reconstruct_reference_and_sign_update_from_exact_sources(tmp_path, monkeypatch):
    identity, output = fixture_identity(monkeypatch, tmp_path)
    key = identity / "phone.p12"
    java = Path(os.environ["JAVA_HOME"]) / "bin/keytool"
    password = secrets.token_urlsafe(32)
    env = {"PATH": os.environ["PATH"], "FIXTURE_PASSWORD": password}
    common = ["-keystore", str(key), "-storepass:env", "FIXTURE_PASSWORD", "-alias", "phone"]
    subprocess.run([java, "-genkeypair", *common, "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
                    "-dname", "CN=Account Access isolated signing fixture"], env=env,
                   stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=60)
    key.chmod(0o600)
    public = subprocess.check_output([java, "-exportcert", *common], env=env, timeout=30)
    pin = hashlib.sha256(public).hexdigest()
    assert pin != publisher.PUBLISHER
    publisher.check_signing_identity(key, pin, password)
    with pytest.raises(ValueError):
        publisher.check_signing_identity(key, publisher.PUBLISHER, password)
    (identity / "phone-certificate.der").write_bytes(public)
    service = publisher.PREFIX + "a" * 32
    (identity / "keychain-service.txt").write_text(service + "\n")
    events = []

    def approve(options, reply):
        assert options == ["--phone-3"] and reply == b"APPROVED_PHONE_REFERENCE_2_AND_UPDATE_3\n"
        events.append("approved")
        return True

    def read(name):
        assert name == service and events == ["approved"]
        events.append("read")
        return password

    monkeypatch.setattr(publisher, "PUBLISHER", pin)
    monkeypatch.setattr(publisher, "native_decision", approve)
    monkeypatch.setattr(publisher, "MacKeychain", lambda: SimpleNamespace(read=read))
    monkeypatch.setattr(publisher.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    assert publisher.publisher_update(output) == "VERIFIED_LOCAL_PHONE_UPDATE"
    assert events == ["approved", "read"]
    with pytest.raises(ValueError):
        publisher.publisher_update(output)
    assert events == ["approved", "read"]
    prior = output / "reconstructed-reference" / publisher.APK
    report = json.loads((output / "update/release-review.json").read_bytes())
    assert report["previous"] == {"version_code": 2, "apk_sha256": publisher.digest(prior)}
    assert report["source_commit"] == publisher.UPDATE and report["version_code"] == 3
    assert report["certificate_sha256"] == pin
    assert not report["uploaded"] and not report["installed"] and not report["production_ready"]
    assert not list(output.rglob("*.p12")) and not list(output.rglob("*.keystore"))
    assert all(password.encode() not in p.read_bytes() for p in output.rglob("release-review.json"))

    third, fourth = output / "update" / publisher.APK, output.with_name("android-phone-4")
    monkeypatch.setattr(publisher, "SIGNED_3", publisher.digest(third))
    monkeypatch.setattr(publisher, "native_decision", lambda options, reply:
                        options == ["--phone-4"] and reply == b"APPROVED_PHONE_UPDATE_4\n")
    monkeypatch.setattr(publisher, "MacKeychain", lambda: SimpleNamespace(read=lambda name: password))
    assert publisher.publisher_update(fourth, third) == "VERIFIED_LOCAL_PHONE_UPDATE"
    report = json.loads((fourth / "release-review.json").read_bytes())
    assert (report["version_code"], report["version_name"], report["source_commit"]) == (4, "0.8.2", publisher.NEXT)
    assert report["previous"] == {"version_code": 3, "apk_sha256": publisher.digest(third)}
    assert password.encode() not in (fourth / "release-review.json").read_bytes()
    with pytest.raises(ValueError):
        publisher.publisher_update(fourth, third)


@pytest.mark.parametrize("problem", ["name", "relative", "other_file", "missing", "existing", "wrong_public_cert", None])
def test_version_4_updates_only_the_signed_version_3(monkeypatch, tmp_path, problem):
    identity, output = fixture_identity(monkeypatch, tmp_path)
    output = output.with_name("android-phone-9" if problem == "name" else "android-phone-4")
    public, previous = identity / "phone-certificate.der", tmp_path.resolve() / "signed-3.apk"
    public.write_bytes(b"fictional public certificate")
    previous.write_bytes(b"fictional signed file")
    monkeypatch.setattr(publisher, "SIGNED_3", publisher.digest(previous))
    if problem != "wrong_public_cert":
        monkeypatch.setattr(publisher, "PUBLISHER", publisher.digest(public))
    if problem == "other_file":
        previous.write_bytes(b"another file")
    if problem == "missing":
        previous.unlink()
    if problem == "relative":
        monkeypatch.chdir(tmp_path)
        previous = previous.relative_to(tmp_path.resolve())
    if problem == "existing":
        output.mkdir()
    monkeypatch.setattr(publisher.os, "access", lambda *args: True)
    checked = []
    monkeypatch.setattr(publisher.subprocess, "run", lambda argv, **kwargs: checked.append(argv))
    if problem:
        with pytest.raises(ValueError):
            publisher.check_next(output, previous)
        assert not checked
    elif all(path.is_file() for path in (publisher.SDK / "build-tools/36.0.0/apksigner", publisher.JAVA / "bin/java")):
        publisher.check_next(output, previous)
        assert checked == [["git", "cat-file", "-e", publisher.NEXT + "^{commit}"]]


def test_version_4_needs_its_own_approval(monkeypatch, tmp_path):
    _, output = fixture_identity(monkeypatch, tmp_path)
    monkeypatch.setattr(publisher, "sys", SimpleNamespace(platform="darwin", stdin=SimpleNamespace(isatty=lambda: True)))
    monkeypatch.setattr(publisher, "check_next", lambda *args: None)
    monkeypatch.setattr(publisher, "private_keystore", lambda *args: pytest.fail("opened a keystore"))
    asked = []
    monkeypatch.setattr(publisher, "native_decision", lambda *args: asked.append(args) or False)
    assert publisher.publisher_update(output, tmp_path / "signed-3.apk") == "CANCELLED"
    assert asked == [(["--phone-4"], b"APPROVED_PHONE_UPDATE_4\n")]

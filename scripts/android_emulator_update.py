"""Rehearse an Android update from the unpublished October source on an empty emulator."""

import io
import os
import re
import subprocess
import zipfile
from pathlib import Path

from scripts.build_android_release import PACKAGE, ROOT, apk_version, digest, release_manifest


OCTOBER_SOURCE = "1e421bf6af33b08376ed1b06e864d63536e76d7d"
PHONE = "Account-Access-Phone-preview.apk"
CHECKS = "Account-Access-Phone-tests.apk"


def require(ok):
    if not ok:
        raise ValueError("android_emulator_update_refused")


def build_pair(directory, sdk):
    """Build only the two committed Android trees, with one new disposable preview signer."""
    require(directory.is_absolute() and directory.resolve() == directory and not any(directory.iterdir()))
    require(not os.environ.get("GITHUB_ACTIONS"))
    tools = sdk / "build-tools/36.0.0"
    env = {name: os.environ[name] for name in ("PATH", "JAVA_HOME", "HOME", "LANG") if name in os.environ}
    env["ANDROID_SDK_ROOT"] = str(sdk)
    certificate = None
    builds = []
    for source, code, version in ((OCTOBER_SOURCE, 2, "0.8.0"), ("HEAD", 3, "0.8.1")):
        folder = directory / str(code)
        archive = subprocess.check_output(
            ["git", "archive", "--format=zip", source, "android"], cwd=ROOT, timeout=30)
        with zipfile.ZipFile(io.BytesIO(archive)) as contents:
            contents.extractall(folder)
        manifest = folder / "android/app/AndroidManifest.xml"
        manifest.write_bytes(release_manifest(manifest.read_bytes(), code, version))
        build = folder / "dist/android"
        if builds:
            build.mkdir(parents=True)
            # Move only the preview key that android/build.sh just created in this empty test home.
            (builds[0] / "preview.keystore").rename(build / "preview.keystore")
        for script in ("android/build.sh", "android/test/build.sh"):
            subprocess.run(["/bin/sh", script], cwd=folder, env=env, stdin=subprocess.DEVNULL,
                           timeout=180, check=True, capture_output=True)
        badging = subprocess.check_output([tools / "aapt2", "dump", "badging", build / PHONE],
                                         env=env, timeout=30)
        require(apk_version(badging) == (code, version))
        for name in (PHONE, CHECKS):
            report = subprocess.check_output([tools / "apksigner", "verify", "--print-certs", build / name],
                                             env=env, timeout=30, text=True)
            certificate = preview_signer(report, certificate)
        builds.append(build)
    return tuple(builds)


def preview_signer(report, previous):
    subjects = re.findall(r"^Signer #\d+ certificate DN: (.+)$", report, re.M)
    pins = re.findall(r"^Signer #\d+ certificate SHA-256 digest: (.+)$", report, re.M)
    require(subjects == ["CN=Account Access development preview"] and len(pins) == 1
            and re.fullmatch("[0-9a-f]{64}", pins[0]) and previous in (None, pins[0]))
    return pins[0]


def installed_uid(command, build):
    """Read back installed bytes rather than trusting the install result."""
    raw = command("shell", "cmd", "package", "list", "packages", "-U", PACKAGE).stdout
    ids = re.findall(r"^package:" + re.escape(PACKAGE) + r" uid:([1-9][0-9]+)$", raw, re.M)
    require(len(ids) == 1 and int(ids[0]) >= 10000)
    path = command("shell", "pm", "path", PACKAGE).stdout.strip()
    require(re.fullmatch(r"package:/data/app/[A-Za-z0-9~_./=+-]+/base\.apk", path)
            and ".." not in Path(path).parts)
    apk = path.removeprefix("package:")
    observed = command("shell", "sha256sum", apk).stdout.split()
    require(observed == [digest(build / PHONE), apk])
    return ids[0]


def update(command, old, new):
    uid = installed_uid(command, old)
    for name in (PHONE, CHECKS):
        command("install", "-r", str(new / name))
    require(installed_uid(command, new) == uid)
    command("install", "-r", str(new / PHONE))
    require(installed_uid(command, new) == uid)

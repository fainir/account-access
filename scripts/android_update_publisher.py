"""Sign a reviewed phone app update with the existing publisher identity after one native review."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from .android_keychain_publisher import ACCOUNT, PREFIX, MacKeychain
from .android_publisher_setup import JAVA, private_directory
from .build_android_release import ROOT, PACKAGE, digest, private_keystore, require
from .build_signin_update_image import native_decision, publisher_revision


# Fixed, reviewed versions only. Never give a caller a choice of source, signer or identity.
REFERENCE = "1e421bf6af33b08376ed1b06e864d63536e76d7d"
UPDATE = "4d2f1fec0df2ad591fac95a1f6293f8d47fc89cc"
NEXT = "2593bc7d955cc67bad82e2b514f3cf74c3b002b5"
SIGNED_3 = "a9d59b62e2c4daf94f488553a98a287a39fbe05326a74b7bfd2c5d98c89b6ca9"
PUBLISHER = "8362118f0e3d3f9fed2733c12a6bedb9252eca35aee95897d46b76d0d258c4a6"
BUILDER = "bdc1f961d69ce201ebd873980b0f23e468f963ef70069aed44c66fc303782d0c"
IDENTITY = Path.home() / "Library/Application Support/Account Access Publisher/android-phone-1"
SDK = Path("/opt/homebrew/share/android-commandlinetools")
APK = "Account-Access-Phone.apk"


def check_plan(output):
    private_directory(output.parent)
    require(output.name == "android-phone-3" and not os.path.lexists(output))
    for name in ("android-publisher-2", "android-publisher-3"):
        for parent in (ROOT / "dist", output.parent):
            require(not os.path.lexists(parent / name / APK))
    check_publisher(REFERENCE, UPDATE)


def check_next(output, previous):
    """Version 4 updates exactly the version 3 file that this publisher signed."""
    private_directory(output.parent)
    require(output.name == "android-phone-4" and not os.path.lexists(output))
    require(previous.is_absolute() and previous.is_file() and not previous.is_symlink()
            and digest(previous) == SIGNED_3)
    check_publisher(NEXT)


def check_publisher(*revisions):
    private_directory(IDENTITY)
    public = IDENTITY / "phone-certificate.der"
    require(public.is_file() and not public.is_symlink() and digest(public) == PUBLISHER)
    for path in (SDK / "build-tools/36.0.0/apksigner", SDK / "build-tools/36.0.0/aapt2",
                 JAVA / "bin/java", Path("/usr/bin/xcrun")):
        require(path.is_file() and os.access(path, os.X_OK))
    for revision in revisions:
        subprocess.run(["git", "cat-file", "-e", revision + "^{commit}"], cwd=ROOT,
                       capture_output=True, check=True, timeout=15)


def checked_builder(folder, revision):
    """Use the original release builder and its full source, signer and version checks."""
    require(revision in (REFERENCE, UPDATE, NEXT) and not os.path.lexists(folder))
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1"}

    def git(cwd, *args):
        return subprocess.check_output(["/usr/bin/git", "-c", "core.hooksPath=/dev/null", *args],
                                       cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=60)

    git(ROOT, "clone", "--quiet", "--shared", "--no-checkout", "--", str(ROOT), str(folder))
    git(folder, "checkout", "--quiet", "--detach", revision)
    require(git(folder, "rev-parse", "HEAD").decode().strip() == revision)
    script = folder / "scripts/build_android_release.py"
    require(script.resolve() == script and digest(script) == BUILDER)
    return runpy.run_path(str(script))["build"]


def check_signing_identity(key, pin, password):
    """After approval, check the public certificate of the actual alias before signing."""
    require(isinstance(password, str) and password and "\x00" not in password)
    env = {"JAVA_HOME": str(JAVA), "PATH": "/usr/bin:/bin",
           "ACCOUNT_ACCESS_RELEASE_STORE_PASSWORD": password}
    try:
        result = subprocess.run([JAVA / "bin/keytool", "-exportcert", "-alias", ACCOUNT,
                                 "-keystore", key, "-storepass:env", "ACCOUNT_ACCESS_RELEASE_STORE_PASSWORD"],
                                env=env, capture_output=True, timeout=45, stdin=subprocess.DEVNULL)
    finally:
        env.clear()
    require(result.returncode == 0 and hashlib.sha256(result.stdout).hexdigest() == pin)


def reviewed_revision():
    revision = publisher_revision()
    for name in ("scripts/android_update_publisher.py", "scripts/PublisherReview.swift"):
        source = ROOT / name
        require(source.resolve(strict=True) == source and source.read_bytes() ==
                subprocess.check_output(["git", "show", revision + ":" + name], cwd=ROOT, timeout=10))
    return revision


def sign_pair(work, output, key, pin, read_password):
    reference = checked_builder(work / "reference", REFERENCE)
    update = checked_builder(work / "update", UPDATE)
    output.mkdir(mode=0o700)
    previous = None
    for signer, source, code, version, name in (
            (reference, REFERENCE, 2, "0.8.0", "reconstructed-reference"),
            (update, UPDATE, 3, "0.8.1", "update")):
        folder = output / name
        request = SimpleNamespace(keystore=key, alias=ACCOUNT, certificate_sha256=pin,
                                  version_code=code, version_name=version, output=folder,
                                  previous_apk=previous, initial_release=previous is None,
                                  separate_key_password=False)
        report = signer(request, read_password=read_password)
        require(report == json.loads((folder / "release-review.json").read_bytes()))
        require(report["package"] == PACKAGE and report["source_commit"] == source
                and report["certificate_sha256"] == pin and report["version_code"] == code
                and report["version_name"] == version and report["apk_sha256"] == digest(folder / APK)
                and report["signing_key_created"] is False and report["uploaded"] is False
                and report["installed"] is False)
        if previous is not None:
            require(report["previous"] == {"version_code": 2, "apk_sha256": digest(previous)})
        previous = folder / APK


def sign_next(work, output, key, pin, read_password, previous):
    signer = checked_builder(work / "update", NEXT)
    report = signer(SimpleNamespace(keystore=key, alias=ACCOUNT, certificate_sha256=pin, version_code=4, version_name="0.8.2",
                                    output=output, previous_apk=previous, initial_release=False, separate_key_password=False),
                    read_password=read_password)
    require(report == json.loads((output / "release-review.json").read_bytes()))
    require(report["package"] == PACKAGE and report["source_commit"] == NEXT and report["certificate_sha256"] == pin
            and (report["version_code"], report["version_name"]) == (4, "0.8.2") and report["apk_sha256"] == digest(output / APK)
            and report["previous"] == {"version_code": 3, "apk_sha256": SIGNED_3}
            and report["signing_key_created"] is False and report["uploaded"] is False and report["installed"] is False)


def publisher_update(output, previous=None):
    require(sys.platform == "darwin" and sys.stdin.isatty() and os.getuid() == os.geteuid() != 0)
    revision = reviewed_revision()

    def check():
        check_plan(output) if previous is None else check_next(output, previous)
    check()
    if not (native_decision(["--phone-3"], b"APPROVED_PHONE_REFERENCE_2_AND_UPDATE_3\n") if previous is None
            else native_decision(["--phone-4"], b"APPROVED_PHONE_UPDATE_4\n")):
        return "CANCELLED"
    require(reviewed_revision() == revision)
    check()
    key = IDENTITY / "phone.p12"
    before = private_keystore(key)
    reference = IDENTITY / "keychain-service.txt"
    require(reference.is_file() and not reference.is_symlink() and reference.stat().st_size < 128)
    service = reference.read_text().strip()
    require(re.fullmatch(re.escape(PREFIX) + "[0-9a-f]{32}", service))
    password = None

    def read_password(_prompt):
        nonlocal password
        require(reviewed_revision() == revision)
        require(private_keystore(key) == before)
        if password is None:
            password = MacKeychain().read(service)
        check_signing_identity(key, PUBLISHER, password)
        require(private_keystore(key) == before)
        return password

    try:
        with tempfile.TemporaryDirectory(prefix="aa-phone-publisher-", dir="/private/tmp") as work:
            if previous is None:
                sign_pair(Path(work), output, key, PUBLISHER, read_password)
            else:
                sign_next(Path(work), output, key, PUBLISHER, read_password, previous)
        require(private_keystore(key) == before)
    finally:
        password = None
    return "VERIFIED_LOCAL_PHONE_UPDATE"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--review", action="store_true")
    parser.add_argument("--previous", type=Path, help="The signed version 3 file. Prepares version 4.")
    args = parser.parse_args()
    try:
        os.umask(0o077)
        home = Path.home()
        os.environ.clear()
        os.environ.update(HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin",
                          LANG="en_US.UTF-8", JAVA_HOME=str(JAVA), ANDROID_SDK_ROOT=str(SDK),
                          GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_NO_REPLACE_OBJECTS="1")
        if args.review:
            print(publisher_update(args.output, args.previous))
        elif args.previous:
            check_next(args.output, args.previous)
            print("PREPARED: phone update 4. No signing, upload or install.")
        else:
            check_plan(args.output)
            print("PREPARED: October reference and phone update. No signing, upload or install.")
        return 0
    except Exception:
        print("STOPPED: phone update not verified. Preserve any existing output for review.")
        return 78


if __name__ == "__main__":
    raise SystemExit(main())

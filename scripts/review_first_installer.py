"""Review the existing first-install package for build 136, without installing it.

The default check is offline. Only --sign-and-submit opens publisher review.
Use macos.notarize status/check/finalize on fresh-notary-136 for a prepared
job. If interrupted after signing but before preparation, use --verify-signed
and confirm the publisher decision before preparing the same file manually.
"""
import argparse
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

from macos.notarize import PackageNotarization, ReleaseError, private_check
from scripts import build_direct_runtime_upgrade_candidate as installer
from scripts import build_signin_update_image as publisher
from scripts.build_direct_runtime_upgrade_candidate import checked, file_digest, require


STAGE = publisher.ROOT / 'dist/agent-signin-release136'
UNSIGNED = 'fresh-check-136/Account-Access-arm64-unsigned.pkg'
EXPECTED = '53408e0b03fb8b1534dfe7f5afec513ff2e356ec0d2d8d202275aba066d68f6c'
WORK = 'fresh-notary-136'
SIGNED = 'first-install-signed.pkg'


def pinned(path):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o022
            and file_digest(path) == EXPECTED, 'unqualified_first_installer')


def expanded(package, digest):
    """Compare all files, scripts, modes and link targets across outer signing."""
    with tempfile.TemporaryDirectory(dir=STAGE) as scratch:
        root = Path(scratch) / 'expanded'
        checked(['/usr/sbin/pkgutil', '--expand-full', package, root], timeout=600)
        require(file_digest(package) == digest, 'installer_changed_during_expansion')
        manifest = root / 'payload.pkg/Scripts/RecoveryManifest.json'
        require(file_digest(manifest) == installer.RELEASE136.after, 'wrong_first_install_image')
        return installer.public_payload_inventory(root)


def verify_signed(signed, original):
    require(signed.resolve(strict=True) == signed, 'wrong_signed_installer_path')
    private_check(signed.parent, directory=True)
    info = signed.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and not info.st_mode & 0o022, 'unsafe_signed_installer')
    digest = file_digest(signed)
    installer.verify_installer_publisher(checked(['/usr/sbin/pkgutil', '--check-signature', signed]))
    require(expanded(signed, digest) == original, 'first_installer_contents_changed')
    return digest


def sign_and_submit(source):
    revision = publisher.publisher_revision()
    checked(['git', 'ls-files', '--error-unmatch', '--', Path(__file__).resolve().relative_to(publisher.ROOT)])
    task = PackageNotarization(STAGE / WORK)
    signed = task.root / SIGNED
    with task.locked(), tempfile.TemporaryDirectory(dir=STAGE) as scratch:
        require(not os.path.lexists(task.state_path), 'existing_first_installer_use_notary_status')
        require(not any(os.path.lexists(p) for p in (signed, task.archive, task.output)),
                'incomplete_first_installer_use_verify_signed')
        pinned(source)
        copy = Path(scratch) / 'review.pkg'
        shutil.copyfile(source, copy)
        pinned(copy)
        original = expanded(copy, EXPECTED)
        require(publisher.publisher_revision() == revision, 'publisher_revision_changed')
        print('First installer checked. Waiting for Account Access Publisher.', flush=True)
        require(publisher.native_decision(['--fresh-136'], b'APPROVED_FRESH_INSTALLER_136\n'),
                'publisher_cancelled')
        require(publisher.publisher_revision() == revision, 'publisher_revision_changed')
        pinned(source)
        pinned(copy)
        require(not os.path.lexists(signed), 'first_installer_already_exists')
        checked(['/usr/bin/productsign', '--sign', installer.INSTALLER_IDENTITY, copy, signed], timeout=300)
        pinned(copy)
        digest = verify_signed(signed, original)
        require(publisher.publisher_revision() == revision, 'publisher_revision_changed')
        prepared = task.prepare(signed, installer.TEAM)
        require(prepared['archive_sha256'] == digest, 'first_installer_submission_changed')
        return task.submit(installer.NOTARY_PROFILE)['status']


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sign-and-submit', action='store_true')
    mode.add_argument('--verify-signed', action='store_true')
    args = parser.parse_args()
    require(sys.platform == 'darwin' and os.getuid() == os.geteuid() != 0, 'ordinary_mac_user_required')
    require(STAGE.resolve(strict=True) == STAGE, 'private_release_directory_required')
    private_check(STAGE, directory=True)
    source = STAGE / UNSIGNED
    private_check(source.parent, directory=True)
    os.umask(0o077)
    if args.sign_and_submit:
        print(sign_and_submit(source), flush=True)
    else:
        pinned(source)
        original = expanded(source, EXPECTED)
        if args.verify_signed:
            print('Existing signed package verified:', verify_signed(STAGE / WORK / SIGNED, original))
        print('Verified pinned first installer,', len(original), 'entries. No signing or upload.')


if __name__ == '__main__':
    try:
        main()
    except ReleaseError as error:
        raise SystemExit(error.reason) from None
    except ValueError as error:
        raise SystemExit(str(error)) from None

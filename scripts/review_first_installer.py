"""Review a pinned first installer for build 136, 137, 138, 142 or 144 without installing it.

The default check is offline. Only --sign-and-submit opens publisher review.
Use macos.notarize status/check/finalize on fresh-notary-<build> for a prepared
job. If interrupted after signing but before preparation, use --verify-signed
and confirm the publisher decision before preparing the same file manually.
"""
import argparse
from functools import partial
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Callable, NamedTuple

from macos.notarize import PackageNotarization, ReleaseError, private_check
from scripts import build_direct_runtime_upgrade_candidate as installer
from scripts import build_signin_update_image as publisher
from scripts.build_direct_runtime_upgrade_candidate import checked, file_digest, require


STAGE = publisher.ROOT / 'dist/agent-signin-release136'
UNSIGNED = 'fresh-check-136/Account-Access-arm64-unsigned.pkg'
EXPECTED = '53408e0b03fb8b1534dfe7f5afec513ff2e356ec0d2d8d202275aba066d68f6c'
WORK = 'fresh-notary-136'
SIGNED = 'first-install-signed.pkg'
STAGE137 = publisher.ROOT / 'dist/agent-signin-release137'
EXPECTED137 = '922fd5b93f764211422d7d8d8b113692416dff589d516a9414e698d31922d1b4'
STAGE138 = publisher.ROOT / 'dist/agent-signin-release138'
EXPECTED138 = '5969d8017d66180462fad81f69e4b6e1302d5ad88f4784b02ffbb1386df18ca6'
STAGE142 = publisher.ROOT / 'dist/agent-signin-release142'
EXPECTED142 = '6fd9f215c4ceafc2ce13f0feb4c80e375a758b4393b7551cb25f313a710ad217'
STAGE144 = publisher.ROOT / 'dist/agent-signin-release144'
EXPECTED144 = '13e008d005c05802a8bbf62ffb708aaba1adce4ffcd7f55978302f405ab17eb6'


class FirstInstaller(NamedTuple):
    stage: Path
    source: Path
    digest: str
    work: Path
    inventory: Callable


def candidate(build):
    require(type(build) is int and build in (136, 137, 138, 142, 144), 'unknown_first_installer')
    if build == 136:
        return FirstInstaller(STAGE, STAGE / UNSIGNED, EXPECTED, STAGE / WORK, expanded)
    stage, digest, image = {137: (STAGE137, EXPECTED137, installer.RELEASE137.after),
                            138: (STAGE138, EXPECTED138, installer.RELEASE138.after),
                            142: (STAGE142, EXPECTED142, installer.RELEASE142.after),
                            144: (STAGE144, EXPECTED144, installer.RELEASE144.after)}[build]
    return FirstInstaller(stage, stage / f'fresh-check-{build}/Account-Access-arm64-unsigned.pkg',
                          digest, stage / f'fresh-notary-{build}',
                          partial(expanded, stage=stage, image=image))


def pinned(path, digest):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o022
            and file_digest(path) == digest, 'unqualified_first_installer')


def expanded(package, digest, *, stage=None, image=installer.RELEASE136.after):
    """Compare all files, scripts, modes and link targets across outer signing."""
    with tempfile.TemporaryDirectory(dir=stage or STAGE) as scratch:
        root = Path(scratch) / 'expanded'
        checked(['/usr/sbin/pkgutil', '--expand-full', package, root], timeout=600)
        require(file_digest(package) == digest, 'installer_changed_during_expansion')
        manifest = root / 'payload.pkg/Scripts/RecoveryManifest.json'
        require(file_digest(manifest) == image, 'wrong_first_install_image')
        return installer.public_payload_inventory(root)


def verify_signed(signed, original, *, build=136):
    require(signed.resolve(strict=True) == signed, 'wrong_signed_installer_path')
    private_check(signed.parent, directory=True)
    info = signed.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and not info.st_mode & 0o022, 'unsafe_signed_installer')
    digest = file_digest(signed)
    installer.verify_installer_publisher(checked(['/usr/sbin/pkgutil', '--check-signature', signed]))
    require(candidate(build).inventory(signed, digest) == original, 'first_installer_contents_changed')
    return digest


def sign_and_submit(source, *, build=136):
    plan = candidate(build)
    require(source == plan.source, 'wrong_first_installer_path')
    revision = publisher.publisher_revision()
    checked(['git', 'ls-files', '--error-unmatch', '--', Path(__file__).resolve().relative_to(publisher.ROOT)])
    task = PackageNotarization(plan.work)
    signed = task.root / SIGNED
    with task.locked(), tempfile.TemporaryDirectory(dir=plan.stage) as scratch:
        require(not os.path.lexists(task.state_path), 'existing_first_installer_use_notary_status')
        require(not any(os.path.lexists(p) for p in (signed, task.archive, task.output)),
                'incomplete_first_installer_use_verify_signed')
        pinned(source, plan.digest)
        copy = Path(scratch) / 'review.pkg'
        shutil.copyfile(source, copy)
        pinned(copy, plan.digest)
        original = plan.inventory(copy, plan.digest)
        require(publisher.publisher_revision() == revision, 'publisher_revision_changed')
        print('First installer checked. Waiting for Account Access Publisher.', flush=True)
        require(publisher.native_decision([f'--fresh-{build}'], f'APPROVED_FRESH_INSTALLER_{build}\n'.encode('ascii')),
                'publisher_cancelled')
        require(publisher.publisher_revision() == revision, 'publisher_revision_changed')
        pinned(source, plan.digest)
        pinned(copy, plan.digest)
        require(not os.path.lexists(signed), 'first_installer_already_exists')
        checked(['/usr/bin/productsign', '--sign', installer.INSTALLER_IDENTITY, copy, signed], timeout=300)
        pinned(copy, plan.digest)
        digest = verify_signed(signed, original, build=build)
        require(publisher.publisher_revision() == revision, 'publisher_revision_changed')
        prepared = task.prepare(signed, installer.TEAM)
        require(prepared['archive_sha256'] == digest, 'first_installer_submission_changed')
        return task.submit(installer.NOTARY_PROFILE)['status']


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--build', type=int, choices=(136, 137, 138, 142, 144), default=136)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sign-and-submit', action='store_true')
    mode.add_argument('--verify-signed', action='store_true')
    args = parser.parse_args()
    require(sys.platform == 'darwin' and os.getuid() == os.geteuid() != 0, 'ordinary_mac_user_required')
    plan = candidate(args.build)
    require(plan.stage.resolve(strict=True) == plan.stage, 'private_release_directory_required')
    private_check(plan.stage, directory=True)
    source = plan.source
    private_check(source.parent, directory=True)
    os.umask(0o077)
    if args.sign_and_submit:
        print(sign_and_submit(source, build=args.build), flush=True)
    else:
        pinned(source, plan.digest)
        original = plan.inventory(source, plan.digest)
        if args.verify_signed:
            print('Existing signed package verified:', verify_signed(plan.work / SIGNED, original, build=args.build))
        print('Verified pinned first installer,', len(original), 'entries. No signing or upload.')


if __name__ == '__main__':
    try:
        main()
    except ReleaseError as error:
        raise SystemExit(error.reason) from None
    except ValueError as error:
        raise SystemExit(str(error)) from None

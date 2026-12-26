"""Read-only checks for the exact predecessor and the restarted sign-in update.

Run as an ordinary user, once before and once after the separate Installer
test. The only input file is the notarized updater. Never run its scripts or
enumerate the service's private account directories.
"""
import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
from uuid import UUID

from account_access.package_manifest import _file
from scripts import build_direct_runtime_upgrade_candidate as builder
from scripts import mac_direct_runtime_installer_probe as probe
from scripts.build_direct_runtime_upgrade_candidate import RELEASE136, RELEASE137, RELEASE138, RELEASE139, RELEASE140, RELEASE141, RELEASE142, RELEASE143, RELEASE144, RELEASE145, checked, require


def package_manifest(package, after, *, target='136'):
    release = {'136': RELEASE136, '137': RELEASE137, '138': RELEASE138, '139': RELEASE139, '140': RELEASE140, '141': RELEASE141, '142': RELEASE142, '143': RELEASE143, '144': RELEASE144, '145': RELEASE145}[target]
    def command(_label, argv, *, timeout):
        return checked(argv, timeout=timeout)

    digest = builder.verify_notarized_installer(command, package, release)
    with tempfile.TemporaryDirectory() as temp:
        expanded = Path(temp) / 'expanded'
        checked(['/usr/sbin/pkgutil', '--expand-full', package, expanded], timeout=600)
        require(builder.file_digest(package) == digest, 'package_changed')
        scripts = expanded / 'Scripts'
        require(builder.expanded_script_resource_names(scripts) == builder.RESOURCE_NAMES,
                'wrong_installer_resources')
        require(builder.file_digest(scripts / 'RuntimeUpgradePlan.json') == release.plan,
                'wrong_update_plan')
        path = scripts / ('TargetManifest.json' if after else 'BaseManifest.json')
        raw = builder.read_owned_bytes(path, 16 * 1024 * 1024)
        require(builder.digest(raw) == (release.after if after else release.before),
                'wrong_public_manifest')
        return json.loads(raw)['roots']


def root_identities(base, alias, roots, uid):
    link = alias.lstat()
    require(stat.S_ISLNK(link.st_mode) and link.st_uid == uid and link.st_nlink == 1
            and os.readlink(alias) == roots[str(probe.APP)]['']['target'], 'application_link_mismatch')
    info = base.lstat()
    require(base.resolve(strict=True) == base and stat.S_ISDIR(info.st_mode) and info.st_uid == uid,
            'redirected_support_root')
    return info.st_ino, link.st_ino


def check_files(base, alias, roots, uid):
    # Only a pinned manifest may select files. Never list the support root.
    tree = roots[str(probe.BASE)]
    identities = root_identities(base, alias, roots, uid)
    children = {}
    for name in tree:
        if name:
            parent, _, child = name.rpartition('/')
            children.setdefault(parent, set()).add(child)
    # Parents must be real, protected directories before checking any child.
    for name, node in sorted(tree.items()):
        path = base / name
        info = path.lstat()
        require(info.st_uid == uid, 'unexpected_public_owner')
        if node['kind'] == 'directory':
            require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == node['mode'],
                    'public_directory_mismatch')
            if name:
                require(set(os.listdir(path)) == children.get(name, set()), 'public_contents_mismatch')
        elif node['kind'] == 'symlink':
            require(stat.S_ISLNK(info.st_mode) and info.st_nlink == 1
                    and os.readlink(path) == node['target'], 'public_alias_mismatch')
        else:
            require(stat.S_ISREG(info.st_mode) and _file(path, info) == node, 'public_file_mismatch')
    require(root_identities(base, alias, roots, uid) == identities, 'installation_roots_replaced')
    return identities


def check_restart(previous, boot, identities):
    # A new boot does not prove when Installer finished. Check its completion
    # separately. File timestamps are not a substitute for either observation.
    prior_boot, support, alias = previous
    prior = UUID(prior_boot)
    require(prior.int and boot.int and prior != boot, 'restart_required')
    require((int(support), int(alias)) == identities, 'installation_roots_replaced')


def check_service(_label, argv):
    result = subprocess.run(argv, check=True, capture_output=True, timeout=15)
    programs = re.findall(rb'^\tprogram = (.+)$', result.stdout, re.MULTILINE)
    require(programs == [os.fsencode(probe.BASE / 'bin/AccountAccess-broker')], 'wrong_broker_program')
    return result


def check_owner_closed():
    # Match the updater's requireOwnerClosed() before requesting authorization.
    # Ask ps for executable paths only. The protected broker stays running.
    paths = checked(['/bin/ps', '-axww', '-o', 'comm='], timeout=30).splitlines()
    require(any(path.startswith(b'/') for path in paths), 'process_list_unavailable')
    for app in (probe.BASE / 'owner.app', probe.APP):
        require(os.fsencode(app / 'Contents/MacOS/AccountAccess') not in paths,
                'Quit Account Access before installing the update. Leave its background service running.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', type=Path)
    parser.add_argument('--target', choices=('136', '137', '138', '139', '140', '141', '142', '143', '144', '145'), default='136', help='Expected installer target build')
    parser.add_argument('--after', nargs=3, metavar=('BOOT_UUID', 'SUPPORT_INODE', 'APP_INODE'),
                        help='After reboot, supply the three values from the baseline check')
    args = parser.parse_args()
    require(sys.platform == 'darwin' and os.getuid() == os.geteuid() != 0, 'ordinary_mac_user_required')
    after = args.after is not None
    release = builder.RELEASES[args.target]
    roots = package_manifest(args.package.absolute(), after, target=args.target)
    identities = check_files(probe.BASE, probe.APP, roots, 0)
    app = probe.BASE / 'owner.app'
    build = plistlib.loads((app / 'Contents/Info.plist').read_bytes())['CFBundleVersion']
    require(build == (release.number if after else str(release.predecessor_build)), 'wrong_installed_build')
    for target in (app, probe.BASE / 'bin/AccountAccess-broker'):
        checked(['/usr/bin/codesign', '--verify', '--deep', '--strict', '--all-architectures', target])
    boot = UUID(checked(['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid']).decode().strip())
    if after:
        check_restart(args.after, boot, identities)
    probe.verify_live_service(check_service, 'installed-broker')
    require(root_identities(probe.BASE, probe.APP, roots, 0) == identities, 'installation_roots_replaced')
    if not after:
        check_owner_closed()
    print(f'Build {build} public image and signatures matched. The expected broker is running.')
    if after:
        print('A different boot session was observed. Confirm Installer completion separately.')
    else:
        print('Baseline only. After Installer finishes and this Mac restarts, use --after', boot, *identities)
    print('Account permissions, browser recovery and live sign-in require separate checks.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error) if isinstance(error, ValueError) else type(error).__name__)

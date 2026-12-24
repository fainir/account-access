"""Exercise the notarized 136 installer, or the reviewed or notarized 137, 138, 142 or 144 installer.

Ordinary user only. No Installer transaction, system registration, owner data,
or existing Mac permissions. Only the isolated test worker is ever stopped.
"""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import plistlib
import signal
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'dist/agent-signin-release136/first-install-136/Account-Access-0.8.0-build136-Mac-arm64.pkg'
DIGEST = 'f0d0c7cc4ffe62626ea1c1e82a353bca29e3c07e2153a74b07d1d732570e774d'
BASE = Path('Library/Application Support/Account Access')
COUNTS = dict(files=25229, directories=2312, aliases=21)
# Build 138 adds one program file.
COUNTS138 = dict(COUNTS, files=25230)
COUNTS142 = dict(files=25235, directories=2312, aliases=21)
COUNTS144 = dict(files=25235, directories=2312, aliases=21)
MANIFESTS = {136: '6e74a0903cf16b7fdcf8ef7b816358e398c5414a08469424315bac6b1a740cb5',
             137: 'd21c66a12f8a0789a65f6c0091fb7ffd6eabbd2c0ee8ee9a40cf04b1a18e6b64',
             138: '8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194',
             142: 'f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2',
             144: '48318d1b41586fb619f43a11c4b984db259e4c7a5f5c102fd80d5ddbb8b13927'}
# The final, stapled pair is distinct from the build folder's review inputs.
DELIVERY_PACKAGE = 'Account-Access-0.8.0-build137-Mac-arm64.pkg'
DELIVERY_DIGEST = '1e108006a52deaece002f1eecc4ce1658dba7d607fe520f18f7b5cb7347a92f8'
SOURCE_DIGEST = '8d31c19571b032bfd557716b4b7c124f6a4624b917eca25cda359944c1fe2753'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify_choices(raw):
    choices = plistlib.loads(raw)
    require(len(choices) == 1 and len(choices[0]['childItems']) == 1, 'unexpected_choices')
    component, = choices[0]['childItems']
    paths = component['pathsOfActivePackagesInChoice']
    require(component['choiceTitle'] == 'Account Access' and component['choiceIsEnabled']
            and component['choiceIsSelected'] == 1 and len(paths) == 1
            and paths[0].endswith('#payload.pkg'), 'wrong_component')


def counts(build):
    return {138: COUNTS138, 142: COUNTS142, 144: COUNTS144}.get(build, COUNTS)


def materialize(work, *, repair, build=136):
    from account_access import install_image as image

    uid = os.getuid()
    require(uid == os.geteuid() != 0, 'ordinary_user_only')
    require(type(build) is int and build in MANIFESTS, 'unknown_install_image')
    scripts = work / 'expanded/payload.pkg/Scripts'
    source = scripts / 'PublicImage'
    dest = work / 'empty'
    library = dest / BASE.parent
    applications = dest / 'Applications'
    journal = library / 'Account Access Installer'
    if not repair:
        dest.mkdir(mode=0o700)
        library.mkdir(parents=True)
        applications.mkdir()
        journal.mkdir(mode=0o700)
    # The disposable interpreter has no dependencies on the packaging scripts.
    manifest = image.ImageManifest((scripts / 'RecoveryManifest.json').read_bytes(), MANIFESTS[build])
    with ExitStack() as stack:
        def folder(path):
            require(path.resolve(strict=True) == path and path.is_relative_to(work), 'unsafe_test_path')
            fd = os.open(path, image.DIRECTORY)
            stack.callback(os.close, fd)
            return fd

        inputs = {image.SUPPORT: folder(source / BASE), image.APPLICATION: folder(source / 'Applications')}
        targets = {image.SUPPORT: (folder(library), BASE.name),
                   image.APPLICATION: (folder(applications), 'Account Access.app')}
        with image.ImageRecovery(inputs, folder(journal), targets, manifest, uid, object_uid=uid) as job:
            proof = job.materialize()
            require(job.was_complete is repair and proof['status'] == 'VERIFIED'
                    and all(proof[k] == v for k, v in counts(build).items()), 'wrong_install_phase')
            job.publish_verification(proof)
            if not repair:
                job.mark_complete()


@contextmanager
def readonly_runtime(runtime):
    # Isolated interpreter launches ignore PYTHONDONTWRITEBYTECODE. Preserve
    # the original published directory modes around the test processes.
    modes = []
    try:
        for directory, _, _ in os.walk(runtime):
            path = Path(directory)
            mode = stat.S_IMODE(path.lstat().st_mode)
            modes.append((path, mode))
            path.chmod(mode & ~0o222)
        yield
    finally:
        for path, mode in reversed(modes):
            path.chmod(mode)


def local_command(vault, command, python):
    """The shipped shell shortcut knows about the boot volume's Python.

    Launch the identical copied entry point with the newly installed Python,
    and check the service client's own generated launcher before using it.
    """
    from account_access.install import launcher_text
    hosts = [vault / host / 'skills' for host in ('.agents', '.claude')]
    for skills in hosts:
        if command != skills / 'account-signin/scripts/signin':
            continue
        entry = command.with_suffix('.py')
        access = skills / 'account-access'
        launcher = access / 'scripts/access'
        for path in (command, entry, launcher, access / 'scripts/access.py'):
            require(path.resolve(strict=True) == path and path.is_file(), 'wrong_test_launcher')
        require(launcher.read_text() == launcher_text(access, python), 'wrong_client_interpreter')
        return [python, '-I', '-B', entry]
    raise ValueError('wrong_test_host')


def installed_journey(work, dependencies, build=136):
    """Executed by the new copy, with its own home and four synthetic websites."""
    from account_access import install_image, verification_demo
    require(__debug__ and os.getuid() == os.geteuid() != 0, 'ordinary_user_only')
    base = work / 'empty' / BASE
    runtime = base / 'runtime'
    for item in [sys.executable, install_image.__file__, verification_demo.__file__]:
        require(Path(item).resolve(strict=True).is_relative_to(runtime), 'wrong_interpreter')
    sys.path.append(dependencies)
    import pytest  # noqa: F401
    sys.path.pop()
    sys.path.append(str(ROOT / 'tests'))
    import test_signin_restart as restart
    from test_authenticator_import import uri
    sys.path.pop()
    original = restart.service
    touched = []
    vault = base / 'vault'
    vault.mkdir(mode=0o700)

    @contextmanager
    def worker(root, mode):
        # Add a real repair while the second group of tasks is queued and
        # the worker is stopped. The unchanged fixture checks all task IDs,
        # channel counts, permissions, revocation and session expiry.
        touched.append(mode)
        if touched == ['queue', 'run', 'queue', 'run']:
            require(root == vault / 'service', 'wrong_test_store')
            saved = vault.lstat().st_ino
            protection.close()
            materialize(work, repair=True, build=build)
            protection.enter_context(readonly_runtime(runtime))
            require(vault.lstat().st_ino == saved, 'vault_replaced')
        with original(root, mode) as pid:
            yield pid

    def invoke(command, *args, success=True):
        argv = local_command(vault, command, sys.executable)
        response = subprocess.run([*argv, *args], cwd=command.parent, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=150)
        require(response.returncode == (0 if success else 2) and not response.stderr, 'agent_command_failed')
        return json.loads(response.stdout)

    # Only the fixture's process launch functions change, in this disposable
    # interpreter. No change to the product, transport or test assertions.
    from unittest.mock import patch
    # Keep protection between worker lifetimes too. Polling a stopped worker
    # still launches the CLI. The real root-owned runtime is never writable.
    with ExitStack() as protection, patch.object(restart, 'service', worker), patch.object(restart, 'invoke', invoke):
        protection.enter_context(readonly_runtime(runtime))
        restart.exercise(vault, by_site=True, transfer=uri())
    require(touched == ['queue', 'run', 'queue', 'run'], 'repair_not_exercised')
    print('QUEUED_REPAIR_VERIFIED', flush=True)


def run_journey(args, home, env):
    # A timeout must not orphan the synthetic worker or its clients.
    with subprocess.Popen(args, cwd=home, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as child:
        try:
            out, err = child.communicate(timeout=900)
        except BaseException:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            raise
        if child.returncode or out != b'QUEUED_REPAIR_VERIFIED\n':
            # Never print browser output or synthetic setup material.
            import re
            lines = re.findall(rb'([a-z_]+\.py)", line (\d+)', err)
            raise ValueError('journey_failed:' + str(lines[-6:]))


def delivery_pair(folder):
    """Require exactly the two reviewed files, without consulting a build directory."""
    from macos.bitwarden_runtime import locked
    from macos.notarize import private_check
    from scripts.review_first_installer import pinned

    require(folder is not None and folder.resolve(strict=True) == folder, 'unsafe_delivery_directory')
    private_check(folder, directory=True)
    package = folder / DELIVERY_PACKAGE
    source = folder / locked()['source_asset']
    require(set(folder.iterdir()) == {package, source}, 'unexpected_delivery_files')
    pinned(package, DELIVERY_DIGEST)
    pinned(source, SOURCE_DIGEST)
    return package, source


def selected_package(mode, delivery=None):
    from scripts import build_direct_runtime_upgrade_candidate as builder
    from scripts import review_first_installer as review

    def command(label, argv, *, timeout):
        return builder.checked(argv, timeout=timeout)

    require((mode == '--delivery-137') == (delivery is not None), 'unexpected_delivery_path')
    if mode == '--delivery-137':
        from macos.bitwarden_runtime import source_bundle
        package, source = delivery_pair(delivery)
        info, notices = source_bundle(source, SOURCE_DIGEST)
        require(info['source_materials'] == 867 and notices, 'incomplete_corresponding_source')
        digest, release = DELIVERY_DIGEST, builder.RELEASE137
    elif mode == '136':
        package, digest, release = PACKAGE, DIGEST, builder.RELEASE136
    else:
        action, _, number = mode.rpartition('-')
        require(action in ('--candidate', '--notarized') and number in ('137', '138', '142', '144'), 'unknown_install_image')
        build, release = int(number), builder.RELEASES[number]
        plan = review.candidate(build)
        review.pinned(plan.source, plan.digest)
        if action == '--candidate':
            # Only the local pinned archive is eligible. Its package scripts
            # are never installed or executed by this exercise.
            return plan.source, plan.digest, release
        package = plan.work / 'Account-Access-arm64-notarized.pkg'
        digest = review.verify_signed(package, plan.inventory(plan.source, plan.digest), build=build)
    require(package.resolve(strict=True) == package and package.is_file()
            and builder.file_digest(package) == digest, 'unexpected_release_package')
    require(builder.verify_notarized_installer(command, package, release) == digest,
            'wrong_signed_package')
    return package, digest, release


def expand_checked(package, digest, release, output):
    from account_access import install_image, package_manifest
    from macos.system_package import native_manifest_preflight, preassembled_inventory
    from scripts import build_direct_runtime_upgrade_candidate as builder

    require(builder.file_digest(package) == digest, 'package_changed')
    builder.checked(['/usr/sbin/pkgutil', '--expand-full', package, output], timeout=600)
    require(builder.file_digest(package) == digest, 'package_changed')
    scripts = output / 'payload.pkg/Scripts'
    manifest = scripts / 'RecoveryManifest.json'
    raw = manifest.read_bytes()
    require(builder.digest(raw) == release.after, 'unexpected_image')
    preassembled_inventory(scripts / 'PublicImage', raw)
    verifier = scripts / 'AccountAccess-installerverify'
    require(verifier.is_file() and not verifier.is_symlink() and
            verifier.read_bytes() == (scripts / 'PublicImage' / BASE / 'bin' / verifier.name).read_bytes(),
            'unexpected_verifier')
    native_manifest_preflight(verifier, raw)
    # Initial copy uses the byte-identical recovery modules from the repo.
    for module in (install_image, package_manifest):
        relative = 'runtime/lib/python3.12/site-packages/account_access'
        source = Path(module.__file__)
        require(source.read_bytes() == (scripts / 'PublicImage' / BASE / relative / source.name).read_bytes(),
                'recovery_module_mismatch')
    return manifest, raw


def extraction_inventory(folder, phase):
    from scripts.build_direct_runtime_upgrade_candidate import public_payload_inventory

    try:
        return public_payload_inventory(folder)
    except OSError:
        raise ValueError(f'{phase}_input_unreadable') from None


def compare_extractions(expected, first, repair):
    """Report counts only, even if an unexpected name contains private text."""
    for phase, folder in (('install', first), ('repair', repair)):
        actual = extraction_inventory(folder, phase)
        if actual != expected:
            missing = len(expected.keys() - actual.keys())
            extra = len(actual.keys() - expected.keys())
            changed = sum(expected[k] != actual[k] for k in expected.keys() & actual.keys())
            raise ValueError(f'{phase}_input_changed: missing={missing} extra={extra} changed={changed}')


def run(work, mode='136', delivery=None):
    import pytest
    from scripts import build_direct_runtime_upgrade_candidate as builder
    from scripts.check_signin_upgrade import check_files

    package, digest, release = selected_package(mode, delivery)
    build = int(release.number)
    verify_choices(builder.checked(['/usr/sbin/installer', '-showChoicesXML', '-pkg', package, '-target', '/']))
    expanded = work / 'expanded'
    manifest, raw = expand_checked(package, digest, release, expanded)
    label = 'Unsigned first installer' if mode.startswith('--candidate-') else 'Notarized first installer'
    print(label, build, 'verified Installer selection and native manifest.', flush=True)
    check = work / 'check'
    builder.checked(['/usr/bin/xcrun', 'swiftc', '-O', '-parse-as-library', '-warnings-as-errors',
                     '-framework', 'Foundation', '-framework', 'CryptoKit',
                     ROOT / 'macos/InstallerPayload.swift', ROOT / 'macos/Tests/InstallerPayloadChecks.swift',
                     '-o', check], timeout=300)
    target = work / 'empty'
    base = target / BASE
    home = work / 'home'
    home.mkdir(mode=0o700)
    env = {'HOME': str(home), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'en_US.UTF-8',
           'PLAYWRIGHT_BROWSERS_PATH': str(base / 'browsers')}

    def verify():
        got = json.loads(builder.checked([check, '--public-image', manifest, target], timeout=480))
        require(got == dict(status='VERIFIED', **counts(build)), 'native_target_check_failed')
        return check_files(base, target / 'Applications/Account Access.app', json.loads(raw)['roots'], os.getuid())

    if delivery is not None:
        original = extraction_inventory(expanded, 'install')
    materialize(work, repair=False, build=build)
    before = verify()
    if delivery is not None:
        # A second Installer invocation extracts its own copy. Keep both
        # trees until the end so a change to either still fails the check.
        first = expanded.rename(work / 'first-expanded')
        expand_checked(package, digest, release, expanded)
        compare_extractions(original, first, expanded)
        print('Verified corresponding source and two matching extractions.', flush=True)
    print('New empty target passed native file checks. Starting the installed test worker.', flush=True)
    args = [base / 'runtime/bin/python', '-I', '-B', '-c',
            "import runpy, sys; from pathlib import Path; runpy.run_path(sys.argv[1])['installed_journey']"
            "(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]))", Path(__file__).resolve(), work,
            Path(pytest.__file__).resolve().parents[1], str(build)]
    try:
        run_journey(args, home, env)
    finally:
        if delivery is not None:
            compare_extractions(original, first, expanded)
            delivery_pair(delivery)
    require(verify() == before, 'public_roots_changed')
    require(builder.file_digest(package) == digest, 'package_changed')
    print('Verified one setup, 8 synthetic logins, 2 worker restarts, in-queue repair and revocation.')
    print('System Installer registration, production vault and live MFA were not exercised.')


def main():
    args = sys.argv[1:]
    delivery = len(args) == 2 and args[0] == '--delivery-137' and Path(args[1]).is_absolute()
    require((delivery or args in ([], *([f'--{kind}-{build}'] for kind in ('candidate', 'notarized') for build in (137, 138, 142, 144))))
            and sys.platform == 'darwin' and os.getuid() == os.geteuid() != 0,
            'ordinary_mac_test_only')
    with tempfile.TemporaryDirectory(prefix='aa-', dir='/private/tmp') as folder:
        os.chown(folder, -1, os.getgid())
        run(Path(folder), args[0] if args else '136', Path(args[1]) if delivery else None)


if __name__ == '__main__':
    main()

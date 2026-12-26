"""Check a pinned sign-in release using a sealed dependency image.

By default run only offline acceptance on a private disposable copy. A publisher
can opt in at a local terminal to sign the changed owner app and, from build
141, the three service programs beside it. This step neither authorizes an
installer nor submits anything for notarization.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import NamedTuple

from account_access.package_manifest import build as manifest, inventory_digest
from account_access.system_provision import signature
from macos.payload_audit import audit_payload
from macos.system_package import preassembled_inventory
from scripts.build_direct_runtime_target_image import replace_project_wheel, update_derived_metadata
from scripts.build_direct_runtime_upgrade_candidate import RELEASE130, RELEASE131, RELEASE136, RELEASE137, RELEASE138, RELEASE139, RELEASE140, RELEASE141, RELEASE142, RELEASE143, RELEASE144, RELEASE145
from scripts.build_jit_update_image import IDENTITY, JIT_ROLES, SUPPORT, require, sha
from scripts.build_owner_routes_update_image import FILELOCK_AFTER, FILELOCK_PATCHED, OFFLINE_BROWSER_PROBE
from scripts.check_program_wheel import verify as verify_program


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = 'dce945c3acbef05dd2fbb33df15d3fc294103f3e'
WHEEL = '7c1aa097ad0f8d253ffcb617a133ca5bed7404e85e84c1996cb944daa84ac4c2'
OWNER = '76ae98bc6e0ce8f95b021a6fce184aaf610cfab16973101298f54b9f2794d8ff'
IDENTIFIER = 'com.fainir.accountaccess'


ROLES = ('broker', 'bootstrap', 'installerverify')


class Candidate(NamedTuple):
    program: str
    wheel: str
    owner: str


def candidate(build):
    if build == 132:
        return Candidate(PROGRAM, WHEEL, OWNER)
    if build == 136:
        return Candidate('ce90f3203c6fd3329480493e42ffd3c5651da998',
                         '3bd22030725cdc0d90caf68f2dd94b16bae53a99ad9855c31854bb0cfae9489d',
                         '4d3a4f0f0ce060afc5960b569993d7f422d6ecdc76a1f10f625c679388b7aacd')
    if build == 137:
        return Candidate('7d7e3536599708bc025753e5e7a3ac06c1461825',
                         '27d7fa4c6b17294aad09ed961b441e093759f22c0b596d8fa9542e6302afdde9',
                         '411d9290624bab257fc9b37af217460ed517cc153f2ee40f098d7d1e969ae0c5')
    if build == 138:
        return Candidate('ddc6b21392bc4ce9bb1e86eb75a06d4459df4c8a',
                         'df52c2525ca303378631fedb6cafaa0fe5d796df89d2a58d471c8a2f80a4f7e2',
                         'fb81f99872b654f4b5d8f9db7fa8a5515080e8e2532370c15bc24a7b3d08aeda')
    if build == 139:
        return Candidate('1fa551fef70f711fb04c11e344705f0cbf1fcca3', '3c540554c1327668ee92905042e1aae787b2b4abc81bcaee3f332b44cc385ae2', '9c7382288f002321873cc58059f907f59be3f1981c12eaea5bd69d6f4277b18c')
    if build == 140:
        return Candidate('209003165de427f7b184517b12623280fb0b4aaa',
                         '24c549c42171d640f65ab4b8b884fa573fefb120244c253794e5922736bc4904',
                         'dc3a338fb26222e8b0f2de0ec1884915bd6e5af60b0e5d201627b593bfb5f900')
    if build == 141:
        return Candidate('2593bc7d955cc67bad82e2b514f3cf74c3b002b5',
                         'eb10571c93dcb135835bacc1e6a254c84c761068607aa49ae3be02cc0b5b18a2',
                         'd40c36407a627dbeb3c300ac3ab0ed8ad1639a78c3f9dc92aa55035e7232e117')
    if build == 142:
        return Candidate('7a5188f754c5674ea901f490d3f787f42c57ec2f',
                         '85a6d0fe1a67d17a79dc4644cf9ad524676159eb0d8e33c6100ca190cc02386b',
                         'ef5a99897508bc8f7456cc77a4032837de7adebc4c68b9711942788d2bb92a6b')
    if build == 143:
        return Candidate('0e4674530ba4672df2f784e873be15e55cfebd28',
                         '6736eed0c36f895fa2ffdfd27a64bf7e9d65ec603d1b101c14f4b0eba8a43cad',
                         '22d68588797ee93713221eaad30defc459db40b6cbb4a9abc896b97b0b680ccf')
    if build == 144:
        return Candidate('07522a821a787478156a1560b93ec41112872cfb',
                         'fa7e283b38de87e87f431ad1de2b71e2e3d34bd7d5e3f44e2241d62129c0210b',
                         '5437750a4cd32598413f18d91ef87ec2afd533e346897b1a77f53dac25856c17')
    if build == 145:
        return Candidate('35220ad9f96e7b17c8b098b6056d623e0e0c26e6',
                         '8b3e1745a2381601c27af7b166a4dffa241fd06286c6ea29c3719ef20cec24c5',
                         'ae43364831efe2388dbe563bc646d94bd88b14ea6e4a9696b0d72f342d7b3ee0')
    raise ValueError('unknown_signin_build')

# Load the test decorator separately. No development package directory is on
# the search path while importing the product, running it or starting clients.
JOURNEY = """
from importlib.metadata import version
from pathlib import Path
import runpy, sys
import account_access, httpx2, uvicorn

runtime, fixture, test_deps = map(Path, sys.argv[1:])
assert __debug__ and Path(sys.executable).resolve().is_relative_to(runtime)
for module in (account_access, httpx2, uvicorn):
    assert Path(module.__file__).resolve().is_relative_to(runtime)
assert version('filelock') == '4.3.0' and version('opentelemetry-api') == '1.45.2'
sys.path.append(str(test_deps))
import pytest
sys.path.pop()
run = runpy.run_path(str(fixture))['test_owner_import_and_three_verification_channels_complete_one_task']
for mode in ('direct', 'restart', 'launchers'):
    run(mode)
    print(mode, flush=True)
"""


def service_programs(build):
    """Digests of the service programs. From build 141 they come from the same commit as the app."""
    return {141: ('7fdd739e0d54ad280f2a5fbd35e1e16e85389a027e88559f99185880f48dc597',
                  '4ea27305272ff627284a476fb1a25c4c970cb7f198c8381f7ab5af6d37ea769b',
                  'd0ae59dae4b92b4f9ad74984273463cfdef830e3b35b546e9c1bf05a605587d9'),
            142: ('33a07e495ad02f410bef04b508b078d5d0b1dbb0be03421d925c85c1d1536a20',
                  '4ea27305272ff627284a476fb1a25c4c970cb7f198c8381f7ab5af6d37ea769b',
                  'd0ae59dae4b92b4f9ad74984273463cfdef830e3b35b546e9c1bf05a605587d9'),
            143: ('33a07e495ad02f410bef04b508b078d5d0b1dbb0be03421d925c85c1d1536a20',
                  '4ea27305272ff627284a476fb1a25c4c970cb7f198c8381f7ab5af6d37ea769b',
                  'd0ae59dae4b92b4f9ad74984273463cfdef830e3b35b546e9c1bf05a605587d9'),
            144: ('33a07e495ad02f410bef04b508b078d5d0b1dbb0be03421d925c85c1d1536a20',
                  '4ea27305272ff627284a476fb1a25c4c970cb7f198c8381f7ab5af6d37ea769b',
                  'd0ae59dae4b92b4f9ad74984273463cfdef830e3b35b546e9c1bf05a605587d9'),
            145: ('33a07e495ad02f410bef04b508b078d5d0b1dbb0be03421d925c85c1d1536a20',
                  '4ea27305272ff627284a476fb1a25c4c970cb7f198c8381f7ab5af6d37ea769b',
                  'd0ae59dae4b92b4f9ad74984273463cfdef830e3b35b546e9c1bf05a605587d9')}.get(build, ())


def check_service_actions(program):
    """The background service refuses every action missing from its own list.

    Builds 136 to 140 kept an older service, so the installed Mac refused the new website actions.
    Swift stores names up to 15 bytes inside instructions, so only longer names can be read back.
    """
    listed = re.search(r'static let writes: Set<String> = \[(.*?)\n    \]', (ROOT / 'macos/OwnerGateway.swift').read_text(), re.S)
    actions = {name for name in re.findall(r'"(owner/[a-z/-]+)"', listed[1]) if len(name) > 15} if listed else set()
    require(len(actions) >= 40, 'service_action_list_unreadable')
    raw = program.read_bytes()
    missing = sorted(name for name in actions if name.encode() + b'\0' not in raw)
    require(not missing, 'service_older_than_app:' + ','.join(missing))


def checked_service(folder, build):
    """The three service programs built by macos/build-broker.sh from the reviewed commit."""
    expected = service_programs(build)
    require(len(expected) == len(ROLES), 'service_programs_required')
    for role, digest in zip(ROLES, expected, strict=True):
        program = folder / ('AccountAccess-' + role)
        require(program.resolve(strict=True) == program and program.is_file() and sha(program) == digest,
                'unreviewed_service_program')
        result = command(['/usr/bin/lipo', '-archs', program])
        require(set(result.stdout.split()) == {b'x86_64', b'arm64'}, 'universal_service_required')
    check_service_actions(folder / 'AccountAccess-broker')
    check_service_starts(folder)
    return folder


def check_service_starts(folder):
    """Only macOS may start these programs. Started here, each has to load and then stop at that first check."""
    for role in ROLES:
        started = subprocess.run([str(folder / ('AccountAccess-' + role))], stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=60, env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'en_US.UTF-8'})
        require(started.returncode == 78, 'service_program_cannot_start')


def checked_image(root, receipt, expected):
    require(root.resolve(strict=True) == root and root.is_relative_to(ROOT / 'dist'),
            'public_build_copy_required')
    require(receipt.resolve(strict=True) == receipt and receipt.is_relative_to(ROOT / 'dist')
            and receipt.is_file() and receipt.stat().st_size < 8_000_000, 'public_manifest_required')
    raw = receipt.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'qualified_image_mismatch')
    preassembled_inventory(root, raw)


def publisher_revision():
    require(sys.stdin.isatty() and sys.stdout.isatty(), 'publisher_terminal_required')
    command(['git', 'ls-files', '--error-unmatch', '--', Path(__file__).resolve().relative_to(ROOT)], cwd=ROOT)
    require(not command(['git', 'status', '--porcelain'], cwd=ROOT).stdout, 'clean_tree_required')
    return command(['git', 'rev-parse', 'HEAD'], cwd=ROOT).stdout.decode().strip()


def checked_app(app, build=132):
    expected = candidate(build)
    require(app.resolve(strict=True) == app and inventory_digest(app) == expected.owner,
            'unreviewed_signin_app')
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    wheel = app / 'Contents/Resources/account_access.whl'
    require(info.get('CFBundleVersion') == str(build) and info.get('CFBundleIdentifier') == IDENTIFIER
            and info.get('AccountAccessSystemInstallationRequired') is True
            and info.get('AccountAccessWheelSHA256') == expected.wheel == sha(wheel),
            'unbound_signin_app')
    if build >= 136:
        require(verify_program(ROOT, wheel) == expected.wheel, 'unexpected_program_changes')
    command(['/usr/bin/codesign', '--verify', '--deep', '--strict', '--all-architectures', app])
    for name in ('AccountAccess', 'AccountAccessBackground'):
        result = command(['/usr/bin/lipo', '-archs', app / 'Contents/MacOS' / name])
        require(set(result.stdout.split()) == {b'x86_64', b'arm64'}, 'universal_owner_required')
    return wheel


def command(argv, timeout=180, **kwargs):
    result = subprocess.run(list(map(str, argv)), capture_output=True, timeout=timeout, **kwargs)
    if result.returncode and argv[-1] == OFFLINE_BROWSER_PROBE:
        raise ValueError('packaged_browser_probe_failed')
    if result.returncode and JOURNEY in argv:
        # Never display an assertion's contents, even with synthetic accounts.
        lines = re.findall(rb'test_verification_journey\.py", line ([0-9]+)', result.stderr)
        line = lines[-1].decode() if lines else 'startup'
        raise ValueError('packaged_signin_failed_at_' + line)
    # Name the failed tests, never what they compared.
    failed = [name.decode() for name in re.findall(rb'^(?:FAILED|ERROR) .*?::(\w+(?:\[[\w./:-]+\])?)', result.stdout, re.M)]
    require(result.returncode == 0, 'candidate_check_failed:' + (', '.join(failed[:9]) or Path(argv[0]).name))
    return result


def check_runtime(payload, scratch):
    import pytest

    runtime = payload / 'runtime'
    home = scratch / 'home'
    home.mkdir(mode=0o700)
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(home), 'LANG': 'en_US.UTF-8',
           'PLAYWRIGHT_BROWSERS_PATH': str(payload / 'browsers')}
    python = [runtime / 'bin/python', '-I', '-B', '-c']
    failures = []
    try:
        probe = command([*python, OFFLINE_BROWSER_PROBE], env=env, cwd=home, timeout=75)
        require(probe.stdout.strip() == b'SIGNED_OFFLINE_BROWSER_READY', 'browser_unavailable')
        print('Packaged offline browser ready.', flush=True)
    except (ValueError, subprocess.TimeoutExpired) as error:
        failures.append(str(error) if isinstance(error, ValueError) else 'browser_timeout')
    try:
        result = command([*python, JOURNEY, runtime, ROOT / 'tests/test_verification_journey.py',
                          Path(pytest.__file__).resolve().parents[1]], env=env, cwd=home, timeout=300)
        require(result.stdout.splitlines() == [b'direct', b'restart', b'launchers'],
                'incomplete_packaged_journey')
        print('Passed packaged sign-in, restart and both agent launchers with synthetic accounts.', flush=True)
    except (ValueError, subprocess.TimeoutExpired) as error:
        failures.append(str(error) if isinstance(error, ValueError) else 'journey_timeout')
    if failures:
        raise ValueError(', '.join(failures))


def check_recovery(payload, scratch):
    """Exercise the paired listener in the candidate runtime before any signature."""
    import pytest

    home = scratch / 'recovery-home'
    home.mkdir(mode=0o700)
    runtime = payload / 'runtime'
    program = """
from pathlib import Path
import sys, account_access, playwright
runtime, tests, deps = map(Path, sys.argv[1:])
assert __debug__ and Path(sys.executable).resolve().is_relative_to(runtime)
sys.path.extend([str(deps), str(tests)])
import pytest
status = pytest.main(['-q', '-p', 'no:cacheprovider', '-c', '/dev/null', '--import-mode=importlib',
                      str(tests / 'test_phone_recovery.py'), str(tests / 'test_direct_sms_transport.py'),
                      str(tests / 'test_identity_contact_login.py') +
                      '::test_guided_browser_adds_identity_login_with_owner_selected_sms_scope'])
for name, module in list(sys.modules.items()):
    if name.split('.')[0] in ('account_access', 'playwright') and getattr(module, '__file__', None):
        assert Path(module.__file__).resolve().is_relative_to(runtime)
sys.exit(status)
"""
    result = command([runtime / 'bin/python', '-I', '-B', '-c', program, runtime, ROOT / 'tests',
                      Path(pytest.__file__).resolve().parents[1]], cwd=home, timeout=180,
                     env={'HOME': str(home), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'en_US.UTF-8',
                          'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '1', 'PLAYWRIGHT_BROWSERS_PATH': str(payload / 'browsers')})
    summary = result.stdout.splitlines()
    require(summary and re.fullmatch(rb'15 passed in [0-9.]+s(?: \([0-9:]+\))?', summary[-1]),
            'incomplete_phone_recovery')
    print('Passed all 15 packaged SMS recovery, isolation and guided setup checks.', flush=True)


def check_standard_sites(payload, scratch):
    """Confirm both clients use the packaged runtime after one owner import."""
    import pytest

    home = scratch / 'standard-home'
    home.mkdir(mode=0o700)
    runtime = payload / 'runtime'
    program = """
from pathlib import Path
import sys, account_access, playwright
runtime, tests, deps = map(Path, sys.argv[1:])
assert __debug__ and Path(sys.executable).resolve().is_relative_to(runtime)
sys.path.extend([str(deps), str(tests), str(tests.parent)])
import pytest
status = pytest.main(['-q', '-p', 'no:cacheprovider', '-c', '/dev/null', '--import-mode=importlib',
                      str(tests / 'test_standard_site.py'), str(tests / 'test_standard_site_journey.py')])
for name, module in list(sys.modules.items()):
    if name.split('.')[0] in ('account_access', 'playwright') and getattr(module, '__file__', None):
        assert Path(module.__file__).resolve().is_relative_to(runtime)
sys.exit(status)
"""
    result = command([runtime / 'bin/python', '-I', '-B', '-c', program, runtime, ROOT / 'tests',
                      Path(pytest.__file__).resolve().parents[1]], cwd=home, timeout=480,
                     env={'HOME': str(home), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'en_US.UTF-8',
                          'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '1', 'PLAYWRIGHT_BROWSERS_PATH': str(payload / 'browsers')})
    summary = result.stdout.splitlines()
    require(summary and re.fullmatch(rb'45 passed in [0-9.]+s(?: \([0-9:]+\))?', summary[-1]),
            'incomplete_standard_site_checks')
    print('Passed 45 packaged setup, sign-in and refusal checks with temporary accounts.', flush=True)


def check_websites(payload, scratch, build=139):
    """Added websites must work, and refuse, with the packaged Python and browser."""
    import pytest

    home = scratch / 'website-home'
    home.mkdir(mode=0o700)
    runtime = payload / 'runtime'
    names = ['test_website_rules.py', 'test_website_login.py'] + (
        ['test_website_phone.py'] if build >= 141 else []) + (['test_authenticator_import.py'] if build >= 145 else [])
    program = f"NAMES = {names!r}" + """
from pathlib import Path
import sys, account_access, playwright
runtime, tests, deps = map(Path, sys.argv[1:4])
part, parts = map(int, sys.argv[4:])
assert __debug__ and Path(sys.executable).resolve().is_relative_to(runtime)
sys.path.extend([str(deps), str(tests), str(tests.parent)])
import pytest
class Share:
    def pytest_collection_modifyitems(self, items):
        items[:] = items[part::parts]
status = pytest.main(['-q', '-p', 'no:cacheprovider', '-c', '/dev/null', '--import-mode=importlib',
                      *(str(tests / name) for name in NAMES)], plugins=[Share()])
for name, module in list(sys.modules.items()):
    if name.split('.')[0] in ('account_access', 'playwright') and getattr(module, '__file__', None):
        assert Path(module.__file__).resolve().is_relative_to(runtime)
sys.exit(status)
"""
    parts = 4 if build >= 145 else 1  # One after another takes about 40 minutes.

    def check(part):
        own = home / str(part) if parts > 1 else home
        own.mkdir(mode=0o700, exist_ok=parts == 1)
        result = command([runtime / 'bin/python', '-I', '-B', '-c', program, runtime, ROOT / 'tests',
                          Path(pytest.__file__).resolve().parents[1], part, parts],
                         cwd=own, timeout=3000 if build >= 143 else 1200,
                         env={'HOME': str(own), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LANG': 'en_US.UTF-8',
                              'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '1', 'PLAYWRIGHT_BROWSERS_PATH': str(payload / 'browsers')})
        summary = re.fullmatch(rb'([0-9]+) passed in [0-9.]+s(?: \([0-9:]+\))?', (result.stdout.splitlines() or [b''])[-1])
        require(summary, 'incomplete_website_checks')
        return int(summary[1])

    with ThreadPoolExecutor(parts) as pool:
        passed = sum(pool.map(check, range(parts)))
    expected = {139: 120, 140: 171, 141: 575, 142: 582, 143: 638, 144: 649, 145: 807}[build]
    require(passed == expected, 'incomplete_website_checks')
    print(f'Passed {expected} packaged website sign-in, code and refusal checks with temporary accounts.', flush=True)


def dependency_image(build, reuse_baseline):
    if build == 145:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release144/publisher/target-image', RELEASE144
    if build == 144:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release143/publisher/target-image', RELEASE143
    if build == 143:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release142/publisher/target-image', RELEASE142
    if build == 142:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release141/publisher/target-image', RELEASE141
    if build == 141:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release140/publisher/target-image', RELEASE140
    if build == 140:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release139/publisher/target-image', RELEASE139
    if build == 139:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release138/publisher/target-image', RELEASE138
    if build == 138:
        require(not reuse_baseline, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release137/publisher/target-image', RELEASE137
    if reuse_baseline:
        require(build == 137, 'unexpected_runtime_baseline')
        return ROOT / 'dist/agent-signin-release136/publisher/target-image', RELEASE136
    return ROOT / 'dist/harel-sms-release131/target-image', RELEASE131


def prepare(scratch, donor, source_app, build=132, service=None):
    expected = candidate(build)
    require((service is not None) == bool(service_programs(build)), 'service_programs_required')
    source, release = dependency_image(build, False)
    if donor != source:
        source, release = dependency_image(build, True)
        require(donor == source, 'unexpected_dependency_image')
    image = scratch / 'image'
    command(['/bin/cp', '-cRp', donor, image], timeout=1800)  # 25,000 files on a busy disk. The copy is checked next.
    checked_image(image, donor.parent / 'target-manifest.json', release.after)
    payload = image / SUPPORT
    for role in ('broker', 'bootstrap', 'installerverify'):
        peer = signature(payload / 'bin' / ('AccountAccess-' + role), IDENTIFIER + '.' + role)
        require(peer['team'] == 'WBULD6N4NQ', 'unexpected_native_publisher')
    app = payload / 'owner.app'
    app.rename(scratch / 'previous.app')
    shutil.copytree(source_app, app, symlinks=True)
    wheel = scratch / 'account_access-0.8.0-py3-none-any.whl'
    shutil.copyfile(checked_app(app, build), wheel)
    require(sha(wheel) == expected.wheel, 'candidate_wheel_changed')
    replace_project_wheel(payload / 'runtime', wheel, payload / 'wheels')
    update_derived_metadata(payload, expected.wheel)
    if service is not None:
        for role in ROLES:
            shutil.copyfile(service / ('AccountAccess-' + role), payload / 'bin' / ('AccountAccess-' + role))
        checked_service(payload / 'bin', build)
    return image


def review_window(*, installer=False, build=132, installer_plan=None):
    """Accept only the explicit build-specific button from this checkout."""
    candidate(build)
    if installer and build >= 136:
        release = {136: RELEASE136, 137: RELEASE137, 138: RELEASE138, 139: RELEASE139, 140: RELEASE140, 141: RELEASE141, 142: RELEASE142, 143: RELEASE143, 144: RELEASE144, 145: RELEASE145}[build]
        require(installer_plan is not None and installer_plan.resolve(strict=True) == installer_plan
                and installer_plan.is_file() and sha(installer_plan) == release.plan,
                'unqualified_signin_installer')
    else:
        require(installer_plan is None, 'unqualified_signin_installer')
    options = []
    expected = f'APPROVED_ACCOUNT_ACCESS_{build}\n'.encode('ascii')
    if installer:
        predecessor = {132: 130, 136: 130, 137: 136, 138: 137, 139: 138, 140: 139, 141: 140, 142: 141, 143: 142, 144: 143, 145: 144}[build]
        options.append(f'--installer-{predecessor}-to-{build}')
        expected = f'APPROVED_INSTALLER_{predecessor}_TO_{build}\n'.encode('ascii')
    elif build >= 136:
        options.append(f'--app-{build}')
    return native_decision(options, expected)


def native_decision(options, expected):
    source = ROOT / 'scripts/PublisherReview.swift'
    require(source.resolve(strict=True) == source and source.is_file(), 'publisher_review_source_required')
    command(['git', 'ls-files', '--error-unmatch', '--', source.relative_to(ROOT)], cwd=ROOT)
    argv = ['/usr/bin/xcrun', 'swift', str(source), *options]
    result = subprocess.run(argv, cwd=ROOT,
                            stdin=subprocess.DEVNULL, capture_output=True,
                            env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(Path.home()),
                                 'LANG': 'en_US.UTF-8'})
    if result.returncode == 2:
        return False
    require(result.returncode == 0 and result.stdout == expected,
            'publisher_review_failed')
    return True


CAMERA = {'com.apple.security.device.camera': True}


def app_permissions(build):
    """From 145 the app may use the camera, to read an authenticator export that its owner holds up."""
    return ['--entitlements', ROOT / 'macos/AccountAccess.entitlements'] if build >= 145 else []


def check_app_permissions(app):
    """Only the app itself has the camera permission, with its reason, and nothing has any other."""
    require(plistlib.loads((app / 'Contents/Info.plist').read_bytes()).get('NSCameraUsageDescription'), 'camera_reason_required')
    for program, expected in ((app, CAMERA), (app / 'Contents/MacOS/AccountAccessBackground', {})):
        signed = command(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', program]).stdout
        require((plistlib.loads(signed) if signed else {}) == expected, 'unexpected_app_permissions')


def sign_image(image, revision, build=132, *, reuse_baseline=False):
    expected = candidate(build)
    _, dependency = dependency_image(build, reuse_baseline)
    payload = image / SUPPORT
    app = payload / 'owner.app'
    checked_app(app, build)
    sign = ['/usr/bin/codesign', '--force', '--options', 'runtime', '--timestamp', '--sign', IDENTITY]
    command([*sign, '--identifier', IDENTIFIER + '.background', app / 'Contents/MacOS/AccountAccessBackground'])
    command([*sign, *app_permissions(build), app])
    if build >= 145:
        check_app_permissions(app)
    command(['/usr/bin/codesign', '--verify', '--deep', '--strict', '--all-architectures', app])
    identity_path = payload / 'package-identity.json'
    identity = json.loads(identity_path.read_bytes())
    owner = signature(app, IDENTIFIER)
    require(owner['team'] == 'WBULD6N4NQ', 'unexpected_owner_publisher')
    identity['signatures']['owner'] = owner
    if service_programs(build):
        checked_service(payload / 'bin', build)
        for role in ROLES:
            program = payload / 'bin' / ('AccountAccess-' + role)
            command([*sign, '--identifier', IDENTIFIER + '.' + role, program])
            command(['/usr/bin/codesign', '--verify', '--strict', '--all-architectures', program])
            peer = signature(program, IDENTIFIER + '.' + role)
            require(peer['team'] == 'WBULD6N4NQ', 'unexpected_service_publisher')
            if role != 'installerverify':
                identity['signatures'][role] = peer
        check_service_actions(payload / 'bin/AccountAccess-broker')
        check_service_starts(payload / 'bin')
    identity_path.write_text(json.dumps(identity, sort_keys=True) + '\n')
    audit = audit_payload([app, payload / 'python', payload / 'runtime', payload / 'browsers', payload / 'bin'],
                          sorted((payload / 'wheels').glob('*.whl')), 'arm64', command, development=False)
    require(audit['publisher_signatures_verified'] is True, 'publisher_audit_failed')
    raw = manifest(image, '0.8.0', 'arm64')
    baseline = RELEASE144 if build == 145 else RELEASE143 if build == 144 else RELEASE142 if build == 143 else RELEASE141 if build == 142 else RELEASE140 if build == 141 else RELEASE139 if build == 140 else RELEASE138 if build == 139 else RELEASE137 if build == 138 else RELEASE136 if build == 137 else RELEASE130
    report = dict(status='TARGET_IMAGE_QUALIFIED', owner_app_build=build, source_image_build=int(baseline.number),
                  base_manifest_sha256=baseline.after, dependency_manifest_sha256=dependency.after,
                  manifest_sha256=hashlib.sha256(raw).hexdigest(), builder_commit=revision,
                  target_source_commit=expected.program, owner_source_commit=expected.program,
                  native_source_commit=expected.program if service_programs(build) else RELEASE131.target_source, project_wheel_sha256=expected.wheel,
                  filelock_version=FILELOCK_AFTER, filelock_wheel_sha256=FILELOCK_PATCHED,
                  native_audit=audit, native_dependency_bytes_unchanged=True, jit_roles=sorted(JIT_ROLES),
                  publisher_sandboxed_browser_execution=True, installed_paths_changed=False,
                  account_data_used=False)
    if service_programs(build):
        report.update(service_programs_replaced=True, reviewed_service_programs=dict(zip(ROLES, service_programs(build), strict=True)))
    return raw, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=int, choices=(132, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145), default=132)
    parser.add_argument('--sign', action='store_true', help='publisher only, requires local confirmation')
    parser.add_argument('--review-window', action='store_true', help='show the publisher a native approval dialog')
    parser.add_argument('--reuse-baseline', action='store_true',
                        help='use the verified build 136 program image for build 137 dependencies')
    args = parser.parse_args()
    if args.reuse_baseline and args.build != 137:
        parser.error('--reuse-baseline requires build 137')
    if args.review_window and not args.sign:
        parser.error('--review-window requires --sign')
    if args.build >= 136 and args.sign and not args.review_window:
        parser.error(f'build {args.build} signing requires --review-window')
    require(sys.platform == 'darwin' and os.getuid() == os.geteuid() != 0, 'ordinary_mac_required')
    expected = candidate(args.build)
    revision = publisher_revision() if args.sign else None
    output = ROOT / f'dist/agent-signin-release{args.build}'
    require(output.resolve(strict=True) == output and output.stat().st_uid == os.getuid()
            and stat.S_IMODE(output.stat().st_mode) == 0o700, 'private_build_directory_required')
    previous = ROOT / 'dist/harel-sms-release131'
    source_app = output / 'candidate/Account Access.app'
    if args.build == 132:
        checked_app(source_app)
    else:
        checked_app(source_app, args.build)
    if args.build == 145:
        installed = ROOT / 'dist/agent-signin-release144/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE144.after)
    elif args.build == 144:
        installed = ROOT / 'dist/agent-signin-release143/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE143.after)
    elif args.build == 143:
        installed = ROOT / 'dist/agent-signin-release142/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE142.after)
    elif args.build == 142:
        installed = ROOT / 'dist/agent-signin-release141/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE141.after)
    elif args.build == 141:
        installed = ROOT / 'dist/agent-signin-release140/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE140.after)
    elif args.build == 140:
        installed = ROOT / 'dist/agent-signin-release139/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE139.after)
    elif args.build == 139:
        installed = ROOT / 'dist/agent-signin-release138/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE138.after)
    elif args.build == 138:
        installed = ROOT / 'dist/agent-signin-release137/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE137.after)
    elif args.build == 137:
        installed = ROOT / 'dist/agent-signin-release136/publisher'
        checked_image(installed / 'target-image', installed / 'target-manifest.json', RELEASE136.after)
    else:
        checked_image(previous / 'base-image', previous / 'base-manifest.json', RELEASE130.after)
    donor, dependency = dependency_image(args.build, args.reuse_baseline)
    if not args.reuse_baseline and args.build < 138:
        checked_image(donor, donor.parent / 'target-manifest.json', dependency.after)
    print(f'Verified the predecessor and build {dependency.number} dependency image.', flush=True)
    sources = ['account_access', 'macos', 'tests/test_verification_journey.py']
    if args.build >= 137:
        sources.extend(['tests/conftest.py', 'tests/test_phone_recovery.py', 'tests/test_harel_sms_setup.py',
                        'tests/test_harel_setup.py', 'tests/test_harel_protocol.py',
                        'tests/test_direct_sms_transport.py', 'tests/test_identity_contact_login.py'])
    if args.build >= 139:
        sources.extend(['tests/test_website_rules.py', 'tests/test_website_login.py', 'tests/websites.py'])
    if args.build >= 141:
        sources.append('tests/test_website_phone.py')
    if args.build >= 138:
        sources.extend(['tests/test_standard_site.py', 'tests/test_standard_site_journey.py',
                        'tests/test_authenticator_import.py', 'tests/test_signin_restart.py',
                        'scripts/install_site_signin.py'])
    require(subprocess.run(['git', 'diff', '--quiet', expected.program, '--', *sources], cwd=ROOT).returncode == 0,
            'unexpected_program_changes')
    service = [checked_service(output / 'service', args.build)] if args.build >= 141 else []
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        scratch = Path(temporary)
        image = prepare(scratch, donor, source_app, args.build, *service)
        tested = manifest(image, '0.8.0', 'arm64') if args.sign else None
        print('Checking the packaged browser and sign-in methods.', flush=True)
        check_runtime(image / SUPPORT, scratch)
        if args.build >= 137:
            check_recovery(image / SUPPORT, scratch)
        if args.build >= 138:
            check_standard_sites(image / SUPPORT, scratch)
        if args.build >= 139:
            check_websites(image / SUPPORT, scratch, args.build)
        if not args.sign:
            return
        destination = output / 'publisher'
        require(not os.path.lexists(destination), 'publisher_output_exists')
        # Test subprocesses may have written bytecode. Never sign the exercised copy.
        stage = scratch / 'release'
        stage.mkdir(mode=0o700)
        target = prepare(stage, donor, source_app, args.build, *service)
        if args.review_window:
            preassembled_inventory(target, tested)
            require(publisher_revision() == revision, 'publisher_revision_changed')
            print('Ready for local publisher review. No signature has been applied.', flush=True)
            approved = review_window(build=args.build)
        else:
            approved = input('Sign the build 132 Mac app with Developer ID? Type SIGN to continue: ') == 'SIGN'
        require(approved, 'publisher_cancelled')
        preassembled_inventory(target, tested)
        require(publisher_revision() == revision, 'publisher_revision_changed')
        raw, report = sign_image(target, revision, args.build, reuse_baseline=args.reuse_baseline)
        result = scratch / 'verified'
        result.mkdir(mode=0o700)
        target.rename(result / 'target-image')
        (result / 'target-manifest.json').write_bytes(raw)
        (result / 'target-qualification.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        require(not os.path.lexists(destination), 'publisher_output_exists')
        result.rename(destination)
        print('Signed target image verified. Installer preparation and notarization are separate.')


if __name__ == '__main__':
    main()

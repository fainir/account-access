"""Check the exact 137 to 138 package using synthetic public manifests only."""

from dataclasses import replace
import json
import os
import plistlib
from types import SimpleNamespace
from uuid import uuid4

import pytest

from scripts import check_signin_upgrade as check


@pytest.mark.parametrize('root', [check.probe.BASE / 'owner.app', check.probe.APP])
def test_preflight_stops_if_the_owner_app_is_still_running(monkeypatch, root):
    def process_list(argv, *, timeout):
        assert argv == ['/bin/ps', '-axww', '-o', 'comm=']
        return b'/sbin/launchd\n' + os.fsencode(root / 'Contents/MacOS/AccountAccess') + b'\n'

    monkeypatch.setattr(check, 'checked', process_list)
    with pytest.raises(ValueError, match='Quit Account Access'):
        check.check_owner_closed()


def test_preflight_accepts_the_broker_and_refuses_an_empty_process_list(monkeypatch):
    processes = os.fsencode(check.probe.BASE / 'bin/AccountAccess-broker') + b'\n'
    monkeypatch.setattr(check, 'checked', lambda *args, **kwargs: processes)
    check.check_owner_closed()
    processes = b''
    with pytest.raises(ValueError, match='process_list_unavailable'):
        check.check_owner_closed()


def test_automatic_setup_uses_only_the_137_predecessor():
    release = check.builder.RELEASES['138']
    assert release is check.RELEASE138
    assert release.number == '138' and release.predecessor_build == 137
    assert release.before == check.RELEASE137.after
    assert release.after != release.before
    assert release.plan not in (check.RELEASE136.plan, check.RELEASE137.plan)


def test_website_signin_uses_only_the_138_predecessor():
    release = check.builder.RELEASES['139']
    assert release is check.RELEASE139 and release.predecessor_build == 138
    assert release.before == check.RELEASE138.after != release.after
    assert release.plan not in (check.RELEASE136.plan, check.RELEASE137.plan, check.RELEASE138.plan)


def test_service_update_uses_only_the_140_predecessor():
    release = check.builder.RELEASES['141']
    assert release is check.RELEASE141 and release.predecessor_build == 140
    assert release.before == check.RELEASE140.after != release.after


def test_service_response_uses_only_the_141_predecessor():
    release = check.builder.RELEASES['142']
    assert release is check.RELEASE142 and release.predecessor_build == 141
    assert release.before == check.RELEASE141.after != release.after


def test_second_step_uses_only_the_142_predecessor():
    release = check.builder.RELEASES['143']
    assert release is check.RELEASE143 and release.predecessor_build == 142
    assert release.before == check.RELEASE142.after != release.after


def test_owner_check_uses_only_the_143_predecessor():
    release = check.builder.RELEASES['144']
    assert release is check.RELEASE144 and release.predecessor_build == 143
    assert release.before == check.RELEASE143.after != release.after


def test_authenticator_uses_only_the_144_predecessor():
    release = check.builder.RELEASES['145']
    assert release is check.RELEASE145 and release.predecessor_build == 144
    assert release.before == check.RELEASE144.after != release.after


def test_website_import_uses_only_the_139_predecessor():
    release = check.builder.RELEASES['140']
    assert release is check.RELEASE140 and release.predecessor_build == 139
    assert release.before == check.RELEASE139.after != release.after
    assert release.plan not in (check.RELEASE136.plan, check.RELEASE137.plan, check.RELEASE138.plan, check.RELEASE139.plan)


@pytest.mark.parametrize('after', [False, True])
def test_138_cli_checks_the_expected_build_before_service_inspection(monkeypatch, tmp_path, after):
    package = tmp_path / 'fixture.pkg'
    base = tmp_path / 'support'
    info = base / 'owner.app/Contents/Info.plist'
    info.parent.mkdir(parents=True)
    # Deliberately show the opposite phase. No system tool or installed path may be used.
    info.write_bytes(plistlib.dumps({'CFBundleVersion': '137' if after else '138'}))
    argv = ['check', str(package), '--target', '138']
    if after:
        argv.extend(['--after', str(uuid4()), '1', '2'])
    monkeypatch.setattr(check.sys, 'argv', argv)
    monkeypatch.setattr(check, 'sys', SimpleNamespace(platform='darwin'))
    monkeypatch.setattr(check, 'os', SimpleNamespace(getuid=lambda: 501, geteuid=lambda: 501))
    monkeypatch.setattr(check.probe, 'BASE', base)
    monkeypatch.setattr(check.probe, 'APP', tmp_path / 'app')
    monkeypatch.setattr(check, 'check_files', lambda *_: (1, 2))
    monkeypatch.setattr(check, 'checked', lambda *_: pytest.fail('unexpected system call'))

    def manifest(path, phase, *, target):
        assert path == package and phase is after and target == '138'
        return {}

    monkeypatch.setattr(check, 'package_manifest', manifest)
    with pytest.raises(ValueError, match='wrong_installed_build'):
        check.main()


@pytest.mark.parametrize('after', [False, True])
def test_public_manifest_must_match_the_138_plan_and_install_phase(monkeypatch, tmp_path, after):
    package = tmp_path / 'synthetic.pkg'
    package.write_bytes(b'fixture')
    builder = check.builder
    resources = {
        'RuntimeUpgradePlan.json': b'fixture 137 to 138',
        'BaseManifest.json': json.dumps({'roots': {'137': {}}}).encode(),
        'TargetManifest.json': json.dumps({'roots': {'138': {}}}).encode(),
    }
    release = replace(check.RELEASE138, plan=builder.digest(resources['RuntimeUpgradePlan.json']),
                      before=builder.digest(resources['BaseManifest.json']),
                      after=builder.digest(resources['TargetManifest.json']))
    monkeypatch.setattr(check, 'RELEASE138', release)

    def verify(command, path, selected):
        assert path == package and selected is release
        return builder.file_digest(path)

    def expand(argv, **kwargs):
        assert argv[:3] == ['/usr/sbin/pkgutil', '--expand-full', package]
        scripts = argv[-1] / 'Scripts'
        scripts.mkdir(parents=True)
        for name in builder.RESOURCE_NAMES:
            if name == 'TargetImage':
                (scripts / name).mkdir()
            else:
                (scripts / name).write_bytes(resources.get(name, b'fixture'))

    monkeypatch.setattr(builder, 'verify_notarized_installer', verify)
    monkeypatch.setattr(check, 'checked', expand)
    assert check.package_manifest(package, after, target='138') == {'138' if after else '137': {}}
    with monkeypatch.context() as patch:
        patch.setitem(resources, 'RuntimeUpgradePlan.json', b'fixture 136 to 137')
        with pytest.raises(ValueError, match='wrong_update_plan'):
            check.package_manifest(package, after, target='138')
    resources['BaseManifest.json'], resources['TargetManifest.json'] = (
        resources['TargetManifest.json'], resources['BaseManifest.json'])
    with pytest.raises(ValueError, match='wrong_public_manifest'):
        check.package_manifest(package, after, target='138')

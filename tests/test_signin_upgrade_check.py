"""Run the public file and reboot checks on temporary synthetic trees only."""
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from scripts import check_signin_upgrade as check


@pytest.fixture
def layout(tmp_path):
    base = tmp_path.resolve() / 'support'
    binary = base / 'owner.app' / 'app'
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b'synthetic')
    for folder in [base, binary.parent]:
        folder.chmod(0o755)
    binary.chmod(0o755)
    (base / 'private-fixture').mkdir()
    alias = tmp_path / 'App'
    alias.symlink_to('support/owner.app')
    directory = {'kind': 'directory', 'mode': 0o755}
    roots = {
        str(check.probe.BASE): {
            '': directory, 'owner.app': directory,
            'owner.app/app': {'kind': 'file', 'size': 9, 'mode': 0o755,
                              'sha256': hashlib.sha256(b'synthetic').hexdigest()}},
        str(check.probe.APP): {'': {'kind': 'symlink', 'target': 'support/owner.app'}}}
    return base, alias, roots, os.getuid()


def test_public_check_ignores_private_namespaces_and_preserves_alias_identity(layout, monkeypatch):
    base, alias, _, _ = layout
    visited = []
    original = os.listdir

    def listing(path):
        visited.append(path)
        return original(path)

    monkeypatch.setattr(os, 'listdir', listing)
    assert check.check_files(*layout) == (base.stat().st_ino, alias.lstat().st_ino)
    assert visited == [base / 'owner.app']


@pytest.mark.parametrize('fault', ['wrong_bytes', 'mode', 'extra', 'link', 'redirect', 'hardlink', 'owner'])
def test_changed_files_cannot_qualify(layout, fault):
    base, alias, roots, uid = layout
    binary = base / 'owner.app' / 'app'
    if fault == 'wrong_bytes':
        binary.write_bytes(b'incorrect')
    elif fault == 'mode':
        binary.chmod(0o777)
    elif fault == 'extra':
        (binary.parent / 'extra').touch()
    elif fault == 'link':
        alias.unlink()
        alias.symlink_to('support/private-fixture')
    elif fault == 'redirect':
        binary.parent.rename(base / 'original')
        binary.parent.symlink_to('original')
    elif fault == 'hardlink':
        (base / 'other').hardlink_to(binary)
    else:
        uid += 1
    with pytest.raises(ValueError):
        check.check_files(base, alias, roots, uid)


def test_replaced_link_during_scan_is_rejected(layout, monkeypatch):
    _, alias, _, _ = layout
    original = check._file

    def moved(path, info):
        alias.rename(alias.with_name('old'))
        alias.symlink_to('support/owner.app')
        return original(path, info)

    monkeypatch.setattr(check, '_file', moved)
    with pytest.raises(ValueError, match='installation_roots_replaced'):
        check.check_files(*layout)


def test_restart_must_change_boot_session_and_preserve_both_roots():
    old, new = uuid4(), uuid4()
    prior = (str(old).upper(), '11', '22')
    check.check_restart(prior, new, (11, 22))
    for boot, roots in [(old, (11, 22)), (new, (11, 33)), (new, (33, 22))]:
        with pytest.raises(ValueError):
            check.check_restart(prior, boot, roots)


def test_stable_but_unrelated_program_fails(monkeypatch):
    result = SimpleNamespace(stdout=b'\tprogram = /another/application\n\tstate = running\n\tpid = 1\n')
    monkeypatch.setattr(check.subprocess, 'run', lambda *args, **kwargs: result)
    with pytest.raises(ValueError, match='wrong_broker_program'):
        check.check_service('fixture', ['fixture'])


@pytest.mark.parametrize('after', [False, True])
def test_manifest_must_be_pinned_before_any_installed_paths_are_checked(tmp_path, monkeypatch, after):
    package = tmp_path / 'candidate.pkg'
    package.write_bytes(b'fixture')
    monkeypatch.setattr(check.builder, 'verify_notarized_installer',
                        lambda *args: check.builder.file_digest(package))

    def expand(argv, **kwargs):
        assert argv[:3] == ['/usr/sbin/pkgutil', '--expand-full', package]
        scripts = Path(argv[3]) / 'Scripts'
        scripts.mkdir(parents=True)
        for item in check.builder.RESOURCE_NAMES:
            if item == 'TargetImage':
                (scripts / item).mkdir()
            else:
                (scripts / item).write_bytes(b'other manifest' if item.endswith('Manifest.json') else b'plan')

    monkeypatch.setattr(check, 'checked', expand)
    release = SimpleNamespace(plan=check.builder.digest(b'plan'), before='a' * 64, after='b' * 64)
    monkeypatch.setattr(check, 'RELEASE136', release)
    with pytest.raises(ValueError, match='wrong_public_manifest'):
        check.package_manifest(package, after)

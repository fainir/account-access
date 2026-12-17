"""No native signing, publisher prompt or external submission is run here."""
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import review_first_installer as first


@pytest.fixture
def qualified_package(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setattr(first, 'STAGE', root)
    source = root / first.UNSIGNED
    source.parent.mkdir(mode=0o700)
    source.write_bytes(b'qualified')
    monkeypatch.setattr(first, 'EXPECTED', first.file_digest(source))
    return source


@pytest.fixture
def stage(qualified_package, monkeypatch):
    monkeypatch.setattr(first.publisher, 'publisher_revision', lambda: 'clean')
    monkeypatch.setattr(first, 'expanded', lambda path, digest: {'verified': True})
    monkeypatch.setattr(first.publisher, 'native_decision', lambda *_: pytest.fail('unexpected prompt'))
    monkeypatch.setattr(first, 'checked', lambda args, **kw: None if args[0] == 'git'
                        else pytest.fail('unexpected tool'))
    return qualified_package


@pytest.mark.parametrize('problem', ['changed', 'symlink', 'hardlink', 'writable'])
def test_changed_or_aliased_input_stops_before_review(stage, problem):
    other = stage.with_name('other')
    if problem == 'changed':
        stage.write_bytes(b'other')
    elif problem == 'symlink':
        stage.rename(other)
        stage.symlink_to(other)
    elif problem == 'hardlink':
        os.link(stage, other)
    else:
        stage.chmod(0o666)
    with pytest.raises(ValueError, match='unqualified_first_installer'):
        first.sign_and_submit(stage)


@pytest.mark.parametrize('problem', ['cancel', 'changed', 'revision'])
def test_rechecks_approval_and_reviewed_inputs(stage, monkeypatch, problem):
    def review(options, expected):
        assert (options, expected) == (['--fresh-136'], b'APPROVED_FRESH_INSTALLER_136\n')
        if problem == 'changed':
            stage.write_bytes(b'other')
        if problem == 'revision':
            monkeypatch.setattr(first.publisher, 'publisher_revision', lambda: 'changed')
        return problem != 'cancel'

    monkeypatch.setattr(first.publisher, 'native_decision', review)
    error = {'cancel': 'publisher_cancelled', 'changed': 'unqualified_first_installer',
             'revision': 'publisher_revision_changed'}
    with pytest.raises(ValueError, match=error[problem]):
        first.sign_and_submit(stage)


@pytest.mark.parametrize('reply', [b'APPROVED_INSTALLER_130_TO_136\n', b'APPROVED_ACCOUNT_ACCESS_136\n',
                                   b'APPROVED_FRESH_INSTALLER_136\nextra\n', b''])
def test_existing_decisions_never_approve_first_install(monkeypatch, reply):
    def dialog(args, **kwargs):
        assert args[-1] == '--fresh-136'
        return SimpleNamespace(stdout=reply, returncode=0)

    monkeypatch.setattr(first.publisher, 'command', lambda *a, **kw: None)
    monkeypatch.setattr(first.publisher.subprocess, 'run', dialog)
    with pytest.raises(ValueError, match='publisher_review_failed'):
        first.publisher.native_decision(['--fresh-136'], b'APPROVED_FRESH_INSTALLER_136\n')


@pytest.mark.parametrize('problem', ['different_publisher', 'different_files', 'wrong_archive', None])
def test_only_checked_package_is_submitted_once(stage, monkeypatch, problem):
    events = []

    def tool(args, **kw):
        if args[0] == 'git':
            return
        if args[0] == '/usr/bin/productsign':
            assert args[1:3] == ['--sign', first.installer.INSTALLER_IDENTITY]
            assert args[3].read_bytes() == stage.read_bytes()
            events.append('sign')
            args[4].write_bytes(b'signed')
        else:
            assert args[:2] == ['/usr/sbin/pkgutil', '--check-signature']
            leaf = 'other' if problem == 'different_publisher' else first.installer.INSTALLER_IDENTITY
            return ('1. ' + leaf).encode('ascii')

    def prepare(task, signed, team):
        assert team == first.installer.TEAM
        events.append('prepare')
        task.state_path.write_bytes(b'prepared')
        return {'archive_sha256': 'other' if problem == 'wrong_archive' else first.file_digest(signed)}

    def submit(task, profile):
        assert profile == first.installer.NOTARY_PROFILE
        events.append('submit')
        return {'status': 'SUBMITTED'}

    monkeypatch.setattr(first, 'checked', tool)
    monkeypatch.setattr(first.publisher, 'native_decision', lambda *_: True)
    monkeypatch.setattr(first.PackageNotarization, 'prepare', prepare)
    monkeypatch.setattr(first.PackageNotarization, 'submit', submit)
    if problem == 'different_files':
        monkeypatch.setattr(first, 'expanded', lambda path, digest: path.read_bytes())
    if problem:
        message = {'different_publisher': 'unexpected_installer_publisher',
                   'different_files': 'first_installer_contents_changed',
                   'wrong_archive': 'first_installer_submission_changed'}
        with pytest.raises(ValueError, match=message[problem]):
            first.sign_and_submit(stage)
        assert events == (['sign', 'prepare'] if problem == 'wrong_archive' else ['sign'])
    else:
        assert first.sign_and_submit(stage) == 'SUBMITTED'
        assert events == ['sign', 'prepare', 'submit']
    monkeypatch.setattr(first.publisher, 'native_decision', lambda *_: pytest.fail('repeated review'))
    error = 'use_notary_status' if 'prepare' in events else 'use_verify_signed'
    with pytest.raises(ValueError, match=error):
        first.sign_and_submit(stage)


@pytest.mark.parametrize('option', [[], ['--verify-signed']])
def test_inspection_never_signs_or_submits(stage, monkeypatch, option):
    monkeypatch.setattr(first.sys, 'platform', 'darwin')
    monkeypatch.setattr(first.sys, 'argv', ['review', *option])
    monkeypatch.setattr(first, 'PackageNotarization', lambda *_: pytest.fail('unexpected notary'))
    monkeypatch.setattr(first.os, 'umask', lambda *_: None)
    if option:
        signed = first.STAGE / first.WORK / first.SIGNED
        signed.parent.mkdir(mode=0o700)
        signed.write_bytes(b'signed')
        calls = []

        def check(args):
            calls.append(args)
            return ('1. ' + first.installer.INSTALLER_IDENTITY).encode()

        monkeypatch.setattr(first, 'checked', check)
    first.main()
    if option:
        assert calls == [['/usr/sbin/pkgutil', '--check-signature', signed]]


def test_inspection_checks_the_manifest_and_expanded_package(qualified_package, monkeypatch):
    stage = qualified_package

    def expand(args, **kwargs):
        assert args[:3] == ['/usr/sbin/pkgutil', '--expand-full', stage]
        manifest = Path(args[-1]) / 'payload.pkg/Scripts/RecoveryManifest.json'
        manifest.parent.mkdir(parents=True)
        manifest.write_bytes(b'another image')

    monkeypatch.setattr(first, 'checked', expand)
    with pytest.raises(ValueError, match='wrong_first_install_image'):
        first.expanded(stage, first.EXPECTED)
    with pytest.raises(ValueError, match='installer_changed_during_expansion'):
        first.expanded(stage, 'other')

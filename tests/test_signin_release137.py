"""Offline regression tests for the SMS recovery app. No live signing or dialogs."""

from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as publisher


def test_previous_app_or_installer_cannot_use_the_recovery_approval(tmp_path, monkeypatch):
    previous = publisher.candidate(136)
    current = publisher.candidate(137)
    assert all(old != new for old, new in zip(previous, current, strict=True))
    monkeypatch.setattr(publisher, 'inventory_digest', lambda _: previous.owner)
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: pytest.fail('unexpected native tool'))
    with pytest.raises(ValueError, match='unreviewed_signin_app'):
        publisher.checked_app(tmp_path.resolve(), 137)
    with pytest.raises(ValueError, match='unqualified_signin_installer'):
        publisher.review_window(installer=True, build=137)


@pytest.mark.parametrize('output, status, decision', [
    (b'APPROVED_ACCOUNT_ACCESS_136\n', 0, None),
    (b'APPROVED_INSTALLER_130_TO_136\n', 0, None),
    (b'APPROVED_ACCOUNT_ACCESS_137\n', 2, False),
    (b'APPROVED_ACCOUNT_ACCESS_137\nextra\n', 0, None),
    (b'APPROVED_ACCOUNT_ACCESS_137\n', 0, True),
])
def test_specific_review_required(monkeypatch, output, status, decision):
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: None)

    def dialog(argv, **opts):
        assert argv == ['/usr/bin/xcrun', 'swift', str(publisher.ROOT / 'scripts/PublisherReview.swift'),
                        '--app-137']
        assert opts['stdin'] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher.subprocess, 'run', dialog)
    if decision is None:
        with pytest.raises(ValueError, match='publisher_review_failed'):
            publisher.review_window(build=137)
    else:
        assert publisher.review_window(build=137) is decision


def test_text_input_cannot_authorize_signing(monkeypatch):
    monkeypatch.setattr(publisher.sys, 'argv', ['builder', '--build', '137', '--sign'])
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: pytest.fail('unexpected signing'))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


@pytest.mark.parametrize('result', [b'', b'1 passed in 1.02s\n', b'9 passed, 1 skipped in 12.34s\n',
                                    b'10 passed in 12.33s\nunexpected\n'])
def test_incomplete_packaged_phone_tests_cannot_open_review(tmp_path, monkeypatch, result):
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: SimpleNamespace(stdout=result))
    with pytest.raises(ValueError, match='incomplete_phone_recovery'):
        publisher.check_recovery(tmp_path / 'payload', tmp_path)


@pytest.mark.parametrize('failure', ['baseline', 'source', 'recovery', 'cancelled'])
def test_review_requires_correct_base_and_packaged_recovery(tmp_path, monkeypatch, failure):
    root = tmp_path.resolve()
    out = root / 'dist/agent-signin-release137'
    out.mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(publisher, 'ROOT', root)
    monkeypatch.setattr(publisher.sys, 'argv', ['builder', '--build', '137', '--sign', '--review-window'])
    monkeypatch.setattr(publisher.sys, 'platform', 'darwin')
    monkeypatch.setattr(publisher.os, 'getuid', lambda: 501)
    monkeypatch.setattr(publisher.os, 'geteuid', lambda: 501)
    original = Path.stat

    def owned(path, *args, **kwargs):
        if path == out:
            return SimpleNamespace(st_uid=501, st_mode=stat.S_IFDIR | 0o700)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'stat', owned)
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: 'checkout')
    def source_check(argv, **kwargs):
        assert argv[:5] == ['git', 'diff', '--quiet', publisher.candidate(137).program, '--']
        assert {'tests/conftest.py', 'tests/test_phone_recovery.py', 'tests/test_harel_sms_setup.py',
                'tests/test_harel_setup.py', 'tests/test_harel_protocol.py'} <= set(argv[5:])
        return SimpleNamespace(returncode=int(failure == 'source'))

    monkeypatch.setattr(publisher.subprocess, 'run', source_check)
    monkeypatch.setattr(publisher, 'checked_app', lambda app, build: None)
    monkeypatch.setattr(publisher, 'manifest', lambda *a: b'checked')
    monkeypatch.setattr(publisher, 'preassembled_inventory', lambda *a: None)
    monkeypatch.setattr(publisher, 'sign_image', lambda *a: pytest.fail('must never sign'))
    monkeypatch.setattr(publisher, 'prepare', lambda scratch, *a: scratch / 'image')
    seen = []

    def image(folder, receipt, expected):
        assert receipt == folder.parent / 'target-manifest.json'
        if not seen:
            assert folder == root / 'dist/agent-signin-release136/publisher/target-image'
            assert expected == publisher.RELEASE136.after
            if failure == 'baseline':
                raise ValueError('bad_baseline')
            seen.append('baseline')
        else:
            assert folder == root / 'dist/harel-sms-release131/target-image'
            assert expected == publisher.RELEASE131.after
            seen.append('dependencies')

    def recovery(payload, scratch):
        assert payload == scratch / 'image' / publisher.SUPPORT
        if failure == 'recovery':
            raise ValueError('failed_recovery')
        seen.append('recovery')

    def cancel(*, build):
        assert build == 137 and seen == ['baseline', 'dependencies', 'journey', 'recovery']
        return False

    monkeypatch.setattr(publisher, 'checked_image', image)
    monkeypatch.setattr(publisher, 'check_runtime', lambda *a: seen.append('journey'))
    monkeypatch.setattr(publisher, 'check_recovery', recovery)
    monkeypatch.setattr(publisher, 'review_window', cancel)
    expected = {'baseline': 'bad_baseline', 'source': 'unexpected_program_changes',
                'recovery': 'failed_recovery', 'cancelled': 'publisher_cancelled'}
    with pytest.raises(ValueError, match=expected[failure]):
        publisher.main()
    assert not list(out.iterdir())

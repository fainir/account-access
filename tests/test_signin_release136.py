"""Offline publisher checks. Never open a real dialog, sign, or install an app."""

from pathlib import Path
import plistlib
from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as publisher


def test_old_and_unreviewed_releases_cannot_select_the_new_signing_path(tmp_path, monkeypatch):
    previous = publisher.candidate(132)
    current = publisher.candidate(136)
    assert previous == (publisher.PROGRAM, publisher.WHEEL, publisher.OWNER)
    assert all(old != new for old, new in zip(previous, current, strict=True))
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: pytest.fail('unexpected native tool'))
    monkeypatch.setattr(publisher, 'inventory_digest', lambda app: previous.owner)
    with pytest.raises(ValueError, match='unreviewed_signin_app'):
        publisher.checked_app(tmp_path.resolve(), 136)
    with pytest.raises(ValueError, match='unknown_signin_build'):
        publisher.review_window(build=135)
    with pytest.raises(ValueError, match='unqualified_signin_installer'):
        publisher.review_window(build=136, installer=True)


@pytest.mark.parametrize('reply, status, decision', [
    (b'APPROVED_ACCOUNT_ACCESS_132\n', 0, None),
    (b'APPROVED_INSTALLER_130_TO_132\n', 0, None),
    (b'APPROVED_ACCOUNT_ACCESS_136\n', 2, False),
    (b'APPROVED_ACCOUNT_ACCESS_136\n', 1, None),
    (b'APPROVED_ACCOUNT_ACCESS_136\nextra\n', 0, None),
    (b'APPROVED_ACCOUNT_ACCESS_136\n', 0, True),
])
def test_review_is_only_for_the_new_app(monkeypatch, reply, status, decision):
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: None)

    def dialog(argv, **opts):
        assert argv == ['/usr/bin/xcrun', 'swift', str(publisher.ROOT / 'scripts/PublisherReview.swift'),
                        '--app-136']
        assert opts['stdin'] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=status, stdout=reply)

    monkeypatch.setattr(publisher.subprocess, 'run', dialog)
    if decision is None:
        with pytest.raises(ValueError, match='publisher_review_failed'):
            publisher.review_window(build=136)
    else:
        assert publisher.review_window(build=136) is decision


def test_new_app_requires_matching_packaged_program_before_native_commands(tmp_path, monkeypatch):
    app = tmp_path.resolve() / 'Account Access.app'
    wheel = app / 'Contents/Resources/account_access.whl'
    wheel.parent.mkdir(parents=True)
    wheel.write_bytes(b'fixture')
    info = dict(CFBundleIdentifier=publisher.IDENTIFIER, CFBundleVersion='136',
                AccountAccessSystemInstallationRequired=True, AccountAccessWheelSHA256=publisher.sha(wheel))
    (app / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
    pin = publisher.Candidate('revision', publisher.sha(wheel), publisher.inventory_digest(app))
    monkeypatch.setattr(publisher, 'candidate', lambda build: pin)
    monkeypatch.setattr(publisher, 'verify_program', lambda root, path: 'different')
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: pytest.fail('unexpected native tool'))
    with pytest.raises(ValueError, match='unexpected_program_changes'):
        publisher.checked_app(app, 136)


@pytest.mark.parametrize('options', [['--sign'], ['--review-window']])
def test_new_app_cannot_request_terminal_only_signing(monkeypatch, options):
    monkeypatch.setattr(publisher.sys, 'argv', ['builder', '--build', '136', *options])
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: pytest.fail('must stop before signing'))
    with pytest.raises(SystemExit) as error:
        publisher.main()
    assert error.value.code == 2


@pytest.mark.parametrize('request_review', [False, True])
def test_exercise_new_copy_and_stop_on_cancellation(tmp_path, monkeypatch, request_review):
    root = tmp_path.resolve()
    out = root / 'dist/agent-signin-release136'
    out.mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(publisher, 'ROOT', root)
    monkeypatch.setattr(publisher.sys, 'platform', 'darwin')
    options = ['--sign', '--review-window'] if request_review else []
    monkeypatch.setattr(publisher.sys, 'argv', ['builder', '--build', '136', *options])
    uid = out.stat().st_uid or 501
    monkeypatch.setattr(publisher.os, 'getuid', lambda: uid)
    monkeypatch.setattr(publisher.os, 'geteuid', lambda: uid)
    original = Path.stat

    def stat(path, *args, **kwargs):
        result = original(path, *args, **kwargs)
        return SimpleNamespace(st_uid=uid, st_mode=result.st_mode) if path == out else result

    monkeypatch.setattr(Path, 'stat', stat)
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: 'checkout')
    monkeypatch.setattr(publisher, 'checked_app', lambda app, build: calls.append(('app', build)))
    monkeypatch.setattr(publisher, 'checked_image', lambda *a: None)
    monkeypatch.setattr(publisher, 'manifest', lambda *a: b'fixture')
    monkeypatch.setattr(publisher, 'preassembled_inventory', lambda *a: None)
    monkeypatch.setattr(publisher, 'sign_image', lambda *a: pytest.fail('must never sign'))
    monkeypatch.setattr(publisher, 'check_runtime', lambda *a: calls.append('tested'))
    calls = []

    def git(argv, **kwargs):
        assert argv[:4] == ['git', 'diff', '--quiet', publisher.candidate(136).program]
        return SimpleNamespace(returncode=0)

    def prepare(scratch, donor, source, build):
        assert source == out / 'candidate/Account Access.app'
        calls.append(('copy', build))
        return scratch / 'image'

    def cancel(*, build):
        calls.append(('review', build))
        return False

    monkeypatch.setattr(publisher.subprocess, 'run', git)
    monkeypatch.setattr(publisher, 'prepare', prepare)
    monkeypatch.setattr(publisher, 'review_window', cancel)
    expected = [('app', 136), ('copy', 136), 'tested']
    if request_review:
        with pytest.raises(ValueError, match='publisher_cancelled'):
            publisher.main()
        expected.extend([('copy', 136), ('review', 136)])
    else:
        publisher.main()
    assert calls == expected
    assert not list(out.iterdir())

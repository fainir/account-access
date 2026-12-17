"""Public fixtures only. No signing, keychain access, real installers or accounts."""

import hashlib
import json
from pathlib import Path
import plistlib
from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as signin


@pytest.mark.parametrize('scope', ['complete', 'dependencies'])
def test_wheel_change_refreshes_only_the_applicable_requirements_pins(tmp_path, scope):
    payload = tmp_path.resolve()
    runtime = payload / 'runtime'
    runtime.mkdir()
    (runtime / 'example').write_bytes(b'fixture')
    dependencies = b'example==1'
    requirements = payload / 'package-requirements.txt'
    requirements.write_bytes(dependencies + b'\naccount-access==0.8.0 --hash=sha256:' + b'a' * 64 + b'\n')
    deps_digest = hashlib.sha256(dependencies).hexdigest()
    previous = signin.sha(requirements) if scope == 'complete' else deps_digest
    prep = payload / 'runtime-preparation.json'
    prep.write_text(json.dumps({'prepared_requirements_sha256': previous, 'project_wheel': {
        'filename': 'account_access-0.8.0-py3-none-any.whl', 'sha256': 'a' * 64}}))
    image = payload / 'runtime-image.json'
    image.write_text(json.dumps({'requirements_sha256': previous,
                                 'wheels': [{'name': 'account-access', 'version': '0.8.0'}]}))
    signin.update_derived_metadata(payload, 'b' * 64)
    expected = signin.sha(requirements) if scope == 'complete' else deps_digest
    assert requirements.read_bytes().endswith(b'b' * 64 + b'\n')
    prepared, installed = json.loads(prep.read_bytes()), json.loads(image.read_bytes())
    assert prepared['prepared_requirements_sha256'] == installed['requirements_sha256'] == expected
    assert prepared['project_wheel']['sha256'] == installed['wheels'][0]['sha256'] == 'b' * 64


def test_an_unlisted_sibling_in_the_image_is_rejected(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setattr(signin, 'ROOT', root)
    image = root / 'dist/image'
    image.mkdir(parents=True)
    receipt = root / 'dist/manifest.json'
    receipt.write_bytes(b'fixture')
    (image / 'unexpected').touch()
    with pytest.raises(ValueError, match='qualified_image_mismatch'):
        signin.checked_image(image, receipt, signin.RELEASE130.after)
    with pytest.raises(ValueError, match='preassembled_image_envelope_changed'):
        signin.checked_image(image, receipt, signin.sha(receipt))
    link = root / 'dist/link'
    link.symlink_to(image)
    with pytest.raises(ValueError, match='public_build_copy_required'):
        signin.checked_image(link, receipt, signin.sha(receipt))


@pytest.mark.parametrize('field, value', [('CFBundleVersion', '131'), ('CFBundleIdentifier', 'other'),
                                         ('AccountAccessSystemInstallationRequired', False),
                                         ('AccountAccessWheelSHA256', '0' * 64)])
def test_unbound_owner_stops_before_any_native_command(tmp_path, monkeypatch, field, value):
    app = tmp_path.resolve() / 'Owner.app'
    (app / 'Contents/Resources').mkdir(parents=True)
    wheel = app / 'Contents/Resources/account_access.whl'
    wheel.write_bytes(b'fixture')
    monkeypatch.setattr(signin, 'WHEEL', signin.sha(wheel))
    info = dict(CFBundleIdentifier=signin.IDENTIFIER, CFBundleVersion='132',
                AccountAccessSystemInstallationRequired=True, AccountAccessWheelSHA256=signin.WHEEL)
    info[field] = value
    (app / 'Contents/Info.plist').write_bytes(plistlib.dumps(info))
    monkeypatch.setattr(signin, 'OWNER', signin.inventory_digest(app))
    monkeypatch.setattr(signin, 'command', lambda *a, **k: pytest.fail('invoked native tool'))
    with pytest.raises(ValueError, match='unbound_signin_app'):
        signin.checked_app(app)
    wheel.write_bytes(b'changed')
    with pytest.raises(ValueError, match='unreviewed_signin_app'):
        signin.checked_app(app)


def test_offline_probe_requires_all_modes_and_an_isolated_runtime(tmp_path, monkeypatch):
    commands = []

    def run(argv, **kwargs):
        commands.append(argv)
        assert Path(argv[0]) == tmp_path / 'runtime/bin/python' and argv[1:4] == ['-I', '-B', '-c']
        assert kwargs['env']['HOME'] == str(tmp_path / 'home')
        assert kwargs['env']['PLAYWRIGHT_BROWSERS_PATH'] == str(tmp_path / 'browsers')
        assert set(kwargs['env']) == {'HOME', 'PATH', 'LANG', 'PLAYWRIGHT_BROWSERS_PATH'}
        return SimpleNamespace(stdout=b'SIGNED_OFFLINE_BROWSER_READY' if len(commands) == 1 else b'direct\nrestart\n')

    monkeypatch.setattr(signin, 'command', run)
    with pytest.raises(ValueError, match='incomplete_packaged_journey'):
        signin.check_runtime(tmp_path, tmp_path)
    assert len(commands) == 2


def test_noninteractive_publisher_refused_before_any_git_or_sign_command(monkeypatch):
    monkeypatch.setattr(signin.sys, 'stdin', SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(signin, 'command', lambda *a, **k: pytest.fail('command must not run'))
    with pytest.raises(ValueError, match='publisher_terminal_required'):
        signin.publisher_revision()


def test_failed_browser_does_not_skip_the_independent_signin_check(tmp_path, monkeypatch):
    def run(argv, **kwargs):
        if argv[-1] == signin.OFFLINE_BROWSER_PROBE:
            return SimpleNamespace(returncode=1, stderr=b'private diagnostics')
        return SimpleNamespace(returncode=1,
                               stderr=b'File "test_verification_journey.py", line 119\nprivate diagnostics')

    monkeypatch.setattr(signin.subprocess, 'run', run)
    with pytest.raises(ValueError) as error:
        signin.check_runtime(tmp_path, tmp_path)
    assert str(error.value) == 'packaged_browser_probe_failed, packaged_signin_failed_at_119'


@pytest.mark.parametrize('case', ['default', 'cancel', 'source_changed', 'payload_changed'])
def test_no_signing_without_consent_and_exact_exercised_copy(case, tmp_path, monkeypatch):
    root = tmp_path.resolve()
    output = root / 'dist/agent-signin-release132'
    output.mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(signin, 'ROOT', root)
    monkeypatch.setattr(signin.sys, 'platform', 'darwin')
    monkeypatch.setattr(signin.sys, 'argv', ['builder'] if case == 'default' else ['builder', '--sign'])
    monkeypatch.setattr(signin.os, 'getuid', lambda: 501)
    monkeypatch.setattr(signin.os, 'geteuid', lambda: 501)
    monkeypatch.setattr(Path, 'stat', _owned_output_stat(output, Path.stat))
    monkeypatch.setattr(signin, 'checked_app', lambda app: None)
    monkeypatch.setattr(signin, 'checked_image', lambda *args: None)
    monkeypatch.setattr(signin.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=0))
    calls = []
    revisions = iter(['before', 'after' if case == 'source_changed' else 'before'])
    monkeypatch.setattr(signin, 'publisher_revision', lambda: next(revisions))
    monkeypatch.setattr(signin, 'prepare', lambda scratch, *args: scratch / 'image')
    monkeypatch.setattr(signin, 'check_runtime', lambda *a: calls.append('runtime'))
    monkeypatch.setattr(signin, 'manifest', lambda *a: b'checked')
    monkeypatch.setattr(signin, 'sign_image', lambda *a: pytest.fail('must not sign'))

    def compare(target, raw):
        assert raw == b'checked'
        if case == 'payload_changed':
            raise ValueError('preassembled_image_changed')

    def confirm(_):
        calls.append('confirm')
        return 'SIGN' if case != 'cancel' else ''

    monkeypatch.setattr(signin, 'preassembled_inventory', compare)
    monkeypatch.setattr('builtins.input', confirm)
    if case == 'default':
        signin.main()
        assert calls == ['runtime']
    else:
        reason = {'cancel': 'publisher_cancelled', 'source_changed': 'publisher_revision_changed',
                  'payload_changed': 'preassembled_image_changed'}[case]
        with pytest.raises(ValueError, match=reason):
            signin.main()
        assert calls == ['runtime', 'confirm']
    assert not list(output.iterdir())


def _owned_output_stat(output, original):
    def stat(path, *args, **kwargs):
        result = original(path, *args, **kwargs)
        if path == output:
            return SimpleNamespace(st_uid=501, st_mode=result.st_mode)
        return result
    return stat

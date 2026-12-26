"""Check the builder's pinned public baseline path without touching installed data."""

from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as builder


@pytest.mark.parametrize('build', [132, 136])
def test_earlier_releases_reject_reuse(build, monkeypatch):
    monkeypatch.setattr(builder.sys, 'argv', ['builder', '--build', str(build), '--reuse-baseline'])
    with pytest.raises(SystemExit) as error:
        builder.main()
    assert error.value.code == 2
    with pytest.raises(ValueError, match='unexpected_runtime_baseline'):
        builder.dependency_image(build, True)


@pytest.mark.parametrize('reuse', [False, True])
def test_copy_requires_the_exact_selected_manifest(tmp_path, monkeypatch, reuse):
    root = tmp_path.resolve()
    monkeypatch.setattr(builder, 'ROOT', root)
    base = root / ('dist/agent-signin-release136/publisher' if reuse else 'dist/harel-sms-release131')
    donor = base / 'target-image'
    release = builder.RELEASE136 if reuse else builder.RELEASE131
    assert builder.dependency_image(137, reuse) == (donor, release)
    monkeypatch.setattr(builder, 'command', lambda *a, **k: SimpleNamespace(returncode=0))

    def check(folder, receipt, digest):
        assert folder == root / 'image' and receipt == base / 'target-manifest.json'
        assert digest == release.after
        raise ValueError('copy_refused')

    monkeypatch.setattr(builder, 'checked_image', check)
    with pytest.raises(ValueError, match='copy_refused'):
        builder.prepare(root, donor, root / 'app', 137)
    with pytest.raises(ValueError, match='unexpected_dependency_image'):
        builder.prepare(root, root / 'other', root / 'app', 137)


@pytest.mark.parametrize('reuse', [False, True])
def test_qualification_names_the_runtime_actually_copied(tmp_path, monkeypatch, reuse):
    payload = tmp_path / builder.SUPPORT
    payload.mkdir(parents=True)
    (payload / 'package-identity.json').write_text('{"signatures": {}}')
    monkeypatch.setattr(builder, 'checked_app', lambda *a: None)
    monkeypatch.setattr(builder, 'command', lambda *a, **kw: None)
    monkeypatch.setattr(builder, 'signature', lambda *a: {'team': 'WBULD6N4NQ'})
    monkeypatch.setattr(builder, 'audit_payload', lambda *a, **kw: {'publisher_signatures_verified': True})
    monkeypatch.setattr(builder, 'manifest', lambda *a: b'fixture')
    _, report = builder.sign_image(tmp_path, 'revision', 137, reuse_baseline=reuse)
    assert report['source_image_build'] == 136
    assert report['base_manifest_sha256'] == builder.RELEASE136.after
    assert report['dependency_manifest_sha256'] == (builder.RELEASE136 if reuse else builder.RELEASE131).after
    assert report['native_source_commit'] == builder.RELEASE131.target_source


@pytest.mark.parametrize('count', [10, 14, 15])
def test_review_requires_guided_setup_and_transport_checks(tmp_path, monkeypatch, count):
    def run(argv, **kwargs):
        program = argv[argv.index('-c') + 1]
        assert 'test_direct_sms_transport.py' in program
        assert 'test_guided_browser_adds_identity_login_with_owner_selected_sms_scope' in program
        return SimpleNamespace(stdout=f'{count} passed in 25.00s\n'.encode())

    monkeypatch.setattr(builder, 'command', run)
    if count == 15:
        builder.check_recovery(tmp_path / 'payload', tmp_path)
    else:
        with pytest.raises(ValueError, match='incomplete_phone_recovery'):
            builder.check_recovery(tmp_path / 'payload', tmp_path)

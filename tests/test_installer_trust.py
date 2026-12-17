"""An accepted Apple submission must never be sent again during trust checks."""
import pytest

from scripts import build_direct_runtime_upgrade_candidate as builder


SIGNER = b'Certificate Chain:\n   1. ' + builder.INSTALLER_IDENTITY.encode() + b'\n'
TRUST = b'   Notarization: trusted by the Apple notary service\n'


@pytest.mark.parametrize('published', [False, True])
@pytest.mark.parametrize('missing_once', [False, True])
def test_only_reread_missing_trust_after_ticket_and_gatekeeper(tmp_path, monkeypatch, published, missing_once):
    package = tmp_path / 'release.pkg'
    package.write_bytes(b'stapled')
    prefix = 'published-' if published else ''
    calls = []
    sleeps = []
    monkeypatch.setattr(builder.time, 'sleep', sleeps.append)

    def command(label, argv, *, timeout):
        calls.append(label)
        assert argv[-1] == package
        if label == prefix + 'staple-verify':
            assert argv[:3] == ['/usr/bin/xcrun', 'stapler', 'validate']
        elif label == prefix + 'gatekeeper':
            assert argv[:4] == ['/usr/sbin/spctl', '--assess', '--type', 'install']
            assert {'--ignore-cache', '--no-cache'} <= set(argv)
        else:
            assert argv[:-1] == ['/usr/sbin/pkgutil', '--check-signature']
            return SIGNER if missing_once and len(calls) == 3 else TRUST + SIGNER

    checked = builder.verify_notarized_installer(command, package, builder.RELEASE136, published=published)
    assert checked == builder.digest(b'stapled')
    labels = ['staple-verify', 'gatekeeper', 'package-signature']
    if missing_once:
        labels.append('package-signature-recheck')
    assert calls == [prefix + label for label in labels]
    assert sleeps == ([1] if missing_once else [])


@pytest.mark.parametrize('signature, reason, reads', [
    (SIGNER, 'signed_package_trust_missing', 2),
    (b'Notarization: untrusted\n' + SIGNER, 'signed_package_trust_missing', 1),
    (b'Notarization: trusted-but-expired\n' + SIGNER, 'signed_package_trust_missing', 1),
    (TRUST + TRUST + SIGNER, 'signed_package_trust_missing', 1),
    (TRUST + SIGNER.replace(b'WBULD6N4NQ', b'0000000000'), 'unexpected_installer_publisher', 1),
    (b'Notarization: trusted by the Apple notary service\n', 'unexpected_installer_publisher', 1),
])
def test_final_installer_fails_closed(tmp_path, monkeypatch, signature, reason, reads):
    package = tmp_path / 'release.pkg'
    package.write_bytes(b'stapled')
    monkeypatch.setattr(builder.time, 'sleep', lambda _: None)
    inspected = []

    def command(label, argv, *, timeout):
        if argv[0] == '/usr/sbin/pkgutil':
            inspected.append(label)
            return signature

    with pytest.raises(ValueError, match=reason):
        builder.verify_notarized_installer(command, package, builder.RELEASE136)
    assert len(inspected) == reads


@pytest.mark.parametrize('failure', ['staple-verify', 'gatekeeper', 'package-signature', 'replacement'])
def test_failed_check_or_replaced_file_cannot_pass(tmp_path, failure):
    package = tmp_path / 'release.pkg'
    package.write_bytes(b'stapled')
    calls = []

    def command(label, argv, *, timeout):
        calls.append(label)
        if label == failure:
            raise ValueError('command_failed')
        if label == 'package-signature':
            package.write_bytes(b'other')
            return TRUST + SIGNER

    reason = 'installer_changed_during_validation' if failure == 'replacement' else 'command_failed'
    with pytest.raises(ValueError, match=reason):
        builder.verify_notarized_installer(command, package, builder.RELEASE136)
    if failure != 'replacement':
        assert calls[-1] == failure


@pytest.mark.parametrize('published', [False, True])
def test_earlier_builds_keep_their_installer_policy(tmp_path, published):
    package = tmp_path / 'prior.pkg'
    package.write_bytes(b'previous release')
    signature = TRUST + b'Certificate Chain:\n    1. Developer ID Installer: Earlier Publisher\n'

    def command(label, argv, *, timeout):
        if argv[0] == '/usr/sbin/pkgutil':
            return signature

    assert builder.verify_notarized_installer(
        command, package, builder.RELEASE132, published=published) == builder.digest(b'previous release')
    with pytest.raises(ValueError, match='unexpected_installer_publisher'):
        builder.verify_notarized_installer(command, package, builder.RELEASE136, published=published)

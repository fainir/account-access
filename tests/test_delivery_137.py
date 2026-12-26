"""Exercise the final release pair independently of the original signing stage."""
import traceback

import pytest

from macos import bitwarden_runtime, notarize
from scripts import build_direct_runtime_upgrade_candidate as builder
from scripts import check_clean_install as clean
from scripts import review_first_installer as review


@pytest.fixture
def delivery(tmp_path, monkeypatch):
    directory = tmp_path.resolve() / 'private'
    directory.mkdir(mode=0o700)
    package = directory / clean.DELIVERY_PACKAGE
    source = directory / bitwarden_runtime.locked()['source_asset']
    package.write_bytes(b'stapled test installer')
    source.write_bytes(b'test supply archive')
    for file in (package, source):
        file.chmod(0o600)
    monkeypatch.setattr(clean, 'DELIVERY_DIGEST', builder.file_digest(package))
    monkeypatch.setattr(clean, 'SOURCE_DIGEST', builder.file_digest(source))
    monkeypatch.setattr(review, 'candidate', lambda *_: pytest.fail('unexpected build dependency'))
    return directory, package, source


@pytest.mark.parametrize('fault', ['package', 'source', 'missing', 'extra', 'hardlink', 'symlink',
                                   'writable', 'shared', 'alias'])
def test_rejects_unreviewed_pair_before_invoking_apple(delivery, monkeypatch, fault):
    folder, package, source = delivery
    other = folder.parent / 'other'
    if fault in ('package', 'source'):
        (package if fault == 'package' else source).write_bytes(b'replacement')
    elif fault == 'missing':
        source.unlink()
    elif fault == 'extra':
        (folder / 'unlisted').touch()
    elif fault == 'hardlink':
        other.hardlink_to(package)
    elif fault == 'symlink':
        source.rename(other)
        source.symlink_to(other)
    elif fault == 'writable':
        package.chmod(0o622)
    elif fault == 'shared':
        folder.chmod(0o755)
    else:
        other.symlink_to(folder)
        folder = other
    monkeypatch.setattr(bitwarden_runtime, 'source_bundle', lambda *_: pytest.fail('read unsafe archive'))
    monkeypatch.setattr(builder, 'checked', lambda *_a, **_kw: pytest.fail('called native tool'))
    with pytest.raises((ValueError, notarize.ReleaseError)):
        clean.selected_package('--delivery-137', folder)


@pytest.mark.parametrize('fault', [None, 'materials', 'notices', 'trust'])
def test_requires_source_and_apple_trust_for_the_same_delivery(delivery, monkeypatch, fault):
    folder, package, source = delivery
    calls = []

    def inspect(path, digest):
        assert (path, digest) == (source, clean.SOURCE_DIGEST)
        calls.append('source')
        return {'source_materials': 866 if fault == 'materials' else 867}, fault != 'notices'

    def verify(command, path, release):
        assert path == package and release is builder.RELEASE137
        calls.append('trust')
        return 'untrusted' if fault == 'trust' else builder.file_digest(path)

    monkeypatch.setattr(bitwarden_runtime, 'source_bundle', inspect)
    monkeypatch.setattr(builder, 'verify_notarized_installer', verify)
    if fault:
        reason = 'wrong_signed_package' if fault == 'trust' else 'incomplete_corresponding_source'
        with pytest.raises(ValueError, match=reason):
            clean.selected_package('--delivery-137', folder)
    else:
        assert clean.selected_package('--delivery-137', folder) == (
            package, clean.DELIVERY_DIGEST, builder.RELEASE137)
    assert calls == (['source'] if fault in ('materials', 'notices') else ['source', 'trust'])


@pytest.mark.parametrize('phase', ['install', 'repair'])
def test_unexpected_extraction_changes_report_only_counts(tmp_path, phase):
    first, repair = tmp_path / 'first', tmp_path / 'repair'
    for folder in (first, repair):
        folder.mkdir()
        (folder / 'a').touch()
        (folder / 'b').touch()
    inventory = builder.public_payload_inventory(first)
    clean.compare_extractions(inventory, first, repair)
    changed = first if phase == 'install' else repair
    (changed / 'a').unlink()
    (changed / 'b').write_bytes(b'different')
    (changed / 'unexpected-private-name').touch()
    with pytest.raises(ValueError) as error:
        clean.compare_extractions(inventory, first, repair)
    assert str(error.value) == f'{phase}_input_changed: missing=1 extra=1 changed=1'


@pytest.mark.parametrize('phase', ['install', 'repair'])
def test_unreadable_extraction_suppresses_the_original_traceback(tmp_path, monkeypatch, phase):
    def unreadable(folder):
        if folder.name == phase:
            raise PermissionError(13, 'permission denied', 'synthetic-private-name')
        return {}

    monkeypatch.setattr(builder, 'public_payload_inventory', unreadable)
    with pytest.raises(ValueError, match=f'{phase}_input_unreadable') as error:
        clean.compare_extractions({}, tmp_path / 'install', tmp_path / 'repair')
    assert 'synthetic-private-name' not in ''.join(traceback.format_exception(error.value))


@pytest.mark.parametrize('args', [[], ['relative'], ['/private/tmp', '--target', '/']])
def test_delivery_never_takes_a_destination(monkeypatch, args):
    monkeypatch.setattr(clean.sys, 'argv', ['test', '--delivery-137', *args])
    monkeypatch.setattr(clean, 'run', lambda *_: pytest.fail('unexpected invocation'))
    with pytest.raises(ValueError, match='ordinary_mac_test_only'):
        clean.main()

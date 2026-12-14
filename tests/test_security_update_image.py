import base64
import csv
from copy import deepcopy
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace
import zipfile

import pytest

from scripts import build_owner_routes_update_image as successor
from scripts.build_security_update_image import replace_joserfc, sha


def test_sms_successor_uses_exact_patched_130_and_rejects_opentelemetry_reapply():
    assert successor.RELEASES['131'] == (
        130, 131, '0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3')
    assert successor.OPENTELEMETRY_RELEASES == {'129', '130'}
    assert successor.FILELOCK_RELEASES == {'131'}
    with pytest.raises(ValueError, match='opentelemetry_wheel_release_mismatch'):
        successor.build(SimpleNamespace(release='131', opentelemetry_wheel=Path('unexpected.whl')))


def test_sms_successor_requires_its_security_wheel_before_any_filesystem_input():
    with pytest.raises(ValueError, match='filelock_wheel_release_mismatch'):
        successor.build(SimpleNamespace(release='131'))


@pytest.mark.parametrize('release', ['122', '128', '129', '130'])
def test_filelock_patch_cannot_change_an_historical_image_release(release):
    args = SimpleNamespace(release=release, filelock_wheel=Path('unexpected.whl'),
                           opentelemetry_wheel=Path('previous.whl') if release in {'129', '130'} else None)
    with pytest.raises(ValueError, match='filelock_wheel_release_mismatch'):
        successor.build(args)


@pytest.mark.parametrize('release', ['132', '', 131, None])
def test_unlisted_or_untyped_image_release_stops_before_any_filesystem_input(release):
    with pytest.raises(ValueError, match='unsupported_image_release'):
        successor.build(SimpleNamespace(release=release))


def test_sms_successor_refuses_an_unqualified_predecessor_before_modifying_it(tmp_path, monkeypatch):
    repository = tmp_path / 'repository'
    scripts = repository / 'scripts'
    scripts.mkdir(parents=True)
    private = repository / 'dist' / 'candidate'
    private.mkdir(parents=True, mode=0o700)
    image = private / 'image'
    image.mkdir()
    marker = image / 'unchanged.txt'
    marker.write_text('unqualified public fixture')
    monkeypatch.setattr(successor, '__file__', str(scripts / 'build_owner_routes_update_image.py'))
    monkeypatch.setattr(successor.sys, 'platform', 'darwin')
    monkeypatch.setattr(successor.subprocess, 'check_output',
                        lambda args, **kwargs: b'fixture-source' if args[1] == 'rev-parse' else b'')
    monkeypatch.setattr(successor.subprocess, 'run', lambda *args, **kwargs: SimpleNamespace(returncode=0))
    observed = []

    def manifest(root, version, architecture):
        observed.append((root, version, architecture))
        return b'unqualified public predecessor'

    monkeypatch.setattr(successor, 'manifest', manifest)
    args = SimpleNamespace(release='131', image=image, source='fixture-source',
                           owner_source='fixture-source', native_source='fixture-source',
                           filelock_wheel=Path('security.whl'), manifest_output=private / 'manifest.json',
                           report=private / 'report.json')
    with pytest.raises(ValueError, match='exact_predecessor_image_required'):
        successor.build(args)
    assert observed == [(image, '0.8.0', 'arm64')]
    assert marker.read_text() == 'unqualified public fixture'
    assert list(image.iterdir()) == [marker]


def setup(tmp_path, *, native=False, distribution='joserfc', package='joserfc',
          before='1.7.5', after='1.7.7'):
    runtime = tmp_path / 'runtime'
    site = runtime / 'lib/python3.12/site-packages'
    (site / package).mkdir(parents=True)
    (site / package / '__init__.py').write_text('old')
    (site / f'{distribution}-{before}.dist-info').mkdir()
    (site / 'unrelated.txt').write_text('preserve')
    wheel = tmp_path / f'{distribution}-{after}-py3-none-any.whl'
    info = f'{distribution}-{after}.dist-info'
    entries = {f'{package}/__init__.py': b'patched',
               f'{info}/WHEEL': b'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
               f'{info}/METADATA': f'Metadata-Version: 2.1\nName: {distribution}\nVersion: {after}\n'.encode()}
    if native:
        entries[f'{package}/unreviewed.so'] = b'not-pure-python'
    record = io.StringIO()
    writer = csv.writer(record, lineterminator='\n')
    for name, value in entries.items():
        pin = base64.urlsafe_b64encode(hashlib.sha256(value).digest()).rstrip(b'=').decode()
        writer.writerow([name, 'sha256=' + pin, str(len(value))])
    writer.writerow([f'{info}/RECORD', '', ''])
    entries[f'{info}/RECORD'] = record.getvalue().encode()
    with zipfile.ZipFile(wheel, 'w') as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    return runtime, site, wheel


def test_dependency_replacement_preserves_unrelated_files(tmp_path):
    runtime, site, wheel = setup(tmp_path)
    replace_joserfc(runtime, wheel, sha(wheel))
    assert (site / 'joserfc/__init__.py').read_text() == 'patched'
    assert not (site / 'joserfc-1.7.5.dist-info').exists()
    assert (site / 'joserfc-1.7.7.dist-info/RECORD').is_file()
    assert (site / 'unrelated.txt').read_text() == 'preserve'


@pytest.mark.parametrize('fault', ['hash', 'native'])
def test_invalid_dependency_does_not_remove_predecessor(tmp_path, fault):
    runtime, site, wheel = setup(tmp_path, native=fault == 'native')
    with pytest.raises(ValueError, match='jose_wheel_'):
        replace_joserfc(runtime, wheel, '0' * 64 if fault == 'hash' else sha(wheel))
    assert (site / 'joserfc/__init__.py').read_text() == 'old'
    assert (site / 'joserfc-1.7.5.dist-info').is_dir()


@pytest.mark.parametrize('stale_lock', [False, True])
def test_opentelemetry_image_requires_matching_project_lock(tmp_path, monkeypatch, stale_lock):
    _, site, wheel = setup(tmp_path, distribution='opentelemetry_api', package='opentelemetry',
                           before='1.45.1', after='1.45.2')
    wheels = tmp_path / 'wheels'
    wheels.mkdir()
    old_wheel = wheels / 'opentelemetry_api-1.45.1-py3-none-any.whl'
    old_wheel.write_bytes(b'old wheel')
    old_digest, new_digest = sha(old_wheel), sha(wheel)
    monkeypatch.setattr(successor, 'OTEL_PREDECESSOR', old_digest)
    monkeypatch.setattr(successor, 'OTEL_PATCHED', new_digest)
    old_pin = f'opentelemetry-api==1.45.1 --hash=sha256:{old_digest}\n'.encode()
    new_pin = f'opentelemetry-api==1.45.2 --hash=sha256:{new_digest}\n'.encode()
    project = tmp_path / 'account_access-0.8.0-py3-none-any.whl'
    with zipfile.ZipFile(project, 'w') as archive:
        archive.writestr('account_access/runtime-requirements.txt', old_pin if stale_lock else new_pin)
    prep = {'wheels': [{'filename': old_wheel.name,
                        'original_sha256': old_digest, 'prepared_sha256': old_digest}]}
    image = {'wheels': [{'name': 'opentelemetry-api', 'version': '1.45.1', 'sha256': old_digest}]}
    if stale_lock:
        with pytest.raises(ValueError, match='opentelemetry_project_requirement_invalid'):
            successor.patch_opentelemetry(tmp_path, wheel, project, new_pin, old_pin, prep, image)
        assert old_wheel.is_file() and (site / 'opentelemetry/__init__.py').read_text() == 'old'
        return
    assert successor.patch_opentelemetry(tmp_path, wheel, project, new_pin, old_pin, prep, image) == new_pin
    assert not old_wheel.exists() and sha(wheels / wheel.name) == new_digest
    assert (site / 'opentelemetry/__init__.py').read_text() == 'patched'
    assert not (site / 'opentelemetry_api-1.45.1.dist-info').exists()
    assert (site / 'unrelated.txt').read_text() == 'preserve'
    assert prep['wheels'][0]['prepared_sha256'] == new_digest
    assert prep['original_requirements_sha256'] == hashlib.sha256(new_pin).hexdigest()
    assert image['wheels'][0] == {'name': 'opentelemetry-api', 'version': '1.45.2',
                                 'sha256': new_digest}


@pytest.mark.parametrize('fault,reason', [
    (None, None),
    ('stale-lock', 'filelock_project_requirement_invalid'),
    ('bad-hash', 'filelock_wheel_digest_mismatch'),
    ('native', 'filelock_wheel_contents_refused'),
    ('unrelated-lock', 'filelock_unrelated_lock_changed'),
    ('receipt', 'filelock_predecessor_receipts_invalid'),
    ('old-pin', 'filelock_predecessor_requirement_invalid'),
])
def test_filelock_patch_requires_exact_authority_and_preserves_unrelated_dependencies(tmp_path, monkeypatch,
                                                                                    fault, reason):
    _, site, wheel = setup(tmp_path, native=fault == 'native', distribution='filelock', package='filelock',
                           before=successor.FILELOCK_BEFORE, after=successor.FILELOCK_AFTER)
    wheels = tmp_path / 'wheels'
    wheels.mkdir()
    old_wheel = wheels / f'filelock-{successor.FILELOCK_BEFORE}-py3-none-any.whl'
    old_wheel.write_bytes(b'old filelock wheel')
    old_digest = sha(old_wheel)
    new_digest = '0' * 64 if fault == 'bad-hash' else sha(wheel)
    monkeypatch.setattr(successor, 'FILELOCK_PREDECESSOR', old_digest)
    monkeypatch.setattr(successor, 'FILELOCK_PATCHED', new_digest)
    old_pin = f'filelock=={successor.FILELOCK_BEFORE} --hash=sha256:{old_digest}\n'.encode()
    new_pin = f'filelock=={successor.FILELOCK_AFTER} --hash=sha256:{new_digest}\n'.encode()
    unrelated = {'filename': 'untouched-1.0-py3-none-any.whl',
                 'original_sha256': '9' * 64, 'prepared_sha256': '8' * 64}
    unrelated_pin = b'untouched==1.0 --hash=sha256:' + b'9' * 64 + b'\n'
    requirements = old_pin + unrelated_pin
    source_lock = new_pin + (b'' if fault == 'unrelated-lock' else unrelated_pin)
    project = tmp_path / 'account_access-0.8.0-py3-none-any.whl'
    with zipfile.ZipFile(project, 'w') as archive:
        archive.writestr('account_access/runtime-requirements.txt', old_pin if fault == 'stale-lock' else source_lock)
    prep = {'wheels': [{'filename': old_wheel.name,
                        'original_sha256': old_digest, 'prepared_sha256': old_digest}, unrelated],
            'native_files': [{'path': 'unchanged-native', 'prepared_sha256': '7' * 64}]}
    untouched_image = {'name': 'untouched', 'version': '1.0', 'sha256': '8' * 64}
    image = {'wheels': [{'name': 'filelock', 'version': successor.FILELOCK_BEFORE,
                         'sha256': '0' * 64 if fault == 'receipt' else old_digest}, untouched_image]}
    before_prep, before_image = deepcopy(prep), deepcopy(image)
    if fault == 'old-pin':
        requirements = unrelated_pin
    if fault is not None:
        with pytest.raises(ValueError, match=reason):
            successor.patch_filelock(tmp_path, wheel, project, source_lock, requirements, prep, image)
        assert old_wheel.read_bytes() == b'old filelock wheel'
        assert not (wheels / wheel.name).exists()
        assert (site / 'filelock/__init__.py').read_text() == 'old'
        assert (site / f'filelock-{successor.FILELOCK_BEFORE}.dist-info').is_dir()
        assert prep == before_prep and image == before_image
        return
    assert successor.patch_filelock(tmp_path, wheel, project, source_lock, requirements, prep, image) == source_lock
    assert not old_wheel.exists() and sha(wheels / wheel.name) == new_digest
    assert (site / 'filelock/__init__.py').read_text() == 'patched'
    assert not (site / f'filelock-{successor.FILELOCK_BEFORE}.dist-info').exists()
    assert (site / 'unrelated.txt').read_text() == 'preserve'
    assert prep['wheels'] == [{'filename': wheel.name, 'original_sha256': new_digest,
                               'prepared_sha256': new_digest}, before_prep['wheels'][1]]
    assert prep['native_files'] == before_prep['native_files']
    assert prep['original_requirements_sha256'] == hashlib.sha256(source_lock).hexdigest()
    assert image['wheels'] == [{'name': 'filelock', 'version': successor.FILELOCK_AFTER, 'sha256': new_digest},
                               before_image['wheels'][1]]

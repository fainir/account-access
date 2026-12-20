"""Exercise the 136 to 137 release without signing, installing or reading account data."""

import json
from types import SimpleNamespace

import pytest

from macos import direct_runtime_upgrade_plan as planner
from scripts import build_direct_runtime_upgrade_candidate as installer
from scripts import build_signin_update_image as publisher
from scripts import check_signin_upgrade as check


UPDATE = installer.RELEASE137


def test_approved_source_requires_the_installed_136_image():
    assert installer.RELEASES['137'] == UPDATE
    assert UPDATE.predecessor_build == 136
    assert UPDATE.before == UPDATE.image_base == installer.RELEASE136.after
    assert UPDATE.target_source == publisher.candidate(137).program
    assert planner.RELEASES['137'] == (UPDATE.before, UPDATE.after, UPDATE.target_source)
    assert UPDATE.plan != installer.RELEASE136.plan
    assert UPDATE.component_id != installer.RELEASE136.component_id
    assert UPDATE.base_identity != installer.RELEASE136.base_identity


def test_recovery_separates_runtime_provenance_from_the_native_source():
    report = dict(status='TARGET_IMAGE_QUALIFIED', owner_app_build=137, source_image_build=136,
                  builder_commit=UPDATE.image_builder, target_source_commit=UPDATE.target_source,
                  project_wheel_sha256=publisher.candidate(137).wheel,
                  manifest_sha256=UPDATE.after, base_manifest_sha256=UPDATE.before,
                  dependency_manifest_sha256=installer.RELEASE136.after,
                  owner_source_commit=UPDATE.target_source, native_source_commit=installer.RELEASE131.target_source,
                  publisher_sandboxed_browser_execution=True, native_dependency_bytes_unchanged=True,
                  native_audit={'publisher_signatures_verified': True}, jit_roles=sorted(publisher.JIT_ROLES),
                  installed_paths_changed=False, account_data_used=False,
                  filelock_version=publisher.FILELOCK_AFTER, filelock_wheel_sha256=publisher.FILELOCK_PATCHED)
    plan = {'project_wheel_sha256': publisher.candidate(137).wheel}
    installer.verify_target_qualification(report, UPDATE, plan)
    for field, wrong in [('dependency_manifest_sha256', installer.RELEASE131.after),
                         ('native_source_commit', installer.RELEASE136.target_source),
                         ('base_manifest_sha256', installer.RELEASE130.after),
                         ('source_image_build', 130), ('account_data_used', True),
                         ('project_wheel_sha256', publisher.candidate(136).wheel)]:
        with pytest.raises(ValueError, match='target_image_qualification_mismatch'):
            installer.verify_target_qualification({**report, field: wrong}, UPDATE, plan)


@pytest.mark.parametrize('field', ['application_identity', 'installer_identity', 'notary_profile', 'compiled_run'])
def test_publisher_and_local_compiler_cannot_be_changed(field):
    args = SimpleNamespace(application_identity=installer.APPLICATION_IDENTITY,
                           installer_identity=installer.INSTALLER_IDENTITY,
                           notary_profile=installer.NOTARY_PROFILE, compiled_run=None)
    installer.verify_publisher_options(args, UPDATE)
    setattr(args, field, 'unreviewed')
    with pytest.raises(ValueError, match='local_compilation_required|unreviewed_publisher_settings'):
        installer.verify_publisher_options(args, UPDATE)


@pytest.mark.parametrize('outcome', ['app', 'previous', 'cancel', 'changed', 'approved'])
def test_installer_needs_separate_review_of_the_exact_plan(monkeypatch, tmp_path, outcome):
    staged = tmp_path.resolve()
    plan = staged / 'RuntimeUpgradePlan.json'
    plan.write_bytes(b'synthetic recovery plan')
    monkeypatch.setattr(publisher, 'RELEASE137', SimpleNamespace(plan=publisher.sha(plan)))
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: 'revision')
    monkeypatch.setattr(publisher, 'command', lambda *args, **kwargs: None)

    def review(argv, **options):
        assert argv[-1] == '--installer-136-to-137'
        assert options['stdin'] == publisher.subprocess.DEVNULL
        if outcome == 'changed':
            plan.write_bytes(b'different')
        response = {'app': b'APPROVED_ACCOUNT_ACCESS_137\n', 'previous': b'APPROVED_INSTALLER_130_TO_136\n'}
        return SimpleNamespace(returncode=2 if outcome == 'cancel' else 0,
                               stdout=response.get(outcome, b'APPROVED_INSTALLER_136_TO_137\n'))

    monkeypatch.setattr(publisher.subprocess, 'run', review)
    if outcome == 'approved':
        installer.review_signin_installer(staged, 'revision', release=UPDATE)
    else:
        reason = {'cancel': 'publisher_cancelled', 'changed': 'installer_inputs_changed'}
        with pytest.raises(ValueError, match=reason.get(outcome, 'publisher_review_failed')):
            installer.review_signin_installer(staged, 'revision', release=UPDATE)
    plan.write_bytes(b'unreviewed')
    with pytest.raises(ValueError, match='unqualified_signin_installer'):
        installer.review_signin_installer(staged, 'revision', release=UPDATE)


@pytest.mark.parametrize('after', [False, True])
def test_installed_check_uses_correct_side_of_137_plan(monkeypatch, tmp_path, after):
    package = tmp_path / 'fixture.pkg'
    package.write_bytes(b'fixture')
    before, target = [json.dumps({'roots': {version: {}}}).encode() for version in ('136', '137')]
    release = SimpleNamespace(plan=installer.digest(b'plan'),
                              before=installer.digest(before), after=installer.digest(target))
    monkeypatch.setattr(check, 'RELEASE137', release)

    def verify(command, path, selected):
        assert selected is release
        return installer.file_digest(path)

    def expand(argv, **kwargs):
        assert argv[:3] == ['/usr/sbin/pkgutil', '--expand-full', package]
        scripts = argv[-1] / 'Scripts'
        scripts.mkdir(parents=True)
        for name in installer.RESOURCE_NAMES:
            if name == 'TargetImage':
                (scripts / name).mkdir()
            else:
                (scripts / name).write_bytes({'BaseManifest.json': before, 'TargetManifest.json': target}
                                              .get(name, b'plan'))

    monkeypatch.setattr(installer, 'verify_notarized_installer', verify)
    monkeypatch.setattr(check, 'checked', expand)
    assert check.package_manifest(package, after, target='137') == {'137' if after else '136': {}}
    release.plan = installer.RELEASE136.plan
    with pytest.raises(ValueError, match='wrong_update_plan'):
        check.package_manifest(package, after, target='137')

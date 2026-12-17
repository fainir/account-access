"""Offline checks for the real 130 predecessor and the build 132 publisher boundary."""

import pytest

from macos import direct_runtime_upgrade_plan, system_package
from scripts import build_direct_runtime_upgrade_candidate as candidate
from scripts import build_signin_update_image as publisher


def test_agent_release_skips_uninstalled_131_but_reuses_its_signed_dependencies():
    release = candidate.RELEASE132
    assert release.predecessor_build == 130
    assert release.before == release.image_base == candidate.RELEASE130.after
    assert release.after == system_package.PREASSEMBLED_BUILD132_MANIFEST_SHA256
    assert release.target_source == publisher.PROGRAM
    assert direct_runtime_upgrade_plan.RELEASES['132'] == (
        candidate.RELEASE130.after, release.after, publisher.PROGRAM)
    assert release.base_identity == candidate.RELEASE131.base_identity
    assert release.after != candidate.RELEASE131.after


@pytest.mark.parametrize('field,wrong', [
    ('source_image_build', 131), ('owner_app_build', 131),
    ('base_manifest_sha256', candidate.RELEASE131.after),
    ('dependency_manifest_sha256', candidate.RELEASE130.after),
    ('native_source_commit', publisher.PROGRAM),
    ('owner_source_commit', candidate.RELEASE131.target_source),
    ('builder_commit', publisher.PROGRAM),
    ('filelock_version', '4.2.4'), ('filelock_wheel_sha256', '0' * 64),
    ('account_data_used', True), ('native_dependency_bytes_unchanged', False),
    ('installed_paths_changed', True), ('publisher_sandboxed_browser_execution', False),
])
def test_only_the_qualified_combination_can_proceed(field, wrong):
    release = candidate.RELEASE132
    plan = {'project_wheel_sha256': publisher.WHEEL}
    report = dict(status='TARGET_IMAGE_QUALIFIED', owner_app_build=132, source_image_build=130,
                  base_manifest_sha256=release.before, dependency_manifest_sha256=candidate.RELEASE131.after,
                  manifest_sha256=release.after, builder_commit=release.image_builder,
                  target_source_commit=publisher.PROGRAM, owner_source_commit=publisher.PROGRAM,
                  native_source_commit=candidate.RELEASE131.target_source,
                  project_wheel_sha256=publisher.WHEEL, filelock_version=publisher.FILELOCK_AFTER,
                  filelock_wheel_sha256=publisher.FILELOCK_PATCHED,
                  native_audit={'publisher_signatures_verified': True}, native_dependency_bytes_unchanged=True,
                  jit_roles=sorted(publisher.JIT_ROLES), publisher_sandboxed_browser_execution=True,
                  installed_paths_changed=False, account_data_used=False)
    candidate.verify_target_qualification(report, release, plan)
    with pytest.raises(ValueError, match='target_image_qualification_mismatch'):
        candidate.verify_target_qualification({**report, field: wrong}, release, plan)


def test_application_approval_cannot_authorize_installer_submission(monkeypatch):
    def app_reply(argv, **kwargs):
        assert argv[-1] == '--installer-130-to-132'
        return publisher.subprocess.CompletedProcess(argv, 0, b'APPROVED_ACCOUNT_ACCESS_132\n')

    monkeypatch.setattr(publisher, 'command', lambda *a, **k: None)
    monkeypatch.setattr(publisher.subprocess, 'run', app_reply)
    with pytest.raises(ValueError, match='publisher_review_failed'):
        publisher.review_window(installer=True)


@pytest.mark.parametrize('case,reason', [('cancel', 'publisher_cancelled'),
                                         ('changed', 'installer_inputs_changed'),
                                         ('revision', 'publisher_revision_changed')])
def test_installer_review_stops_on_cancel_or_change(tmp_path, monkeypatch, case, reason):
    helper = tmp_path / 'fixture'
    helper.write_bytes(b'original')
    revisions = iter(['first', 'second' if case == 'revision' else 'first'])
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: next(revisions))

    def decision(*, installer):
        assert installer is True
        if case == 'changed':
            helper.write_bytes(b'modified')
        return case != 'cancel'

    monkeypatch.setattr(publisher, 'review_window', decision)
    with pytest.raises(ValueError, match=reason):
        candidate.review_signin_installer(tmp_path, 'first')

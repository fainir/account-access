"""The 140 to 141 update must preserve existing approvals and require its own review."""

from dataclasses import replace
from types import SimpleNamespace

import pytest

from macos import direct_runtime_upgrade_plan as planner
from scripts import build_direct_runtime_upgrade_candidate as installer
from scripts import build_signin_update_image as publisher
from scripts import install_site_signin


UPDATE = installer.RELEASE141
PREVIOUS = installer.RELEASE140


def test_qualified_app_agent_and_plan_agree_on_one_upgrade():
    assert installer.RELEASES['141'] == UPDATE
    assert UPDATE.predecessor_build == 140
    assert UPDATE.before == UPDATE.image_base == PREVIOUS.after
    assert UPDATE.target_source == publisher.candidate(141).program
    assert install_site_signin.SERVICE_UPDATE_WHEEL == publisher.candidate(141).wheel
    assert planner.RELEASES['141'] == (UPDATE.before, UPDATE.after, UPDATE.target_source)
    for other in installer.RELEASES.values():
        if other != UPDATE:
            assert other.plan != UPDATE.plan
            assert other.component_id != UPDATE.component_id


def test_qualify_only_the_140_runtime_with_a_new_service():
    report = dict(status='TARGET_IMAGE_QUALIFIED', owner_app_build=141, source_image_build=140,
                  builder_commit=UPDATE.image_builder, target_source_commit=UPDATE.target_source,
                  project_wheel_sha256=publisher.candidate(141).wheel,
                  manifest_sha256=UPDATE.after, base_manifest_sha256=PREVIOUS.after,
                  dependency_manifest_sha256=PREVIOUS.after, owner_source_commit=UPDATE.target_source,
                  native_source_commit=UPDATE.target_source, service_programs_replaced=True,
                  publisher_sandboxed_browser_execution=True, native_dependency_bytes_unchanged=True,
                  native_audit={'publisher_signatures_verified': True}, jit_roles=sorted(publisher.JIT_ROLES),
                  installed_paths_changed=False, account_data_used=False,
                  filelock_version=publisher.FILELOCK_AFTER, filelock_wheel_sha256=publisher.FILELOCK_PATCHED)
    plan = {'project_wheel_sha256': publisher.candidate(141).wheel}
    installer.verify_target_qualification(report, UPDATE, plan)
    for name, wrong in [('source_image_build', 139), ('native_source_commit', installer.RELEASE131.target_source),
                        ('service_programs_replaced', False),
                        ('dependency_manifest_sha256', installer.RELEASE139.after),
                        ('project_wheel_sha256', publisher.candidate(140).wheel),
                        ('builder_commit', PREVIOUS.image_builder), ('account_data_used', True)]:
        with pytest.raises(ValueError, match='target_image_qualification_mismatch'):
            installer.verify_target_qualification({**report, name: wrong}, UPDATE, plan)


@pytest.mark.parametrize('result', ['app', 'previous', 'cancel', 'changed', 'approved'])
def test_requires_separate_review_of_the_140_to_141_installer(monkeypatch, tmp_path, result):
    staged = tmp_path.resolve()
    plan = staged / 'RuntimeUpgradePlan.json'
    plan.write_bytes(b'public upgrade fixture')
    monkeypatch.setattr(publisher, 'RELEASE141', replace(UPDATE, plan=publisher.sha(plan)))
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: 'revision')

    run = publisher.subprocess.run

    def review(argv, **options):
        if argv[:2] == ['git', 'ls-files']:
            return run(argv, **options)
        assert argv[:2] == ['/usr/bin/xcrun', 'swift']
        assert argv[-1] == '--installer-140-to-141'
        assert options['stdin'] == publisher.subprocess.DEVNULL
        if result == 'changed':
            plan.write_bytes(b'changed')
        replies = {'app': b'APPROVED_ACCOUNT_ACCESS_141\n', 'previous': b'APPROVED_INSTALLER_139_TO_140\n'}
        return SimpleNamespace(returncode=2 if result == 'cancel' else 0,
                               stdout=replies.get(result, b'APPROVED_INSTALLER_140_TO_141\n'))

    # Stub only the native window. Keep the Git check of its source active.
    monkeypatch.setattr(publisher.subprocess, 'run', review)
    if result == 'approved':
        installer.review_signin_installer(staged, 'revision', release=UPDATE)
    else:
        reasons = {'cancel': 'publisher_cancelled', 'changed': 'installer_inputs_changed'}
        with pytest.raises(ValueError, match=reasons.get(result, 'publisher_review_failed')):
            installer.review_signin_installer(staged, 'revision', release=UPDATE)
    plan.write_bytes(b'wrong plan')
    with pytest.raises(ValueError, match='unqualified_signin_installer'):
        installer.review_signin_installer(staged, 'revision', release=UPDATE)

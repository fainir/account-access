"""Check the build 136 installer boundary without any signing or live accounts."""

from types import SimpleNamespace

import pytest

from macos import direct_runtime_upgrade_plan as planner, system_package
from scripts import build_direct_runtime_upgrade_candidate as installer
from scripts import build_signin_update_image as publisher


RELEASE = installer.RELEASE136
SOURCE = 'integrations/account-signin/scripts/signin.py'
MODULE = 'account_access/skills/account-signin/scripts/signin.py'


def test_installer_pins_match_the_signed_program_and_skip_132():
    assert RELEASE.predecessor_build == 130
    assert RELEASE.before == RELEASE.image_base == installer.RELEASE130.after
    assert RELEASE.after == system_package.PREASSEMBLED_BUILD136_MANIFEST_SHA256
    assert planner.RELEASES['136'] == (RELEASE.before, RELEASE.after, publisher.candidate(136).program)
    assert RELEASE.target_source == publisher.candidate(136).program
    assert RELEASE.plan != installer.RELEASE132.plan
    assert RELEASE.component_id != installer.RELEASE132.component_id


@pytest.mark.parametrize('problem', [None, 'different_mapping', 'modified', 'missing', 'alias', 'ordinary'])
def test_only_declared_command_is_mapped_to_its_source(monkeypatch, problem):
    destination = MODULE if problem != 'different_mapping' else 'account_access/unrelated.py'
    config = f'[tool.hatch.build.targets.wheel.force-include]\n"{SOURCE}" = "{destination}"\n'
    files = {'pyproject.toml': config.encode(), SOURCE: b'command', 'account_access/install.py': b'normal'}
    reads = []

    def read(operation, ref):
        revision, name = ref.split(':', 1)
        assert operation == 'show' and revision == RELEASE.target_source
        reads.append(name)
        return files[name]

    monkeypatch.setattr(installer, 'git_bytes', read)
    hashes = {MODULE: installer.digest(b'command'), 'account_access/install.py': installer.digest(b'normal')}
    if problem == 'missing':
        del hashes[MODULE]
    elif problem == 'alias':
        hashes[SOURCE] = hashes[MODULE]
    elif problem in {'modified', 'ordinary'}:
        hashes[MODULE if problem == 'modified' else 'account_access/install.py'] = '0' * 64
    if problem:
        with pytest.raises(ValueError, match='source.*mismatch'):
            installer.verify_target_sources(RELEASE, hashes)
    else:
        installer.verify_target_sources(RELEASE, hashes)
        assert reads == ['pyproject.toml', SOURCE, 'account_access/install.py']


def test_earlier_releases_keep_literal_git_paths(monkeypatch):
    def read(operation, ref):
        assert ref == installer.RELEASE132.target_source + ':account_access/install.py'
        return b'original'

    monkeypatch.setattr(installer, 'git_bytes', read)
    installer.verify_target_sources(installer.RELEASE132, {'account_access/install.py': installer.digest(b'original')})


@pytest.mark.parametrize('field', ['application_identity', 'installer_identity', 'notary_profile', 'compiled_run'])
def test_only_reviewed_local_publisher_options_are_allowed(field):
    args = SimpleNamespace(application_identity=installer.APPLICATION_IDENTITY,
                           installer_identity=installer.INSTALLER_IDENTITY,
                           notary_profile=installer.NOTARY_PROFILE, compiled_run=None)
    installer.verify_publisher_options(args, RELEASE)
    setattr(args, field, 'other')
    with pytest.raises(ValueError, match='unreviewed_publisher_settings|local_compilation_required'):
        installer.verify_publisher_options(args, RELEASE)
    installer.verify_publisher_options(args, installer.RELEASE132)


def test_installer_leaf_must_match_before_notarization():
    name = installer.INSTALLER_IDENTITY.encode()
    leaf = b'   1. ' + name + b'\n'
    installer.verify_installer_publisher(b'Certificate Chain:\n' + leaf + b'  2. Developer ID CA\n')
    for bad in [name, leaf + leaf, leaf.replace(b'WBULD6N4NQ', b'0000000000'),
                b'   1. Unrelated\n   2. ' + name, leaf.replace(b'Installer', b'Application')]:
        with pytest.raises(ValueError, match='unexpected_installer_publisher'):
            installer.verify_installer_publisher(b'Package "' + name + b'"\n' + bad)


@pytest.mark.parametrize('reply, expected', [
    (b'APPROVED_ACCOUNT_ACCESS_136\n', False),
    (b'APPROVED_INSTALLER_130_TO_132\n', False),
    (b'APPROVED_INSTALLER_130_TO_136\nextra\n', False),
    (b'APPROVED_INSTALLER_130_TO_136\n', True),
])
def test_installer_requires_its_own_exact_decision(tmp_path, monkeypatch, reply, expected):
    plan = tmp_path.resolve() / 'RuntimeUpgradePlan.json'
    plan.write_bytes(b'test plan')
    monkeypatch.setattr(publisher, 'RELEASE136', SimpleNamespace(plan=publisher.sha(plan)))
    monkeypatch.setattr(publisher, 'command', lambda *a, **k: None)

    def dialog(argv, **kwargs):
        assert argv[-1] == '--installer-130-to-136'
        assert kwargs['stdin'] == publisher.subprocess.DEVNULL
        return SimpleNamespace(returncode=0, stdout=reply)

    monkeypatch.setattr(publisher.subprocess, 'run', dialog)
    if expected:
        assert publisher.review_window(installer=True, build=136, installer_plan=plan)
    else:
        with pytest.raises(ValueError, match='publisher_review_failed'):
            publisher.review_window(installer=True, build=136, installer_plan=plan)
    plan.write_bytes(b'changed')
    with pytest.raises(ValueError, match='unqualified_signin_installer'):
        publisher.review_window(installer=True, build=136, installer_plan=plan)


@pytest.mark.parametrize('outcome, reason', [
    ('cancel', 'publisher_cancelled'), ('modified', 'installer_inputs_changed'),
    ('revision', 'publisher_revision_changed'),
])
def test_installer_cancellation_or_changed_input_stops_signing(tmp_path, monkeypatch, outcome, reason):
    (tmp_path / 'RuntimeUpgradePlan.json').write_bytes(b'test plan')
    revisions = iter(['first', 'different' if outcome == 'revision' else 'first'])
    monkeypatch.setattr(publisher, 'publisher_revision', lambda: next(revisions))

    def decision(*, installer, build, installer_plan):
        assert installer and build == 136 and installer_plan == tmp_path / 'RuntimeUpgradePlan.json'
        if outcome == 'modified':
            installer_plan.write_bytes(b'changed')
        return outcome != 'cancel'

    monkeypatch.setattr(publisher, 'review_window', decision)
    with pytest.raises(ValueError, match=reason):
        installer.review_signin_installer(tmp_path, 'first', release=RELEASE)

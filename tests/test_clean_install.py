"""Safety and failure paths for the ordinary-user first-install exercise."""

import os
from pathlib import Path
import plistlib
import stat
import subprocess
import sys

import pytest

from account_access.install import launcher_text
from scripts import check_clean_install as clean


@pytest.mark.parametrize('fault', [None, 'missing', 'extra', 'disabled', 'unselected', 'wrong', 'other'])
def test_only_the_selected_package_can_be_exercised(fault):
    row = dict(choiceTitle='Account Access', choiceIsEnabled=True, choiceIsSelected=1,
               pathsOfActivePackagesInChoice=['file:///candidate.pkg#payload.pkg'])
    changes = {'disabled': {'choiceIsEnabled': False}, 'unselected': {'choiceIsSelected': 0},
               'other': {'pathsOfActivePackagesInChoice': ['file:///other.pkg#another.pkg']},
               'wrong': {'choiceTitle': 'other'}}
    row.update(changes.get(fault, {}))
    children = {'missing': [], 'extra': [row, row]}.get(fault, [row])
    raw = plistlib.dumps([{'childItems': children}])
    if fault is None:
        clean.verify_choices(raw)
    else:
        with pytest.raises(ValueError):
            clean.verify_choices(raw)


@pytest.mark.parametrize('host', ['.agents', '.claude'])
@pytest.mark.parametrize('fault', [None, 'other_host', 'wrong_python', 'alias', 'edited'])
def test_both_test_hosts_are_bound_to_the_new_runtime(tmp_path, host, fault):
    vault = tmp_path.resolve() / 'isolated vault'
    python = vault.parent / 'new interpreter'
    root = vault / ('other' if fault == 'other_host' else host) / 'skills'
    command = root / 'account-signin/scripts/signin'
    access = root / 'account-access'
    launcher = access / 'scripts/access'
    for path in (command, launcher):
        path.parent.mkdir(parents=True)
        path.touch()
        path.with_suffix('.py').touch()
    if fault == 'alias':
        entry = command.with_suffix('.py')
        entry.unlink()
        entry.symlink_to(command)
    launcher.write_text(launcher_text(access, '/other' if fault == 'wrong_python' else python)
                        + ('# other' if fault == 'edited' else ''))
    if fault:
        with pytest.raises(ValueError):
            clean.local_command(vault, command, python)
    else:
        assert clean.local_command(vault, command, python) == [python, '-I', '-B', command.with_suffix('.py')]


def test_repairs_permissions_even_on_failure(tmp_path):
    root = tmp_path / 'runtime'
    folder = root / 'nested'
    folder.mkdir(parents=True)
    folder.chmod(0o750)
    root.chmod(0o755)
    with pytest.raises(RuntimeError):
        with clean.readonly_runtime(root):
            assert not (root.stat().st_mode | folder.stat().st_mode) & 0o222
            raise RuntimeError('interruption')
    assert stat.S_IMODE(folder.stat().st_mode) == 0o750
    assert stat.S_IMODE(root.stat().st_mode) == 0o755


def test_existing_destination_refused_before_image_write(tmp_path):
    dest = tmp_path / 'empty'
    dest.mkdir()
    marker = dest / 'original'
    marker.write_text('preserved')
    with pytest.raises((FileExistsError, ValueError)):
        clean.materialize(tmp_path, repair=False)
    assert list(dest.iterdir()) == [marker] and marker.read_text() == 'preserved'


def test_argv_cannot_select_a_target(monkeypatch):
    monkeypatch.setattr(clean.sys, 'argv', ['runner', '--target', '/'])
    monkeypatch.setattr(clean, 'run', lambda *_: pytest.fail('unexpected fixture'))
    with pytest.raises(ValueError, match='ordinary_mac_test_only'):
        clean.main()


def test_no_setup_details_in_failure_message(tmp_path):
    args = [sys.executable, '-I', '-B', '-c', 'raise ValueError("synthetic-private-value")']
    with pytest.raises(ValueError, match='journey_failed') as error:
        clean.run_journey(args, tmp_path, {})
    assert 'synthetic-private-value' not in str(error.value)


def test_timeout_stops_only_the_isolated_process_group(monkeypatch, tmp_path):
    stopped = []

    class Process:
        pid = 123456789

        def __init__(self, args, **kwargs):
            assert kwargs['start_new_session'] is True
            assert Path(kwargs['cwd']) == tmp_path

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def communicate(self, timeout):
            raise subprocess.TimeoutExpired('synthetic', timeout)

        def wait(self):
            stopped.append('waited')

    monkeypatch.setattr(subprocess, 'Popen', Process)
    monkeypatch.setattr(os, 'killpg', lambda pid, sig: stopped.append((pid, sig)))
    with pytest.raises(subprocess.TimeoutExpired):
        clean.run_journey([], tmp_path, {})
    assert stopped == [(Process.pid, clean.signal.SIGKILL), 'waited']

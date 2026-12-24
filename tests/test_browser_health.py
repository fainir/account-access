import os
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from account_access.browser_health import BrowserHealth, OFFLINE_CHECK
from account_access import browser_health


@pytest.mark.parametrize('code,status', [(0, 'READY'), (-5, 'UNAVAILABLE'), (1, 'UNAVAILABLE')])
def test_health_requires_actual_offline_execution_without_inheriting_secrets(monkeypatch, code, status):
    monkeypatch.setenv('UNRELATED_SECRET', 'never-forward-this')
    child = Mock(pid=12345)
    child.wait.return_value = code
    launch = Mock(return_value=child)
    monkeypatch.setattr(subprocess, 'Popen', launch)
    health = BrowserHealth()
    assert health.view() == {'status': 'NOT_CHECKED'}
    health.check()
    assert health.view() == {'status': status}
    args, kwargs = launch.call_args
    assert args[0][-1] == OFFLINE_CHECK
    assert args[0][1:4] == ['-I', '-B', '-c']
    assert 'UNRELATED_SECRET' not in kwargs['env']
    assert kwargs['close_fds'] and kwargs['process_group'] == 0
    assert kwargs['stdout'] == kwargs['stderr'] == kwargs['stdin'] == subprocess.DEVNULL


@pytest.mark.parametrize('answer', [None, ProcessLookupError, PermissionError])
def test_hanging_browser_group_is_killed_and_reaped_without_retaining_output(monkeypatch, answer):
    child = Mock(pid=12345)
    child.wait.side_effect = [subprocess.TimeoutExpired('private exception text', 20), -9]
    monkeypatch.setattr(subprocess, 'Popen', Mock(return_value=child))
    kill = Mock(side_effect=answer)
    monkeypatch.setattr(os, 'killpg', kill)
    clock = iter([0, 0, 20])
    monkeypatch.setattr(browser_health, 'monotonic', lambda: next(clock))
    health = BrowserHealth()
    health.check()
    kill.assert_called_once_with(12345, signal.SIGKILL)
    assert child.wait.call_count == 2
    assert health.view() == {'status': 'UNAVAILABLE'}


def wait_for(condition):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.01)
    pytest.fail('Controlled offline health check did not complete')


def test_timed_out_startup_recovers_offline_without_restart_or_a_third_probe(monkeypatch):
    actual_launch = subprocess.Popen
    children = []

    def launch(args, **kwargs):
        assert args[-1] == OFFLINE_CHECK
        script = 'import time; time.sleep(60)' if not children else 'pass'
        child = actual_launch([sys.executable, '-I', '-B', '-c', script], **kwargs)
        children.append(child)
        return child

    clock = iter([0, 0, 20, 21])
    monkeypatch.setattr(browser_health, 'monotonic', lambda: next(clock, 21))
    monkeypatch.setattr(subprocess, 'Popen', launch)
    health = BrowserHealth()
    try:
        health.check()
        assert health.view() == {'status': 'UNAVAILABLE'}
        assert children[0].returncode == -signal.SIGKILL
        health.start_recovery(interval=0.01)
        wait_for(lambda: health.view() == {'status': 'READY'})
        wait_for(lambda: not health._recovery.is_alive())
        assert len(children) == 2 and children[1].returncode == 0
    finally:
        health.close()
        for child in children:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=2)
    health.start_recovery(interval=0.01)
    health.check()
    assert len(children) == 2


def test_concurrent_checks_and_recovery_cannot_start_another_child(monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    child = Mock(pid=12345)

    def wait(timeout):
        entered.set()
        if release.wait(timeout):
            return 0
        raise subprocess.TimeoutExpired('fixed fixture', timeout)

    child.wait.side_effect = wait
    launch = Mock(return_value=child)
    monkeypatch.setattr(subprocess, 'Popen', launch)
    monkeypatch.setattr(os, 'killpg', Mock())
    health = BrowserHealth()
    thread = threading.Thread(target=health.check)
    thread.start()
    try:
        assert entered.wait(5)
        health.start_recovery(interval=0.01)
        health.start_recovery(interval=0.01)
        health.check()
        assert launch.call_count == 1
        release.set()
        thread.join(timeout=5)
        wait_for(lambda: not health._recovery.is_alive())
        assert health.view() == {'status': 'READY'}
        assert launch.call_count == 1
    finally:
        release.set()
        health.close()
        thread.join(timeout=5)


@pytest.mark.parametrize('background', [False, True])
def test_shutdown_interrupts_a_running_probe_and_stops_future_retries(monkeypatch, background):
    actual_launch = subprocess.Popen
    children = []

    def launch(args, **kwargs):
        child = actual_launch([sys.executable, '-I', '-B', '-c', 'import time; time.sleep(60)'], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, 'Popen', launch)
    health = BrowserHealth()
    thread = None
    try:
        if background:
            health.start_recovery(interval=0.01)
        else:
            thread = threading.Thread(target=health.check)
            thread.start()
        wait_for(lambda: bool(children))
        started = time.monotonic()
        health.close()
        assert time.monotonic() - started < 4
        if background:
            assert not health._recovery.is_alive()
        else:
            thread.join(timeout=1)
            assert not thread.is_alive()
        assert len(children) == 1 and children[0].returncode == -signal.SIGKILL
        health.start_recovery(interval=0.01)
        assert len(children) == 1
    finally:
        health.close()
        if thread is not None:
            thread.join(timeout=3)
        for child in children:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=2)


def test_cleanup_wait_is_bounded_and_no_new_probe_precedes_reaping(monkeypatch):
    child = Mock(pid=12345)
    child.wait.side_effect = [subprocess.TimeoutExpired('fixture', 0.25),
                             subprocess.TimeoutExpired('fixture', 2), 0]
    replacement = Mock(pid=12346)
    replacement.wait.return_value = 0
    launch = Mock(side_effect=[child, replacement])
    monkeypatch.setattr(subprocess, 'Popen', launch)
    kill = Mock()
    monkeypatch.setattr(os, 'killpg', kill)
    clock = iter([0, 0, 20, 21])
    monkeypatch.setattr(browser_health, 'monotonic', lambda: next(clock, 21))
    health = BrowserHealth()
    health.check()
    assert health._pending is child and launch.call_count == 1
    assert child.wait.call_args.kwargs['timeout'] == 2
    health.check()
    assert health._pending is None and launch.call_count == 2
    assert health.view() == {'status': 'READY'}
    assert kill.call_count == 2


def test_shutdown_reaps_a_pending_child_without_starting_another_probe(monkeypatch):
    child = Mock(pid=12345)
    child.wait.side_effect = [subprocess.TimeoutExpired('fixture', 0.25),
                             subprocess.TimeoutExpired('fixture', 2), 0]
    launch = Mock(return_value=child)
    monkeypatch.setattr(subprocess, 'Popen', launch)
    monkeypatch.setattr(os, 'killpg', Mock())
    clock = iter([0, 0, 20, 21])
    monkeypatch.setattr(browser_health, 'monotonic', lambda: next(clock, 21))
    health = BrowserHealth()
    health.check()
    assert health._pending is child
    health.close()
    assert health._pending is None and launch.call_count == 1


def test_optional_retry_thread_failure_is_redacted_and_does_not_poison_later_start(monkeypatch, capsys):
    health = BrowserHealth()
    with monkeypatch.context() as blocked:
        blocked.setattr(threading.Thread, 'start', Mock(side_effect=RuntimeError('private runtime detail')))
        health.start_recovery()
    assert health._recovery is None
    assert health.view() == {'status': 'UNAVAILABLE'}
    captured = capsys.readouterr()
    assert captured.out == captured.err == ''
    child = Mock(pid=12345)
    child.wait.return_value = 0
    monkeypatch.setattr(subprocess, 'Popen', Mock(return_value=child))
    try:
        health.start_recovery(interval=0.01)
        wait_for(lambda: health.view() == {'status': 'READY'})
    finally:
        health.close()


def test_missing_interpreter_reports_fixed_status(monkeypatch):
    monkeypatch.setattr(subprocess, 'Popen', Mock(side_effect=OSError('private text')))
    health = BrowserHealth()
    health.check()
    assert health.view() == {'status': 'UNAVAILABLE'}


def test_discovery_reports_health_without_starting_a_browser(env, monkeypatch):
    _, broker, _ = env
    monkeypatch.setattr(subprocess, 'Popen', Mock(side_effect=AssertionError('must not start a check')))
    assert broker.accounts('test')['browser_runtime'] == {'status': 'NOT_CHECKED'}
    broker.browser_health = SimpleNamespace(view=lambda: {'status': 'READY'})
    assert broker.accounts('test')['browser_runtime'] == {'status': 'READY'}

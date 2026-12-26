"""Recover a dropped status response without duplicating an agent's login."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "integrations/account-signin/scripts/signin.py"
SPEC = importlib.util.spec_from_file_location("signin_recovery", ENTRY)
signin = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(signin)
TASK = "a" * 32
ROW = {"account": "team", "environment": "live", "route": "browser",
       "environment_source": "connector-configuration",
       "operations": [{"name": "status"}], "sign_in_origins": ["https://team.example"],
       "sign_in_proof": "authenticated", "connection_state": "saved_access"}
DISCOVERY = {"status": "OK", "accounts": [ROW]}
PENDING = {"status": "RUNNING", "task_id": TASK, "total": 1, "wait_timed_out": True}
SUCCESS = {"status": "COMPLETED", "task_id": TASK, "progress": 1, "total": 1,
           "results": [{**ROW, "status": "COMPLETED", "operation": "status",
                        "data": {"authenticated": True, "extra": "filtered"}}]}
DOWN = {"status": "RETRYABLE", "reason": "service_unavailable"}


def run(monkeypatch, responses, *, resume=False):
    waiting = iter(responses)
    calls = []

    def invoke(*args):
        calls.append(args)
        if args == ("accounts",):
            return DISCOVERY
        if args[:2] == ("task", "submit"):
            return {"status": "QUEUED", "task_id": TASK}
        assert args == ("task", "wait", TASK, "--timeout", "60")
        response = next(waiting)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(signin, "call", invoke)
    if hasattr(signin, "time"):
        monkeypatch.setattr(signin.time, "sleep", lambda _: None)
    result = signin.main(["team.example"] + (["--resume", TASK] if resume else []))
    assert [c[:2] for c in calls].count(("task", "submit")) == int(not resume)
    assert "filtered" not in json.dumps(result)
    return result, len(calls) - (1 if resume else 2)


@pytest.mark.parametrize("lost", [subprocess.TimeoutExpired("access", 90), DOWN])
@pytest.mark.parametrize("resume", [False, True])
def test_wait_interruption_is_recovered_without_new_login(monkeypatch, lost, resume):
    result, waits = run(monkeypatch, [lost, SUCCESS], resume=resume)
    assert waits == 2 and result["status"] == "COMPLETED" and result["task_id"] == TASK
    if resume:
        assert result["verified_now"] is False and result["authenticated_during_task"] is True
        assert "authenticated" not in result
    else:
        assert result["authenticated"] is True


@pytest.mark.parametrize("responses,count", [
    ([DOWN, DOWN], 2), ([PENDING, DOWN, DOWN], 3), ([PENDING, PENDING, DOWN], 3),
    ([DOWN, PENDING, DOWN], 3), ([ValueError("filtered")], 1),
    ([{"status": "RETRYABLE", "reason": "filtered"}], 1),
])
def test_recovery_budget_and_ticket_are_preserved(monkeypatch, responses, count):
    result, waits = run(monkeypatch, responses)
    assert waits == count and result["task_id"] == TASK
    assert result["reason"] == "wait_interrupted" and result["status"] == "RETRYABLE"


@pytest.mark.parametrize("stop,expected", [
    ({"status": "DENIED", "reason": "filtered"}, "DENIED"),
    ({"status": "NEEDS_USER", "reason": "service_paused"}, "NEEDS_USER"),
    ({**PENDING, "status": "NEEDS_USER", "blocked": {"account": "team"}}, "NEEDS_USER"),
    ({**PENDING, "background_recovery": {"status": "STOPPED"}}, "RETRYABLE"),
    ({**SUCCESS, "task_id": "b" * 32}, "DENIED"),
    ({**SUCCESS, "results": [{**SUCCESS["results"][0], "account": "another"}]}, "DENIED"),
])
def test_reconnected_service_cannot_change_task_or_override_challenge(monkeypatch, stop, expected):
    result, waits = run(monkeypatch, [DOWN, stop])
    assert waits == 2 and result["status"] == expected and "authenticated" not in result


def test_unconfirmed_submission_is_never_repeated(monkeypatch):
    calls = []

    def invoke(*args):
        calls.append(args)
        if args == ("accounts",):
            return DISCOVERY
        raise subprocess.TimeoutExpired("access", 90)

    monkeypatch.setattr(signin, "call", invoke)
    assert signin.main(["team"])["reason"] == "submission_unconfirmed"
    assert [c[:2] for c in calls] == [("accounts",), ("task", "submit")]


@pytest.mark.parametrize("change", [
    {"results": [None]}, {"results": None}, {"results": {"filtered": "value"}},
    {"results": [{**SUCCESS["results"][0], "data": ["filtered"]}]},
    {"results": [{**SUCCESS["results"][0], "data": None}]},
    {"status": ["filtered"]}, {"status": "NEEDS_USER", "blocked": "filtered"},
    {"progress": True}, {"total": True}, {"task_id": "b" * 32},
])
def test_bad_reply_after_interruption_keeps_original_ticket(monkeypatch, change):
    result, waits = run(monkeypatch, [DOWN, {**SUCCESS, **change}])
    assert waits == 2 and result["task_id"] == TASK
    assert result["status"] == "DENIED" and "authenticated" not in result


def test_short_call_returns_before_first_wait_and_follows_exact_task(monkeypatch):
    calls = []
    states = iter([PENDING, SUCCESS])

    def invoke(*args):
        calls.append(args)
        if args == ("accounts",):
            return DISCOVERY
        if args[:2] == ("task", "submit"):
            return {**PENDING, "status": "QUEUED", "extra": "filtered"}
        assert args == ("task", "get", TASK)
        return next(states)

    monkeypatch.setattr(signin, "call", invoke)
    result = signin.main(["team", "--start"])
    assert [c[:2] for c in calls] == [("accounts",), ("task", "submit")]
    assert result == {"task_id": TASK, "status": "QUEUED", "account": "team", "environment": "live"}
    assert signin.main(["team", "--poll", TASK]) == {**result, "status": "RUNNING"}
    finished = signin.main(["team", "--poll", TASK])
    assert finished == {**result, "status": "COMPLETED", "verified_now": False,
                        "authenticated_during_task": True}
    assert [c[:2] for c in calls[2:]] == [("accounts",), ("task", "get")] * 2


@pytest.mark.parametrize("args", [
    ["team", "--poll"], ["team", "--poll", "bad"], ["team", "--start", TASK],
    ["--sites", "--start"], ["team", "--resume"], ["team", "--start", "--poll", TASK],
])
def test_bad_async_options_never_reach_the_service(monkeypatch, args):
    monkeypatch.setattr(signin, "call", lambda *a: pytest.fail("Unexpected service request"))
    assert signin.main(args)["status"] == "DENIED"


@pytest.mark.parametrize("response,expected", [
    ({**SUCCESS, "task_id": "c" * 32}, "DENIED"),
    ({**PENDING, "background_recovery": {"status": "STOPPED"}}, "RETRYABLE"),
    ({**PENDING, "status": "NEEDS_USER", "blocked": {"account": "team"}}, "NEEDS_USER"),
    (DOWN, "RETRYABLE"), ({"status": "DENIED"}, "DENIED"),
])
def test_single_poll_never_duplicates_login_or_leaks_unconfirmed_results(monkeypatch, response, expected):
    calls = []

    def invoke(*args):
        calls.append(args)
        return DISCOVERY if args == ("accounts",) else response

    monkeypatch.setattr(signin, "call", invoke)
    result = signin.main(["team", "--poll", TASK])
    assert calls == [("accounts",), ("task", "get", TASK)]
    assert result["task_id"] == TASK and result["status"] == expected
    assert "authenticated" not in result and "authenticated_during_task" not in result


def test_revoke_between_start_and_poll_stops_before_read(monkeypatch):
    calls = []
    replies = iter([DISCOVERY, PENDING, {**DISCOVERY, "accounts": []}])

    def invoke(*args):
        calls.append(args)
        return next(replies)

    monkeypatch.setattr(signin, "call", invoke)
    assert signin.main(["team", "--start"])["task_id"] == TASK
    assert signin.main(["team", "--poll", TASK])["status"] == "DENIED"
    assert [c[:2] for c in calls] == [("accounts",), ("task", "submit"), ("accounts",)]


@pytest.mark.parametrize("flag", ["--resume", "--poll"])
@pytest.mark.parametrize("failure", [DOWN, subprocess.TimeoutExpired("access", 90)])
def test_interrupted_discovery_retains_ticket_without_asserting_authority(monkeypatch, flag, failure):
    calls = []

    def invoke(*args):
        calls.append(args)
        if isinstance(failure, Exception):
            raise failure
        return failure

    monkeypatch.setattr(signin, "call", invoke)
    result = signin.main(["team", flag, TASK])
    assert calls == [("accounts",), ("accounts",)]
    assert result == {"status": "RETRYABLE", "reason": "account_access_unavailable", "task_id": TASK}


@pytest.mark.parametrize("pending", ["QUEUED", "RUNNING"])
@pytest.mark.parametrize("flags,expected", [
    ([], 2), (["--resume", TASK], 2), (["--poll", TASK], 2), (["--start"], 0),
])
def test_unfinished_task_exit_codes(tmp_path, flags, expected, pending):
    command = tmp_path / "account-signin/scripts/signin.py"
    access = tmp_path / "account-access/scripts/access"
    for path in [command, access]:
        path.parent.mkdir(parents=True)
    command.write_bytes(ENTRY.read_bytes())
    reply = {**PENDING, "status": pending}
    access.write_text(
        "#!/bin/sh\n"
        f"if [ \"$1\" = accounts ]; then echo '{json.dumps(DISCOVERY)}'; "
        f"else echo '{json.dumps(reply)}'; fi\n")
    access.chmod(0o700)
    proc = subprocess.run([sys.executable, "-I", "-B", command, "team", *flags],
                          cwd=tmp_path, capture_output=True, timeout=45)
    assert proc.returncode == expected and not proc.stderr
    response = json.loads(proc.stdout)
    assert response["task_id"] == TASK and response["status"] == pending
    assert "authenticated" not in response

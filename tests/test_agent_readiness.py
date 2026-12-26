"""Cold boot checks are read-only even after an interrupted response."""

import json
import subprocess
import sys
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from account_access import integration
from scripts import build_signin_companion, install_site_signin as updater
from test_agent_upgrade_guidance import host


OK = {"status": "OK", "accounts": [{"name": "private fixture"}],
      "browser_runtime": {"status": "READY"}, "background_recovery": {"status": "RUNNING"}}
DOWN = {"status": "RETRYABLE", "reason": "service_unavailable"}


@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.setattr(updater, "MAC", tmp_path / "app")
    wheel = updater.MAC / "owner.app/Contents/Resources/account_access.whl"
    wheel.parent.mkdir(parents=True)
    with ZipFile(wheel, "w") as package:
        package.writestr("account_access/skills/account-access/scripts/access.py", b"fixture")
    monkeypatch.setattr(updater, "reviewed_program", wheel.read_bytes)
    for family, filename in [(".agents", ".codex/AGENTS.md"), (".claude", ".claude/CLAUDE.md")]:
        _, skill = host(tmp_path, family, filename)
        (skill / "scripts/access.py").write_bytes(b"fixture")
    updater.install(tmp_path)
    clock = SimpleNamespace(now=0, waits=[])

    def pause(n):
        clock.waits.append(n)
        clock.now += n

    monkeypatch.setattr(updater, "time", SimpleNamespace(monotonic=lambda: clock.now, sleep=pause))
    return clock


def replies(monkeypatch, home, client, *values):
    responses = iter(values)
    calls = []

    def read(args, **kwargs):
        target = home / updater.CLIENTS[client] / "skills/account-access"
        assert args == [target / "scripts/access", "accounts"]
        assert kwargs["cwd"] == target and kwargs["stdin"] is subprocess.DEVNULL
        assert kwargs["capture_output"] is True and kwargs["timeout"] <= 90
        calls.append(kwargs["timeout"])
        response = next(responses)
        if response == "lost":
            raise subprocess.TimeoutExpired("public launcher", 1)
        return subprocess.CompletedProcess(args, 0 if response.get("status") == "OK" else 2,
                                           json.dumps(response).encode())

    monkeypatch.setattr(updater, "subprocess", SimpleNamespace(
        run=read, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
    return calls


@pytest.mark.parametrize("client", ["codex", "claude"])
def test_transient_then_browser_recovery_only_reads_discovery(local, tmp_path, monkeypatch, client):
    calls = replies(monkeypatch, tmp_path, client, DOWN, "lost",
                    {**OK, "browser_runtime": {"status": "UNAVAILABLE"}}, OK)
    assert updater.wait_ready(tmp_path, client) == "READY"
    assert local.waits == [2, 4, 8] and len(calls) == 4


def test_cold_boot_recovers_after_fourteen_minutes(local, tmp_path, monkeypatch):
    calls = replies(monkeypatch, tmp_path, "claude", *([DOWN] * 29),
                    {**OK, "browser_runtime": {"status": "NOT_CHECKED"}},
                    {**OK, "background_recovery": {"status": "RETRYING"}}, OK)
    assert updater.wait_ready(tmp_path, "claude") == "READY"
    assert len(calls) == 32 and local.now == 840 and max(local.waits) == 30


@pytest.mark.parametrize("client", ["codex", "claude"])
def test_cold_boot_with_running_worker_allows_browser_to_recover_once(local, tmp_path, monkeypatch, client):
    waiting = {**OK, "browser_runtime": {"status": "UNAVAILABLE"}}
    calls = replies(monkeypatch, tmp_path, client, *([DOWN] * 17 + [waiting] * 25), OK)
    assert updater.wait_ready(tmp_path, client) == "READY"
    assert local.now == 19 * 60 + 30 and len(calls) == 43
    assert max(local.waits) == 30


@pytest.mark.parametrize("response,minutes", [
    (DOWN, 15),
    ({**OK, "background_recovery": {"status": "RETRYING"}}, 15),
    ({**OK, "browser_runtime": {"status": "NOT_CHECKED"}}, 25),
    ({**OK, "browser_runtime": {"status": "UNAVAILABLE"}}, 25),
])
def test_browser_wait_cannot_slide_or_extend_a_service_outage(local, tmp_path, monkeypatch, response, minutes):
    replies(monkeypatch, tmp_path, "codex", *([response] * 60))
    assert updater.wait_ready(tmp_path, "codex") == "RETRYABLE"
    assert local.now == minutes * 60


def test_browser_recovery_respects_caller_deadline_and_owner_pause(local, tmp_path, monkeypatch):
    waiting = {**OK, "browser_runtime": {"status": "UNAVAILABLE"}}
    calls = replies(monkeypatch, tmp_path, "codex", waiting, waiting, OK)
    assert updater.wait_ready(tmp_path, "codex", budget=5) == "RETRYABLE"
    assert calls == [5, 3] and local.now == 5
    calls = replies(monkeypatch, tmp_path, "codex", *([waiting] * 36), {"status": "NEEDS_USER"}, OK)
    assert updater.wait_ready(tmp_path, "codex") == "NEEDS_USER"
    assert len(calls) == 37


def test_loss_of_running_worker_restores_service_limit(local, tmp_path, monkeypatch):
    waiting = {**OK, "browser_runtime": {"status": "UNAVAILABLE"}}
    calls = replies(monkeypatch, tmp_path, "claude", waiting, *([DOWN] * 32), OK)
    assert updater.wait_ready(tmp_path, "claude") == "RETRYABLE"
    assert local.now == 900 and len(calls) == 33


def test_late_browser_start_cannot_reopen_the_wait(local, tmp_path, monkeypatch):
    def late(skill, timeout):
        local.now = 900
        return "BROWSER_STARTING"

    monkeypatch.setattr(updater, "readiness", late)
    assert updater.wait_ready(tmp_path, "codex") == "RETRYABLE"
    assert not local.waits


@pytest.mark.parametrize("response,status,code", [
    (OK, "READY", 0),
    ({**OK, "status": "DENIED", "reason": "private fixture"}, "DENIED", 2),
])
def test_cli_never_discloses_discovery_or_claims_signin(
        local, tmp_path, monkeypatch, capsys, response, status, code):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["agent.pyz", "--wait-ready", "codex"])
    calls = replies(monkeypatch, tmp_path, "codex", DOWN, response)
    with pytest.raises(SystemExit) as result:
        updater.main()
    output = capsys.readouterr()
    assert len(calls) == 2 and result.value.code == code and not output.err
    assert json.loads(output.out) == {"status": status, "verified_now": False}


def test_late_reply_cannot_report_ready(local, tmp_path, monkeypatch):
    def late(skill, timeout):
        local.now += timeout
        return "READY"

    monkeypatch.setattr(updater, "readiness", late)
    assert updater.wait_ready(tmp_path, "codex", budget=1) == "RETRYABLE"


@pytest.mark.parametrize("value,expected", [
    ({"status": "NEEDS_USER", "reason": "service_paused"}, "NEEDS_USER"),
    ({"status": "DENIED"}, "DENIED"),
    ({"status": "RETRYABLE", "reason": "not_discovery"}, "UNAVAILABLE"),
    ({"status": "OK", "accounts": []}, "UNAVAILABLE"),
    ({**OK, "background_recovery": {"status": "STOPPED"}}, "UNAVAILABLE"),
    ({**OK, "browser_runtime": {"status": "unknown"}}, "UNAVAILABLE"),
    ({**OK, "accounts": None}, "UNAVAILABLE"),
])
def test_refusal_or_invalid_health_ends_wait(local, tmp_path, monkeypatch, value, expected):
    calls = replies(monkeypatch, tmp_path, "codex", value, OK)
    assert updater.wait_ready(tmp_path, "codex") == expected
    assert len(calls) == 1 and not local.waits


def test_wait_stops_at_deadline_and_after_launcher_changes(local, tmp_path, monkeypatch):
    calls = replies(monkeypatch, tmp_path, "codex", DOWN, DOWN, OK)
    assert updater.wait_ready(tmp_path, "codex", budget=5) == "RETRYABLE"
    assert calls == [5, 3] and local.waits == [2, 3]
    target = tmp_path / ".agents/skills/account-access/scripts/access.py"
    target.write_bytes(b"edited")
    assert updater.wait_ready(tmp_path, "codex") == "UNAVAILABLE"
    assert len(calls) == 2


def test_only_stable_archive_installs_wait_hint_and_keeps_both_hosts(local, tmp_path, monkeypatch):
    archive = tmp_path / updater.COMPANION
    archive.parent.mkdir(parents=True)
    build_signin_companion.build(archive)
    monkeypatch.setattr(sys, "argv", [str(archive)])
    for _ in range(2):
        updater.install(tmp_path)
        for client, document in [("codex", ".codex/AGENTS.md"), ("claude", ".claude/CLAUDE.md")]:
            text = (tmp_path / document).read_text()
            skill = tmp_path / updater.CLIENTS[client] / "skills/account-access"
            assert text.count(integration.session_guidance(skill)) == 1
            assert text.count("--wait-ready") == 1 and "--wait-ready " + client in text
            assert text.index("--wait-ready") < text.index("signin --available")
            assert "Continue only on READY" in text
            assert text.startswith("My preferences\n") and text.endswith("\nMy other settings\n")


def test_current_guidance_on_other_apps_keeps_custom_site_block(local, tmp_path, monkeypatch):
    archive = tmp_path / updater.COMPANION
    archive.parent.mkdir(parents=True)
    build_signin_companion.build(archive)
    monkeypatch.setattr(sys, "argv", [str(archive)])
    monkeypatch.setattr(updater, "reviewed_program", lambda: None)
    guide = tmp_path / ".codex/AGENTS.md"
    custom = guide.read_text().replace("## Website sign-in", "## Local preferences")
    guide.write_text(custom)
    updater.install(tmp_path)
    assert guide.read_text() == custom


def test_invalid_program_stops_before_calling_any_client(local, tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "reviewed_program", lambda: b"bad archive")
    calls = replies(monkeypatch, tmp_path, "codex", OK)
    assert updater.wait_ready(tmp_path, "codex") == "UNAVAILABLE"
    assert calls == []


def test_offline_wait_rejects_uninstalled_or_unknown_client_without_setup(tmp_path):
    bundle = tmp_path / "offline.pyz"
    build_signin_companion.build(bundle)
    for client in ["codex", "claude", "../other"]:
        result = subprocess.run([sys.executable, "-I", "-B", "-S", bundle, "--wait-ready", client],
                                cwd=tmp_path, env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
                                capture_output=True, text=True, timeout=30)
        assert result.returncode != 0 and "Traceback" not in result.stderr
        assert str(tmp_path) not in result.stdout + result.stderr
        if client != "../other":
            assert json.loads(result.stdout) == {"status": "UNAVAILABLE", "verified_now": False}
    assert list(tmp_path.iterdir()) == [bundle]

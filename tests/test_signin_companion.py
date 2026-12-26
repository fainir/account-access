"""Install the public agent update offline, then exercise the actual commands."""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from zipfile import ZipFile

import pytest
import uvicorn
from fastapi.responses import JSONResponse

from account_access import integration, site_skill
from account_access.install import install_skill, sync_skill
from account_access.service import create_app
from scripts import build_signin_companion as companion
from scripts.build_direct_runtime_upgrade_candidate import LOCAL_SIGNIN_RELEASES, RELEASES


@pytest.fixture
def package(tmp_path):
    path = tmp_path / "Website sign-in.pyz"
    companion.build(path)
    return path


def launch(package, home, *args, ok=True):
    result = subprocess.run([sys.executable, "-I", "-B", "-S", package, *args], cwd=home,
                            env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == (0 if ok else 1), result.stderr
    assert "Traceback" not in result.stderr and str(home) not in result.stdout + result.stderr
    return result.stdout


def host(home, name):
    skills = home / name / "skills"
    command = skills / "account-access/scripts/access"
    command.parent.mkdir(parents=True)
    command.write_text('#!/bin/sh\n: > "$HOME/unexpected-launch"\nexit 1\n')
    command.chmod(0o700)
    return skills


def test_exact_archive_is_reproducible_and_refuses_replacement(tmp_path, package):
    second = tmp_path / "second.pyz"
    companion.build(second)
    assert package.read_bytes() == second.read_bytes()
    assert package.stat().st_mode & 0o077 == 0
    with ZipFile(package) as z:
        assert z.testzip() is None
        prefix = "account_access/skills/account-signin/"
        assert sorted(z.namelist()) == sorted([
            "__main__.py", "account_access/__init__.py", "account_access/errors.py",
            "account_access/integration.py", "account_access/publication.py", "account_access/site_skill.py",
            *(prefix + file for file in site_skill.FILES)])
        for file in site_skill.FILES:
            assert z.read(prefix + file) == (site_skill.SOURCE / file).read_bytes()
    link = tmp_path / "link.pyz"
    link.symlink_to(package)
    for target in (package, link):
        with pytest.raises(FileExistsError):
            companion.build(target)
    assert package.read_bytes() == second.read_bytes()


def test_disk_failure_never_publishes_a_partial_archive(tmp_path, monkeypatch):
    target = tmp_path / "installer.pyz"

    def full(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as failed:
        failed.setattr(ZipFile, "writestr", full)
        with pytest.raises(OSError):
            companion.build(target)
    assert not list(tmp_path.iterdir())
    companion.build(target)
    assert target.is_file()


@pytest.mark.parametrize("names", [(".agents",), (".claude",), (".agents", ".claude")])
def test_offline_update_without_site_packages_or_checkout(tmp_path, package, names):
    home = tmp_path / "private test"
    skills = [host(home, name) for name in names]
    # Neither the current directory nor a host launcher may run during installation.
    (home / "account_access.py").write_text("raise RuntimeError('foreign code')")
    original, installed = {}, {}
    for root in skills:
        access = root / "account-access/scripts/access"
        original[access] = access.stat().st_ino
        path = home / (".codex/AGENTS.md" if root.parent.name == ".agents" else ".claude/CLAUDE.md")
        path.parent.mkdir(exist_ok=True)
        path.write_text("Keep this.\n" + integration.session_guidance(root / "account-access", legacy=True))
    for _ in range(2):
        result = launch(package, home)
        assert result.count("Verified website sign-in command files") == len(names)
        for root in skills:
            access = root / "account-access/scripts/access"
            assert access.stat().st_ino == original[access]
            assert site_skill.check(root)
            entry = root / "account-signin/scripts/signin"
            assert installed.setdefault(root, entry.stat().st_ino) == entry.stat().st_ino
            path = home / (".codex/AGENTS.md" if root.parent.name == ".agents" else ".claude/CLAUDE.md")
            assert path.read_text().startswith("Keep this.\n")
            assert path.read_text().count(integration.SITE_START) == 1
        assert not list(home.rglob(".signin-*"))
        assert not (home / "unexpected-launch").exists()


@pytest.mark.parametrize("number", sorted(LOCAL_SIGNIN_RELEASES))
def test_files_of_every_released_build_are_updated(tmp_path, package, number):
    # Build 145 changed one sentence and refused the files of 142 to 144.
    skills = [host(tmp_path, name) for name in (".agents", ".claude")]
    for name, mode in site_skill.FILES.items():
        source = f"{RELEASES[number].target_source}:integrations/account-signin/{name}"
        released = subprocess.run(["git", "show", source], cwd=companion.ROOT, check=True, capture_output=True).stdout
        for root in skills:
            file = root / "account-signin" / name
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            file.write_bytes(released)
            file.chmod(mode)
    assert launch(package, tmp_path).count("Verified website sign-in command files") == 2
    assert all(site_skill.check(root) for root in skills)


def test_no_connection_modified_files_and_arguments_fail_closed(tmp_path, package):
    launch(package, tmp_path, ok=False)
    one, two = [host(tmp_path, app) for app in (".agents", ".claude")]
    launch(package, tmp_path, "--home", ok=False)
    assert not (one / "account-signin").exists()
    custom = two / "account-signin"
    custom.mkdir()
    (custom / "note").write_text("personal")
    launch(package, tmp_path, ok=False)
    assert (custom / "note").read_text() == "personal" and not (one / "account-signin").exists()


def test_offline_agents_recover_the_same_live_test_task(env, tmp_path, package):
    provider, broker, _ = env
    broker.grant("generic", "demo-web", ["summary"])
    exercise_agents(broker, tmp_path, package, "demo-web", "demo-web", revoke=True)
    assert provider.login_count == 1


def exercise_agents(broker, tmp_path, package, site, account, *, revoke=False, short=False):
    """Drive both installed commands, with a lost reply in a test-only service."""
    root = broker.store.root
    one, two = [tmp_path / app / "skills" for app in (".agents", ".claude")]
    existing = install_skill(broker.store, "generic", one)
    sync_skill(two / "account-access", Path(existing["client_config"]))
    launch(package, tmp_path)
    app = create_app(broker)
    submissions, polls = [], []

    @app.middleware("http")
    async def drop_one_read(request, call_next):
        response = await call_next(request)
        if request.method == "POST" and request.url.path == "/v1/tasks":
            submissions.append(response.status_code)
        if request.method == "GET" and request.url.path.startswith("/v1/tasks/"):
            polls.append(request.url.path.split("/")[-1])
            if len(polls) == 1:
                return JSONResponse({"status": "RETRYABLE", "reason": "service_unavailable"}, status_code=503)
        return response

    server = uvicorn.Server(uvicorn.Config(app, uds=str(root / "service.sock"), log_level="critical", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    def ask(skills, *args):
        proc = subprocess.run([skills / "account-signin/scripts/signin", site, *args], cwd=tmp_path,
                              env={**os.environ, "HOME": str(tmp_path)}, capture_output=True, timeout=120)
        assert not proc.stderr
        return json.loads(proc.stdout)

    try:
        until = time.monotonic() + 10
        while not server.started and time.monotonic() < until:
            time.sleep(.05)
        assert server.started
        if short:
            started = ask(one, "--start")
            assert started["status"] in {"QUEUED", "RUNNING"} and not polls
            assert "authenticated" not in started
            lost = ask(two, "--poll", started["task_id"])
            assert lost["reason"] == "wait_interrupted" and lost["task_id"] == started["task_id"]
            result = ask(two, "--resume", started["task_id"])
            assert result["authenticated_during_task"] is True and result["verified_now"] is False
        else:
            result = ask(one)
            assert set(result) == {"account", "environment", "authenticated", "status", "task_id"}
            assert result["status"] == "COMPLETED" and result["authenticated"] is True
        assert result["account"] == account
        if account == "demo-web":
            assert result["environment"] == "controlled-demo"
        assert len(polls) >= 2 and set(polls) == {result["task_id"]}
        resumed = ask(two, "--resume", result["task_id"])
        assert resumed["verified_now"] is False and resumed["authenticated_during_task"] is True
        if revoke:
            broker.revoke(account=account)
            assert ask(two)["status"] == "DENIED"
        assert submissions == [200]
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


def test_short_tools_can_follow_a_dropped_reply_on_the_other_host(env, tmp_path, package):
    provider, broker, _ = env
    broker.grant("generic", "demo-web", ["summary"])
    exercise_agents(broker, tmp_path, package, "demo-web", "demo-web", short=True)
    assert provider.login_count == 1

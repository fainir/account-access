"""One local setup publishes both commands. All accounts and homes are test fixtures."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from account_access import agent_setup, factors, managed_client, password_import, site_skill
from account_access.demo import DEMO_PASSWORD
from account_access.errors import AccessError
from account_access.install import install_detected
from account_access.models import BrowserOperation, Configuration
from account_access.service import create_app
from account_access.verification_demo import environment, write_password_export


HOSTS = ["codex", "claude"]


def fresh_home(home):
    home.mkdir(mode=0o700)
    for directory in [".codex", ".claude"]:
        (home / directory).mkdir(mode=0o700)
    (home / ".codex/AGENTS.md").write_text("Retain my settings.\n")
    (home / ".claude/CLAUDE.md").write_text("Retain my settings.\n")
    return home


def check_hosts(home):
    for host, instructions in [(".agents", ".codex/AGENTS.md"), (".claude", ".claude/CLAUDE.md")]:
        base = home / host / "skills"
        assert site_skill.check(base)
        text = (home / instructions).read_text()
        assert text.startswith("Retain my settings.\n")
        assert text.count(str(base / "account-signin/SKILL.md")) == 1
        assert text.count(str(base / "account-access/SKILL.md")) == 1


def test_portable_first_run_is_automatic_and_repeatable(env, tmp_path, monkeypatch):
    _, broker, _ = env
    home = fresh_home(tmp_path / "new")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    install_detected(broker.store)
    check_hosts(home)
    command = home / ".claude/skills/account-signin/scripts/signin"
    inode = command.stat().st_ino
    install_detected(broker.store)
    assert command.stat().st_ino == inode
    check_hosts(home)


@pytest.mark.parametrize("conflict", ["foreign", "link", "unsafe"])
def test_both_destinations_checked_before_initial_enrollment(tmp_path, conflict):
    home = fresh_home(tmp_path / "owner")
    target = home / ".claude/skills/account-signin"
    target.parent.mkdir()
    if conflict == "link":
        target.symlink_to(home)
    else:
        target.mkdir()
        (target / "note").write_text("retain")
        if conflict == "unsafe":
            target.chmod(0o777)
    with pytest.raises(AccessError):
        agent_setup.prepare(home, HOSTS, codex_home=home / ".codex")
    assert not (home / agent_setup.RELATIVE).exists()
    assert not (home / ".agents").exists()
    if conflict != "link":
        assert (target / "note").read_text() == "retain"


def test_missing_companion_repair_preserves_client_and_unrelated_files(tmp_path, monkeypatch):
    home = fresh_home(tmp_path / "owner")
    options = {"python": sys.executable, "socket": home / "test.sock", "codex_home": home / ".codex"}
    monkeypatch.setattr("account_access.client.Client.request", lambda *args: {"accounts": []})
    first = agent_setup.install(home, HOSTS, **options)
    check_hosts(home)
    folder = home / ".agents/skills/account-signin"
    saved = home / "previous"
    folder.rename(saved)
    assert agent_setup.status(home, HOSTS, **options)["status"] == "NOT_INSTALLED"
    again = agent_setup.install(home, HOSTS, **options)
    assert first["client_id"] == again["client_id"]
    assert agent_setup.status(home, HOSTS, **options)["status"] == "INSTALLED"
    assert (saved / "scripts/signin").read_bytes() == (folder / "scripts/signin").read_bytes()
    check_hosts(home)


@pytest.mark.parametrize("name", site_skill.FILES)
def test_repair_only_missing_file(tmp_path, monkeypatch, name):
    home = fresh_home(tmp_path / "owner")
    options = {"python": sys.executable, "socket": home / "test.sock", "codex_home": home / ".codex"}
    monkeypatch.setattr("account_access.client.Client.request", lambda *args: {"accounts": []})
    first = agent_setup.install(home, HOSTS, **options)
    folder = home / ".claude/skills/account-signin"
    (folder / name).unlink()
    intact = {f: f.stat().st_ino for f in folder.rglob("*")}
    assert agent_setup.status(home, HOSTS, **options)["status"] == "NOT_INSTALLED"
    assert agent_setup.install(home, HOSTS, **options)["client_id"] == first["client_id"]
    assert all(f.stat().st_ino == original for f, original in intact.items())
    assert agent_setup.status(home, HOSTS, **options)["status"] == "INSTALLED"
    check_hosts(home)


@pytest.mark.parametrize("damage", ["hardlink", "symlink", "edit", "extra", "second_missing"])
def test_repair_refuses_unrecognized_contents(tmp_path, monkeypatch, damage):
    home = fresh_home(tmp_path / "owner")
    options = {"python": sys.executable, "socket": home / "test.sock", "codex_home": home / ".codex"}
    monkeypatch.setattr("account_access.client.Client.request", lambda *args: {"accounts": []})
    agent_setup.install(home, HOSTS, **options)
    folder = home / ".claude/skills/account-signin"
    (folder / "scripts/signin").unlink()
    asset = folder / "SKILL.md"
    if damage == "hardlink":
        os.link(asset, home / "alias")
    elif damage == "symlink":
        asset.rename(home / "alias")
        asset.symlink_to(home / "alias")
    elif damage == "edit":
        asset.write_text("custom")
    elif damage == "extra":
        (folder / "custom").write_text("retain")
    else:
        asset.unlink()
    with pytest.raises(AccessError):
        agent_setup.install(home, HOSTS, **options)
    assert not (folder / "scripts/signin").exists()


@pytest.mark.parametrize("failure", ["second_host", "guidance", "repair"])
def test_failed_setup_retracts_only_new_publications(tmp_path, monkeypatch, failure):
    home = fresh_home(tmp_path / "owner")
    options = {"python": sys.executable, "socket": home / "test.sock", "codex_home": home / ".codex"}
    monkeypatch.setattr("account_access.client.Client.request", lambda *args: {"accounts": []})
    codex, claude = [home / host / "skills/account-signin" for host in (".agents", ".claude")]
    if failure == "repair":
        agent_setup.install(home, HOSTS, **options)
        (claude / "scripts/signin").unlink()
        prior = {f: f.stat().st_ino for base in (codex, claude) for f in base.rglob("*")}

    def interrupt(*args):
        raise OSError("injected")

    with monkeypatch.context() as injection:
        if failure == "second_host":
            original = site_skill.rename_exclusive

            def publish(source, target):
                if target == claude:
                    assert codex.exists()
                    interrupt()
                return original(source, target)

            injection.setattr(site_skill, "rename_exclusive", publish)
        else:
            injection.setattr("account_access.integration.install_session_guidance", interrupt)
        with pytest.raises(AccessError if failure == "second_host" else OSError):
            agent_setup.install(home, HOSTS, **options)
    if failure == "repair":
        assert not (claude / "scripts/signin").exists()
        assert all(f.stat().st_ino == inode for f, inode in prior.items())
    else:
        assert not codex.exists() and not claude.exists()
    agent_setup.install(home, HOSTS, **options)
    check_hosts(home)


@pytest.mark.parametrize("failure", ["second_instructions", "receipt", "concurrent_edit"])
def test_guidance_rollback_preserves_previous_host_settings(tmp_path, monkeypatch, failure):
    from account_access import integration

    home = fresh_home(tmp_path / "owner")
    options = {"python": sys.executable, "socket": home / "test.sock", "codex_home": home / ".codex"}
    monkeypatch.setattr("account_access.client.Client.request", lambda *args: {"accounts": []})
    codex = home / ".codex/AGENTS.md"
    override = home / ".codex/AGENTS.override.md"
    override.write_text("Keep override\n")
    override.chmod(0o640)
    claude = home / ".claude/CLAUDE.md"
    original = {file: (file.read_bytes(), file.stat().st_mode) for file in (codex, override, claude)}
    write = integration.update_guidance
    save = agent_setup.private_file

    def edit(path, *args, **kwargs):
        if failure == "second_instructions" and path == claude:
            raise OSError("injected")
        return write(path, *args, **kwargs)

    def finalize(path, *args, **kwargs):
        if path.name == "installed.json":
            if failure == "concurrent_edit":
                codex.write_text("New owner preferences\n")
            raise OSError("injected")
        return save(path, *args, **kwargs)

    with monkeypatch.context() as injection:
        injection.setattr(integration, "update_guidance", edit)
        injection.setattr(agent_setup, "private_file", finalize)
        with pytest.raises(AccessError if failure == "concurrent_edit" else OSError):
            agent_setup.install(home, HOSTS, **options)
    if failure == "concurrent_edit":
        assert codex.read_text() == "New owner preferences\n"
        del original[codex]
    assert all((file.read_bytes(), file.stat().st_mode) == before for file, before in original.items())
    assert not (home / ".codex/rules/account-access.rules").exists()
    assert not (home / ".agents/skills/account-signin").exists()
    assert not (home / ".claude/skills/account-signin").exists()
    agent_setup.install(home, HOSTS, **options)
    assert agent_setup.status(home, HOSTS, **options)["status"] == "INSTALLED"


@pytest.mark.parametrize("operation", ["status", "summary"])
def test_first_native_setup_and_fresh_signins_without_a_second_installer(operation):
    with tempfile.TemporaryDirectory(prefix="aa-init-", dir="/tmp") as path:
        root = Path(path).resolve()
        home = fresh_home(root / "host")
        with environment(root / "service") as (provider, broker, mailbox):
            store = broker.store
            config = store.config()
            if operation == "status":
                for spec in config.accounts.values():
                    spec.operations = {"status": BrowserOperation(url=spec.operations["summary"].url,
                                         session_only=True, description="Check sign-in")}
            store.configure(Configuration.model_validate(config.model_dump()))
            sock = store.root / "agent.sock"
            options = {"socket": sock, "python": sys.executable, "codex_home": home / ".codex"}
            prepared = agent_setup.prepare(home, HOSTS, **options)
            # This capability exists only inside the newly created temporary fixture.
            managed_client.enroll(store, (home / agent_setup.RELATIVE / "token").read_text())
            server = uvicorn.Server(uvicorn.Config(create_app(broker), uds=str(sock), log_level="critical",
                                                   access_log=False))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            try:
                until = time.monotonic() + 15
                while not server.started and time.monotonic() < until:
                    time.sleep(.05)
                assert server.started
                installed = agent_setup.install(home, HOSTS, **options)
                assert installed["client_id"] == prepared["client_id"]
                assert agent_setup.status(home, HOSTS, **options)["status"] == "INSTALLED"
                check_hosts(home)
                factors.enroll(store, "example-email", {"username": "demo@example.test", "password": DEMO_PASSWORD})
                factors.enroll(store, "example-sms", {"enabled": True})
                preview = password_import.preview(store, write_password_export(root, config).read_text())
                rows = [{"row": str(index), "account": account, "operations": [operation],
                         "include_authenticator": account == "demo-mfa"}
                        for index, account in enumerate(config.accounts)]
                password_import.apply(broker, preview["id"], rows, ["generic"])

                def invoke(host, account):
                    command = home / host / "skills/account-signin/scripts/signin"
                    response = subprocess.run([command, account], cwd=home, env={**os.environ, "HOME": str(home)},
                                              text=True, capture_output=True, timeout=100)
                    assert not response.stderr and DEMO_PASSWORD not in response.stdout
                    return json.loads(response.stdout)

                for attempt, host in enumerate((".agents", ".claude"), 1):
                    listing = invoke(host, "--sites")
                    assert {row["account"] for row in listing["sites"]} == config.accounts.keys()
                    assert listing["verified_now"] is False
                    provider.sessions.clear()
                    for name in config.accounts:
                        if attempt == 2:
                            store.put("login-attempt:" + name, time.time() - 61)
                        result = invoke(host, name)
                        assert result.get("authenticated") is True and result["environment"] == "controlled-demo", result
                        step = broker.task("generic", result["task_id"])["results"][0]
                        assert step["operation"] == operation and step["data"] == {"authenticated": True}
                    assert provider.totp_count == provider.sms_count == mailbox.fetches == provider.email_count == attempt
                assert provider.login_count == 8
                broker.revoke(account="demo-web")
                assert invoke(".claude", "demo-web")["status"] == "DENIED"
                assert provider.login_count == 8
            finally:
                server.should_exit = True
                thread.join(10)
                assert not thread.is_alive()

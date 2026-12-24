"""Exercises the actual local agent command against synthetic providers."""

import importlib.util
import json
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from account_access import catalog, factors, harel_login, integration, password_import, website
from account_access.demo import DEMO_PASSWORD
from account_access.install import install_skill, sync_skill
from account_access.models import BrowserOperation, Configuration
from account_access.service import create_app
from account_access.verification_demo import environment, write_password_export
from scripts.install_site_signin import install

SKILL = Path(__file__).resolve().parents[1] / "integrations/account-signin"
MODULE = importlib.util.spec_from_file_location("signin", SKILL / "scripts/signin.py")
signin = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(signin)
TASK = "a" * 32


def row(account="personal-betterloop", **extra):
    label, desc = signin.PROFILE.get(account, ("Custom", "Status"))
    return {"account": account, "route": "browser", "environment": "live",
            "environment_source": "connector-configuration", "label": label,
            "operations": [{"name": "status", "description": desc}],
            "connection_state": "saved_access", **extra}


def discovery(*rows):
    return {"status": "OK", "service_version": "0.8.0", "accounts": list(rows)}


def completed(**extra):
    step = {"account": "personal-betterloop", "operation": "status", "environment": "live",
            "status": "COMPLETED", "environment_source": "connector-configuration",
            "data": {"authenticated": True, "other": "private"}, **extra}
    return {"status": "COMPLETED", "progress": 1, "total": 1, "task_id": TASK, "results": [step]}


def service(monkeypatch, rows, response=None):
    calls = []

    def invoke(*args):
        calls.append(args)
        if args == ("accounts",):
            return discovery(*rows)
        if args[:2] == ("task", "submit"):
            return {"status": "QUEUED", "task_id": TASK}
        assert args in [("task", "wait", TASK, "--timeout", "60"), ("task", "get", TASK)]
        return response if response is not None else completed()

    monkeypatch.setattr(signin, "call", invoke)
    return calls


def test_available_lists_only_usable_live_routes_without_starting_a_task(monkeypatch):
    def site(name, state, **extra):
        return row(name, connection_state=state, sign_in_origins=["https://" + name + ".example"],
                   sign_in_proof="authenticated", **extra)

    calls = service(monkeypatch, [
        site("saved", "saved_access"),
        site("fresh", "login_recovery_ready", automatic_recovery_available=True),
        site("paused", "needs_attention"),
        site("example", "saved_access", environment="public-example"),
        site("test", "saved_access", environment="controlled-demo"),
        site("revoked", "revoked"), site("incomplete", "login_recovery_ready"),
        site("changed", "needs_review"),
    ])
    result = signin.main(["--available"])
    assert result["status"] == "OK" and result["verified_now"] is False
    assert [site["account"] for site in result["sites"]] == ["saved", "fresh"]
    assert len(signin.main(["--sites"])["sites"]) == 5
    assert signin.main(["paused.example"])["reason"] == "existing_challenge"
    assert calls == [("accounts",)] * 3


def test_a_stopped_task_names_the_services_reason_and_nothing_else(monkeypatch):
    def blocked(reason, account="personal-betterloop", task=TASK):
        return {"status": "NEEDS_USER", "progress": 0, "total": 1, "task_id": task,
                "blocked": {"status": "NEEDS_USER", "reason": reason, "account": account, "challenge": {"reason": "private"}}}

    expected = {"status": "NEEDS_USER", "reason": "existing_challenge", "account": "personal-betterloop", "environment": "live"}
    reason = {"stopped_because": "website_sign_in_rejected"}
    for state in ("saved_access", "needs_attention"):  # The account is paused by the time a later call reads the task.
        for task, extra in [(blocked("website_sign_in_rejected"), reason), (blocked("Call <b>this number</b>"), {}),
                            (blocked(None), {}), (blocked("website_sign_in_rejected", account="other"), {}),
                            (blocked("website_sign_in_rejected", task="f" * 32), {}),
                            ({**blocked("website_unavailable"), "status": "RETRYABLE"}, {})]:
            def invoke(*args, state=state, task=task):
                assert args in [("accounts",), ("task", "get", TASK)]
                return discovery(row(connection_state=state)) if args == ("accounts",) else task

            monkeypatch.setattr(signin, "call", invoke)
            answer = signin.main(["betterloopai.com", "--poll", TASK])
            if state == "saved_access" and (task["task_id"] != TASK or task["blocked"]["account"] == "other"
                                            or task["status"] == "RETRYABLE"):
                assert answer.get("reason") != "existing_challenge" and "stopped_because" not in answer
            else:
                followed = {"task_id": TASK} if state == "saved_access" else {}
                assert answer == {**expected, **extra, **followed}
    # A new request still never starts while its account is paused.
    service(monkeypatch, [row(connection_state="needs_attention")])
    assert signin.main(["betterloopai.com"]) == expected


def test_known_name_and_resume_share_one_task_and_never_forward_provider_data(monkeypatch):
    calls = service(monkeypatch, [row()])
    expected = {"status": "COMPLETED", "task_id": TASK, "authenticated": True,
                "account": "personal-betterloop", "environment": "live"}
    assert signin.main(["Betterloop"]) == expected
    resumed = signin.main(["BETTERLOOPAI.COM", "--resume", TASK])
    assert resumed["task_id"] == TASK and resumed["authenticated_during_task"]
    assert resumed["verified_now"] is False and "authenticated" not in resumed
    assert [c[:2] for c in calls].count(("task", "submit")) == 1
    assert calls[1][-2:] == ("--steps", "personal-betterloop:status")


@pytest.mark.parametrize("site", [
    "", "notbetterloopai.com", "betterloopai.com.example", "user@betterloopai.com",
    "betterloopai.com:443", "https://betterloopai.com/login", "betterloopai.com?ticket=private",
    "betterloopai.com.", "betterloopai.com\n", "betterlооp", "--help", "a" * 260,
])
def test_lookup_is_exact_and_never_visits_input(monkeypatch, site):
    calls = service(monkeypatch, [row()])
    assert signin.main([site])["status"] == "DENIED"
    assert calls in ([], [("accounts",)])


@pytest.mark.parametrize("rows", [
    [], [row(operations=[])], [row(route="oauth")], [row(environment="controlled-demo")],
    [row(environment_source="unknown")], [row(connection_state="revoked")],
    [row(connection_state="needs_setup")], [row(connection_state="needs_review")],
    [row(connection_state="login_recovery_ready", automatic_recovery_available=False)],
    [row(sign_in_origins=[])], [row(sign_in_origins=["https://elsewhere.test"])],
    [row(label="Different")], [row(sign_in_proof="authenticated")],
    [row(), row("other", sign_in_proof="authenticated", sign_in_origins=["https://betterloopai.com"])],
])
def test_missing_or_ambiguous_permission_never_submits_a_task(monkeypatch, rows):
    calls = service(monkeypatch, rows)
    assert signin.main(["betterloop"])["status"] == "DENIED"
    assert calls == [("accounts",)]


def test_harel_prefers_email_and_never_falls_back_across_a_challenge(monkeypatch):
    calls = service(monkeypatch, [row(harel_login.SMS_ACCOUNT), row(
        harel_login.ACCOUNT, connection_state="needs_attention")])
    result = signin.main(["harel"])
    assert result["account"] == harel_login.ACCOUNT and result["status"] == "NEEDS_USER"
    assert calls == [("accounts",)]


def test_available_never_suggests_a_host_that_selects_a_paused_or_ambiguous_route(monkeypatch):
    shared = {"sign_in_origins": ["https://shared.example"], "sign_in_proof": "authenticated"}
    calls = service(monkeypatch, [
        row(harel_login.SMS_ACCOUNT), row(harel_login.ACCOUNT, connection_state="needs_attention"),
        row("left", **shared), row("right", **shared),
        row("betterloop", **shared),
    ])
    result = signin.main(["--available"])
    assert [(item["account"], item["hosts"]) for item in result["sites"]] == [
        (harel_login.SMS_ACCOUNT, []), ("left", []), ("right", [])]
    assert calls == [("accounts",)]


def test_legacy_websites_still_match_reviewed_connectors():
    specs = catalog.entries()
    specs.update({harel_login.ACCOUNT: harel_login.configuration(),
                  harel_login.SMS_ACCOUNT: harel_login.configuration("sms"),
                  "personal-namecheap": catalog.namecheap()})  # Only an earlier Mac still has it.
    from account_access.models import origin
    for account, hosts in signin.LEGACY.items():
        spec = specs[account]
        assert set(spec.operations) == {"status"}
        assert signin.PROFILE[account] == (spec.label, spec.operations["status"].description)
        assert {origin(spec.login_url), *spec.password_import_origins} == {"https://" + host for host in hosts}
        assert spec.operations["status"].session_only == (account not in signin.USERNAME_STATUS)


@pytest.mark.parametrize("changed", [
    {"account": "other"}, {"operation": "inventory"}, {"environment": "controlled-demo"},
    {"environment_source": "legacy-unclassified"}, {"status": "DENIED"},
    {"data": {"authenticated": "true"}}, {"data": {"authenticated": False}},
    {"data": {"username": "private"}}, {"data": None},
])
def test_untrusted_or_unrelated_result_cannot_confirm_a_session(monkeypatch, changed):
    service(monkeypatch, [row()], completed(**changed))
    result = signin.main(["betterloop"])
    assert "authenticated" not in result and "private" not in json.dumps(result)


def test_registered_origin_routes_new_websites_without_aliases(monkeypatch):
    other = row("project", sign_in_origins=["https://account.example.org"], sign_in_proof="authenticated")
    calls = service(monkeypatch, [other], completed(account="project"))
    assert signin.main(["account.example.org"])["authenticated"] is True
    assert calls[1][-1] == "project:status"


def test_resume_is_scoped_and_an_interruption_keeps_the_task(monkeypatch):
    calls = service(monkeypatch, [row()], {"status": "RETRYABLE"})
    assert signin.main(["betterloop", "--resume", TASK])["task_id"] == TASK
    assert len(calls) == 2
    assert signin.main(["betterloop", "--resume", "bad"])["status"] == "DENIED"
    assert len(calls) == 2


@pytest.mark.parametrize("state", ["revoked", "needs_attention", "needs_review", "needs_setup"])
def test_past_success_cannot_override_current_state(monkeypatch, state):
    calls = service(monkeypatch, [row(connection_state=state)])
    answer = signin.main(["betterloop", "--resume", TASK])
    assert answer["status"] in {"NEEDS_USER", "DENIED"} and not {"authenticated", "authenticated_during_task"} & set(answer)
    # Only a paused account reads its own task once more, to say why it stopped.
    assert calls == [("accounts",)] + [("task", "get", TASK)] * (state == "needs_attention")


@pytest.mark.parametrize("status", ["DENIED", "NEEDS_USER", "RETRYABLE"])
def test_discovery_retains_failure_status_without_details(monkeypatch, status):
    monkeypatch.setattr(signin, "call", lambda *_: {"status": status, "message": "private"})
    assert signin.main(["betterloop"]) == {"status": status, "reason": "account_access_unavailable"}


def test_transport_timeout_keeps_task_id(monkeypatch):
    def invoke(*args):
        if args[0] == "accounts":
            return discovery(row())
        if args[1] == "submit":
            return {"status": "QUEUED", "task_id": TASK}
        raise subprocess.TimeoutExpired("access", 90)
    monkeypatch.setattr(signin, "call", invoke)
    result = signin.main(["betterloop"])
    assert result["task_id"] == TASK and result["reason"] == "wait_interrupted"


def test_legacy_username_proof_is_strict_and_never_returned(monkeypatch):
    name = "personal-namecheap"
    for data, expected in [({"username": "private"}, True), ({"username": "private", "authenticated": False}, False)]:
        service(monkeypatch, [row(name)], completed(account=name, data=data))
        response = signin.main(["namecheap"])
        assert (response.get("authenticated") is True) == expected
        assert "private" not in json.dumps(response)


def test_the_name_namecheap_finds_the_website_sign_in_that_took_over(env):
    _, broker, _ = env
    config = broker.store.config()
    config.accounts["personal-namecheap"] = catalog.namecheap()
    broker.store.configure(config)
    broker.store.put("credential:personal-namecheap", {"username": "fictional-user", "password": "fictional-password"})
    broker.grant("test", "personal-namecheap", ["status"])
    before = signin.match(signin.NAMES["namecheap"], broker.accounts("test"))
    added = website.register(broker.store, {"login_url": catalog.NAMECHEAP_LOGIN, "earlier": "personal-namecheap", "consent": True})["account"]
    after = [signin.match(name, broker.accounts("test")) for name in (signin.NAMES["namecheap"], added)]
    assert "personal-namecheap" in json.dumps(before) and "personal-namecheap" not in json.dumps(after)
    assert all(added in json.dumps(found) for found in after)


def test_non_session_status_is_not_a_legacy_route(env):
    _, broker, _ = env
    config = broker.store.config()
    fake = catalog.namecheap()
    fake.login_url = "https://different.example.org/login"
    config.accounts["personal-namecheap"] = fake
    broker.store.configure(config)
    broker.grant("test", "personal-namecheap", ["status"])
    response = broker.accounts("test")
    record = next(r for r in response["accounts"] if r["account"] == "personal-namecheap")
    assert record["sign_in_origins"] == []
    assert not signin.match("www.namecheap.com", response)


def test_signin_origins_only_for_granted_session_status(env):
    _, broker, _ = env
    config = broker.store.config()
    spec = catalog.betterloop()
    spec.operations["other"] = spec.operations["status"].model_copy()
    config.accounts["site"] = spec
    broker.store.configure(config)
    broker.grant("test", "site", ["other"])

    def visible():
        return next(r for r in broker.accounts("test")["accounts"] if r["account"] == "site")

    assert "sign_in_origins" not in visible()
    broker.grant("test", "site", ["status"])
    assert visible()["sign_in_origins"] == ["https://betterloopai.com"]
    broker.grant("test", "site", ["other"])
    assert "sign_in_origins" not in visible()


def test_additive_install_is_idempotent_and_preserves_other_skills(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    for host in (".agents", ".claude"):
        launcher = tmp_path / host / "skills/account-access/scripts/access"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("original")
        launcher.chmod(0o700)
    paths = install(tmp_path)
    assert len(paths) == 2 and install(tmp_path) == paths
    paths[1].write_text("custom")
    with pytest.raises(ValueError, match="unchanged"):
        install(tmp_path)
    assert paths[1].read_text() == "custom" and launcher.read_text() == "original"


def test_install_refuses_an_alias_before_changing_any_host(tmp_path):
    for host in (".agents", ".claude"):
        launcher = tmp_path / host / "skills/account-access/scripts/access"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("original")
        launcher.chmod(0o700)
    (tmp_path / ".claude/skills/account-signin").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        install(tmp_path)
    assert not (tmp_path / ".agents/skills/account-signin").exists()


@pytest.mark.parametrize("damaged", [False, True])
def test_upgrade_preserves_earlier_app_guidance_and_rolls_back_the_pair(tmp_path, monkeypatch, damaged):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    saved = {}
    for host, filename in ((".agents", ".codex/AGENTS.md"), (".claude", ".claude/CLAUDE.md")):
        skill = tmp_path / host / "skills/account-access"
        launcher = skill / "scripts/access"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("retained")
        launcher.chmod(0o700)
        instructions = tmp_path / filename
        instructions.parent.mkdir(exist_ok=True)
        original = integration.session_guidance(skill, legacy=True)
        body = "Owner preferences\n" + original + "\nOther instructions\n"
        if damaged and host == ".claude":
            body += "<!-- account-signin:automatic:start -->\nLocal edits\n"
        instructions.write_text(body)
        instructions.chmod(0o600)
        saved[instructions] = (body, original)
    if damaged:
        with pytest.raises(ValueError, match="left unchanged"):
            install(tmp_path)
        for file, (body, _) in saved.items():
            assert file.read_text() == body
        assert not list(tmp_path.glob("*/skills/account-signin"))
        return
    assert len(install(tmp_path)) == 2
    before = {file: file.stat().st_ino for file in saved}
    assert len(install(tmp_path)) == 2
    for file, (_, original) in saved.items():
        updated = file.read_text()
        assert updated.startswith("Owner preferences\n" + original)
        assert updated.endswith("\nOther instructions\n")
        assert updated.count("account-signin/SKILL.md") == 1
        assert file.stat().st_ino == before[file] and file.stat().st_mode & 0o777 == 0o600
    integration.install_session_guidance(tmp_path, ["codex", "claude"])
    for file in saved:
        updated = file.read_text()
        assert integration.SITE_START not in updated and updated.count("account-signin/SKILL.md") == 1
        assert updated.startswith("Owner preferences\n") and updated.endswith("\nOther instructions\n")


def test_upgrade_does_not_touch_unmanaged_or_newer_guidance(tmp_path, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    skill = tmp_path / ".agents/skills/account-access"
    launcher = skill / "scripts/access"
    launcher.parent.mkdir(parents=True)
    launcher.touch(mode=0o700)
    directory = tmp_path / ".codex"
    directory.mkdir()
    files = {directory / "AGENTS.md": "Owner instructions only",
             directory / "AGENTS.override.md": integration.session_guidance(skill)}
    for file, body in files.items():
        file.write_text(body)
    assert len(install(tmp_path)) == 1
    assert all(file.read_text() == body for file, body in files.items())
    file = directory / "AGENTS.md"
    block = integration.session_guidance(skill, legacy=True)
    customized = block.replace("SKILL.md", "SKILL.md.bak")
    file.write_text(customized)
    install(tmp_path)
    assert file.read_text() == customized
    file.write_text(block + "\x00")
    with pytest.raises(ValueError, match="Invalid session"):
        install(tmp_path)
    assert file.read_text() == block + "\x00"
    body = block + "x" * (65536 - len(block.encode()))
    file.write_text(body)
    with pytest.raises(ValueError, match="too large"):
        install(tmp_path)
    assert file.read_text() == body


def test_upgrade_only_supplements_the_active_codex_namespace(tmp_path, monkeypatch):
    profile = tmp_path / "tools/codex"
    monkeypatch.setenv("CODEX_HOME", str(profile))
    skill = tmp_path / ".agents/skills/account-access"
    launcher = skill / "scripts/access"
    launcher.parent.mkdir(parents=True)
    launcher.touch(mode=0o700)
    old = integration.session_guidance(skill, legacy=True)
    default = tmp_path / ".codex"
    for folder in (profile, default):
        folder.mkdir(parents=True)
        (folder / "AGENTS.md").write_text(old)
    assert len(install(tmp_path)) == 1
    assert (default / "AGENTS.md").read_text() == old
    assert (profile / "AGENTS.md").read_text() == old + "\n\n" + integration.legacy_supplement(skill)


@pytest.mark.parametrize("operation", ["status", "summary"])
def test_both_agent_commands_after_one_import_and_session_expiry(operation, monkeypatch):
    monkeypatch.delenv("CODEX_HOME", raising=False)
    with tempfile.TemporaryDirectory(prefix="signin-", dir="/tmp") as temporary:
        root = Path(temporary)
        with environment(root) as (provider, broker, mailbox):
            config = broker.store.config()
            if operation == "status":
                for spec in config.accounts.values():
                    spec.operations = {"status": BrowserOperation(
                        url=spec.operations["summary"].url, session_only=True, description="Check sign-in")}
            broker.store.configure(Configuration.model_validate(config.model_dump()))
            codex, claude = root / ".agents/skills", root / ".claude/skills"
            installed = install_skill(broker.store, "generic", codex)
            sync_skill(claude / "account-access", Path(installed["client_config"]))
            assert len(install(root)) == 2
            factors.enroll(broker.store, "example-email", {"username": "demo@example.test", "password": DEMO_PASSWORD})
            factors.enroll(broker.store, "example-sms", {"enabled": True})
            export = write_password_export(root, config)
            preview = password_import.preview(broker.store, export.read_text())
            selection = [{"row": str(i), "account": handle, "operations": [operation],
                          "include_authenticator": handle == "demo-mfa"}
                         for i, handle in enumerate(config.accounts)]
            password_import.apply(broker, preview["id"], selection, ["generic"])
            server = uvicorn.Server(uvicorn.Config(create_app(broker), uds=str(root / "service.sock"),
                                                   log_level="critical", access_log=False))
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()

            def invoke(host, *args):
                proc = subprocess.run([host / SKILL.name / "scripts/signin", *args], cwd=root,
                                      capture_output=True, text=True, timeout=110)
                assert not proc.stderr and DEMO_PASSWORD not in proc.stdout
                return json.loads(proc.stdout)

            try:
                deadline = time.monotonic() + 10
                while not server.started and time.monotonic() < deadline:
                    time.sleep(.05)
                assert server.started
                for n, host in enumerate((codex, claude), 1):
                    listing = invoke(host, "--sites")
                    assert listing["verified_now"] is False
                    assert {site["account"] for site in listing["sites"]} == set(config.accounts)
                    assert provider.login_count == (n - 1) * 4
                    if n > 1:
                        # Move only the synthetic accounts beyond the repeat-login cooldown.
                        for handle in config.accounts:
                            broker.store.put("login-attempt:" + handle, time.time() - 61)
                    provider.sessions.clear()
                    for account in config.accounts:
                        result = invoke(host, account)
                        assert result["status"] == "COMPLETED", result
                        assert result["authenticated"] and result["environment"] == "controlled-demo"
                        assert set(result) == {"account", "environment", "authenticated", "status", "task_id"}
                        saved = broker.task("generic", result["task_id"])["results"][0]
                        assert saved["data"] == {"authenticated": True}
                        if operation == "summary":
                            assert saved["session_site"] == account
                    assert provider.totp_count == provider.sms_count == provider.email_count == mailbox.fetches == n
                historical = invoke(codex, account, "--resume", result["task_id"])
                assert historical["authenticated_during_task"] is True and historical["verified_now"] is False
                assert historical["task_id"] == result["task_id"]
                assert provider.login_count == 8
                broker.revoke(account=account)
                assert invoke(claude, account)["status"] == "DENIED"
            finally:
                server.should_exit = True
                thread.join(timeout=10)
                assert not thread.is_alive()


@pytest.mark.parametrize("state", ["saved_access", "needs_attention"])
def test_builtin_alias_cannot_steal_another_accounts_literal_handle(monkeypatch, state):
    other = row("betterloop", sign_in_origins=["https://elsewhere.test"], sign_in_proof="authenticated",
                connection_state=state)
    calls = service(monkeypatch, [row(), other])
    assert signin.main(["betterloop"])["reason"] == "multiple_approved_accounts"
    assert calls == [("accounts",)]


@pytest.mark.parametrize("windows", [1, 2, 3])
def test_slow_service_waits_on_the_original_task_without_starting_another(monkeypatch, windows):
    calls = []

    def invoke(*args):
        calls.append(args)
        if args == ("accounts",):
            return discovery(row())
        if args[1] == "submit":
            return {"status": "QUEUED", "task_id": TASK}
        assert args == ("task", "wait", TASK, "--timeout", "60")
        if calls.count(args) <= windows:
            return {"status": "RUNNING", "task_id": TASK, "total": 1, "wait_timed_out": True}
        return completed()

    monkeypatch.setattr(signin, "call", invoke)
    result = signin.main(["betterloop"])
    assert result["task_id"] == TASK
    assert sum(c[:2] == ("task", "submit") for c in calls) == 1
    assert len(calls) == min(3, windows + 1) + 2
    assert result["status"] == ("RUNNING" if windows == 3 else "COMPLETED")


@pytest.mark.parametrize("state", ["QUEUED", "RUNNING", "RETRYABLE"])
def test_stopped_worker_cannot_look_like_an_active_signin(monkeypatch, state):
    task = {"status": state, "total": 1, "task_id": TASK, "wait_timed_out": True,
            "background_recovery": {"status": "STOPPED", "details": "private"}}
    calls = service(monkeypatch, [row()], task)
    response = signin.main(["betterloop"])
    assert response["status"] == "RETRYABLE" and response["reason"] == "background_worker_stopped"
    assert response["task_id"] == TASK and "private" not in json.dumps(response)
    assert [c[:2] for c in calls] == [("accounts",), ("task", "submit"), ("task", "wait")]


def imported(index, state="login_recovery_ready"):
    return row(f"website-{index:024x}", label=f"site{index}.example.com", connection_state=state,
               operations=[{"name": "session", "description": "Confirm signed-in status only"}],
               automatic_recovery_available=state != "needs_attention", session_operation="session",
               sign_in_origins=[f"https://site{index}.example.com"], sign_in_proof="authenticated")


def test_hundreds_of_imported_websites_are_listed_by_name_only(monkeypatch):
    from account_access import cli
    rows = [row(), *(imported(index, "needs_attention" if index < 2 else "login_recovery_ready") for index in range(700))]
    calls = service(monkeypatch, rows)
    everything, usable = signin.main(["--sites"]), signin.main(["--available"])
    assert [site["account"] for site in everything["sites"]] == [site["account"] for site in usable["sites"]] == ["personal-betterloop"]
    assert everything["websites"]["count"] == 700 and usable["websites"]["count"] == 698
    assert everything["websites"]["hosts_by_state"]["needs_attention"] == ["site0.example.com", "site1.example.com"]
    assert "site699.example.com" in usable["websites"]["hosts_by_state"]["login_recovery_ready"]
    assert len(json.dumps(everything)) < 20_000 and len(calls) == 2
    listed = cli.brief(discovery(*rows))
    assert [item["account"] for item in listed["accounts"]] == ["personal-betterloop"] and listed["service_version"] == "0.8.0"
    assert listed["websites"]["count"] == 700 and len(json.dumps(listed)) < 20_000 < len(json.dumps(discovery(*rows)))
    few = discovery(*rows[:21])
    assert cli.brief(few) == few
    assert cli.brief({"status": "DENIED"}) == {"status": "DENIED"}


@pytest.mark.parametrize("cause", ["timeout", "unavailable", "denied", "paused"])
def test_only_retry_a_transient_discovery_before_any_task(monkeypatch, cause):
    calls = []

    def invoke(*args):
        calls.append(args)
        assert args == ("accounts",)
        if len(calls) == 2:
            return discovery(row())
        if cause == "timeout":
            raise subprocess.TimeoutExpired("access", 90)
        if cause == "unavailable":
            return {"status": "RETRYABLE", "reason": "service_unavailable"}
        return {"status": "DENIED" if cause == "denied" else "NEEDS_USER"}

    monkeypatch.setattr(signin, "call", invoke)
    result = signin.main(["--sites"])
    if cause in {"timeout", "unavailable"}:
        assert len(calls) == 2 and result["status"] == "OK" and result["verified_now"] is False
    else:
        assert len(calls) == 1 and result["status"] in {"DENIED", "NEEDS_USER"}


def test_host_uses_granted_page_without_accepting_regular_read_data(monkeypatch):
    other = row("project", operations=[{"name": "summary"}], session_operation="summary",
                sign_in_origins=["https://project.example"], sign_in_proof="authenticated")
    answer = completed(account="project", operation="summary", data={"authenticated": True})
    calls = service(monkeypatch, [other], answer)
    assert signin.main(["project.example"])["status"] == "DENIED"
    assert calls[1][-4:] == ("--steps", "project:summary", "--session-site", "project.example")
    answer["results"][0]["session_site"] = "project.example"
    assert signin.main(["project.example"])["authenticated"] is True
    answer["results"][0]["data"]["private"] = "secret"
    assert signin.main(["project.example"])["status"] == "DENIED"

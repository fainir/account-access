"""An existing read can prove a session without reading or disclosing fields."""

import hashlib
from pathlib import Path
import subprocess
import time

import pytest

from account_access import site_skill
from account_access.account_context import AgentTaskRequest, session_route
from account_access.errors import AccessError


def test_discovery_is_one_snapshot_and_never_reuses_old_permissions(env, monkeypatch):
    provider, broker, _ = env
    store = broker.store
    original_db = store.db
    opened = []

    def count():
        opened.append(1)
        return original_db()

    monkeypatch.setattr(store, "db", count)

    def visible():
        opened.clear()
        result = {row["account"]: row for row in broker.accounts("test")["accounts"]}
        assert len(opened) == 1
        return result

    assert set(visible()) == {"demo-web", "demo-mfa", "demo-api"}
    broker.grant("test", "demo-web", ["summary"], expires=time.time() - 1)
    assert "demo-web" not in visible()
    store.challenge("demo-mfa", "device", "browser_device_required")
    assert visible()["demo-mfa"]["connection_state"] == "needs_attention"
    config = store.config()
    config.accounts["demo-mfa"].label = "Changed"
    store.configure(config)
    assert set(visible()) == {"demo-api"}
    broker.revoke(principal="test")
    assert not visible()
    assert provider.login_count == provider.api_count == 0


def request(account="demo-web", site="demo-web"):
    return AgentTaskRequest(key="session-test", session_site=site,
                            steps=[{"account": account, "operation": "summary"}])


def test_session_is_reduced_before_extraction_and_safe_on_downgrade(env, monkeypatch):
    _, broker, _ = env
    seen = []

    def read(account, op, spec, **kwargs):
        assert op.session_only and not op.fields
        assert spec.operations["summary"].fields
        assert op.url == spec.operations["summary"].url
        seen.append(account)
        return {"authenticated": True}

    monkeypatch.setattr(broker.browser, "read", read)
    task = broker.submit("test", request())
    assert task["task_id"] == broker.submit("test", request())["task_id"]
    with pytest.raises(AccessError, match="idempotency_key_conflict"):
        broker.submit("test", request(site=None))
    saved = broker.store.get("job:" + task["task_id"])
    with pytest.raises(AccessError, match="unknown_account_or_operation"):
        broker.permit("test", "demo-web", saved["steps"][0]["operation"])
    broker.advance(task["task_id"])
    answer = broker.task("test", task["task_id"])["results"][0]
    assert seen == ["demo-web"]
    assert answer["session_site"] == "demo-web" and answer["data"] == {"authenticated": True}
    broker.revoke(account="demo-web")
    with pytest.raises(AccessError):
        broker.task("test", task["task_id"])


@pytest.mark.parametrize("case", ["api", "wrong-host", "two-steps", "revoked", "reconfigured"])
def test_refusal_before_provider_activity(env, case):
    provider, broker, _ = env
    req = request()
    if case == "api":
        req = request("demo-api", site="demo-api")
    if case == "wrong-host":
        req = request(site="elsewhere.example")
    if case == "two-steps":
        req.steps.append(req.steps[0])
    if case in {"api", "wrong-host", "two-steps"}:
        with pytest.raises(AccessError):
            broker.submit("test", req)
    else:
        task = broker.submit("test", req)
        if case == "revoked":
            broker.revoke(account="demo-web")
        else:
            config = broker.store.config()
            config.accounts["demo-web"].label = "Different profile"
            broker.store.configure(config)
            broker.grant("test", "demo-web", ["summary"])
        broker.advance(task["task_id"])
        with pytest.raises(AccessError):
            broker.task("test", task["task_id"])
    assert provider.login_count == provider.api_count == 0


@pytest.mark.parametrize("data", [{"authenticated": True, "unexpected": "hidden"}, {"authenticated": 1},
                                 {"authenticated": False}, {"balance": "hidden"}])
def test_unexpected_browser_output_never_enters_the_task(env, monkeypatch, data):
    _, broker, _ = env
    monkeypatch.setattr(broker.browser, "read", lambda *a, **kw: data)
    task = broker.submit("test", request())
    broker.advance(task["task_id"])
    answer = broker.task("test", task["task_id"])
    assert answer["status"] == "DENIED" and not answer["results"] and "hidden" not in str(answer)


def test_only_one_permitted_page_on_the_login_origin(env):
    _, broker, _ = env
    spec = broker.store.config().accounts["demo-web"]
    spec.login_url = "https://site.example/login"
    spec.login_resources = ["https://static.example/site"]
    spec.operations["summary"].url = "https://site.example/account"
    spec.operations["other"] = spec.operations["summary"].model_copy(update={"url": "https://site.example/profile"})
    spec.operations["foreign"] = spec.operations["summary"].model_copy(update={"url": "https://elsewhere.example/"})
    assert not session_route("test", spec, ["foreign"])
    assert not session_route("test", spec, ["summary", "other"])
    route = session_route("test", spec, ["summary", "foreign"])
    assert route == {"sign_in_origins": ["https://site.example"], "sign_in_proof": "authenticated",
                     "session_operation": "summary"}
    spec.operations["status"] = spec.operations["summary"]
    assert not session_route("test", spec, ["summary"])


def previous_install(home, monkeypatch):
    roots = [home / host / "skills" for host in (".agents", ".claude")]
    for root in roots:
        launcher = root / "account-access/scripts/access"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("retained")
        launcher.chmod(0o700)
    site_skill.install(home)
    for root in roots:
        (root / "account-signin/SKILL.md").write_text("previous")
    hashes = {name: hashlib.sha256((roots[0] / "account-signin" / name).read_bytes()).hexdigest()
              for name in site_skill.FILES}
    monkeypatch.setattr(site_skill, "PREVIOUS", hashes)
    return roots


def test_prior_pair_upgrades_atomically_and_rolls_back_on_failure(tmp_path, monkeypatch):
    roots = previous_install(tmp_path, monkeypatch)
    with pytest.raises(RuntimeError, match="interrupted"):
        with site_skill.publish(roots):
            assert all(site_skill.check(root) for root in roots)
            raise RuntimeError("interrupted")
    for root in roots:
        assert (root / "account-signin/SKILL.md").read_text() == "previous"
        assert not list(root.glob(".signin-*"))
    assert len(site_skill.install(tmp_path)) == 2
    for root in roots:
        assert site_skill.check(root) and not list(root.glob(".signin-*"))
        assert (root / "account-access/scripts/access").read_text() == "retained"
    for name in site_skill.FILES:
        (roots[0] / "account-signin" / name).unlink()
        site_skill.install(tmp_path)
        assert site_skill.check(roots[0]) and not list(roots[0].glob(".signin-*"))


def test_local_edits_on_either_host_prevent_both_upgrades(tmp_path, monkeypatch):
    roots = previous_install(tmp_path, monkeypatch)
    (roots[1] / "account-signin/scripts/signin.py").write_text("local")
    with pytest.raises(ValueError):
        site_skill.install(tmp_path)
    assert (roots[0] / "account-signin/SKILL.md").read_text() == "previous"
    assert (roots[1] / "account-signin/scripts/signin.py").read_text() == "local"


def test_the_command_that_shipped_with_the_installed_app_can_be_upgraded(tmp_path, monkeypatch):
    roots = previous_install(tmp_path, monkeypatch)
    for root in roots:
        for name, mode in site_skill.FILES.items():
            shipped = subprocess.run(["git", "show", "1fa551f:integrations/account-signin/" + name], capture_output=True, check=True,
                                     cwd=Path(__file__).parents[1]).stdout
            (root / "account-signin" / name).write_bytes(shipped)
            (root / "account-signin" / name).chmod(mode)
        assert not site_skill.check(root)
    assert len(site_skill.install(tmp_path)) == 2 and all(site_skill.check(root) for root in roots)

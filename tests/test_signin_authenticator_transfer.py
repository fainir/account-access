"""Complete a paused status request through one local, fictional authenticator transfer."""

import json
import tempfile
import threading
import time
from pathlib import Path

import httpx2 as httpx

from account_access import password_import, site_skill
from account_access.catalog import LEMON_ACCOUNT, LEMON_SOURCE
from account_access.install import install_skill, sync_skill
from account_access.owner import make_owner_server
from account_access.verification_demo import environment
from test_authenticator_import import uri
from test_lemonsqueezy import PASSWORD, PRIVATE, SEED, USER, fixture
from test_signin_restart import invoke, service


def finish_setup(broker):
    """Use the same three owner operations as the Mac batch import screen."""
    server, token = make_owner_server(broker, guided=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        headers = {"Authorization": "Bearer " + token, "Origin": base}
        with httpx.Client(base_url=base, headers=headers, trust_env=False) as owner:
            review = owner.post("/owner/authenticator/batch-preview", json={"uris": [uri()]})
            assert review.status_code == 200 and SEED not in review.text
            sources = review.json()["sources"]
            assert any(s["id"] == LEMON_SOURCE and s["accounts"] == [LEMON_ACCOUNT] for s in sources)
            enrolled = owner.post("/owner/authenticator/batch-apply", json={
                "id": review.json()["id"], "selections": [{"source": LEMON_SOURCE, "index": 0}]})
            assert enrolled.json() == {"status": "ENROLLED", "sources": [LEMON_SOURCE], "kind": "totp"}
            result = owner.post("/owner/verify", json={"account": LEMON_ACCOUNT})
            assert result.status_code == 200
            job = result.json()["id"]
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                state = owner.get("/owner/state").json()["connection_jobs"][job]
                if state["status"] != "RUNNING":
                    assert state["status"] == "CONNECTED", state["status"]
                    return
                time.sleep(.2)
            raise AssertionError("Owner verification did not complete")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def exercise(home, env):
    with fixture(env, application_login_bridge=True) as (broker, attempts, _, session):
        store = broker.store
        spec = store.config().accounts[LEMON_ACCOUNT]
        assert store.config().test_mode and spec.login_url.startswith("http://127.0.0.1:")
        # Start with the local connector but none of the fixture's preloaded inputs.
        store.put("credential:" + LEMON_ACCOUNT, None)
        store.put("source:" + LEMON_SOURCE, None)
        hosts = [home / host / "skills" for host in (".agents", ".claude")]
        client = install_skill(store, "generic", hosts[0])
        sync_skill(hosts[1] / "account-access", Path(client["client_config"]))
        site_skill.install(home)
        codex, claude = [root / "account-signin/scripts/signin" for root in hosts]
        csv = f"url,username,password\n{spec.login_url},{USER},{PASSWORD}\n"
        reviewed = password_import.preview(store, csv)
        password_import.apply(broker, reviewed["id"], [
            {"row": "0", "account": LEMON_ACCOUNT, "operations": ["status"]}], ["generic"])

        def permissions():
            return [(row["account"], op["name"]) for row in broker.accounts("generic")["accounts"]
                    for op in row["operations"]]

        assert permissions() == [(LEMON_ACCOUNT, "status")]
        unrelated = store.challenge("demo-web", "device", "browser_device_required")
        with service(store.root, "run") as first_worker:
            paused = invoke(codex, LEMON_ACCOUNT, success=False)
            assert paused["status"] == "NEEDS_USER" and paused["reason"] == "existing_challenge"
            task = paused["task_id"]
            blocked = broker.task("generic", task)
            assert blocked["blocked"]["reason"] == "authenticator_not_enrolled"
            assert blocked["progress"] == 0 and attempts == []

        # Owner verification also tries to tick the queue. Hold this job so
        # only the replacement service can finish it, even on a slow machine.
        with store.lock("job:" + task):
            finish_setup(broker)
        queued = broker.task("generic", task)
        assert queued["status"] == "QUEUED" and queued["blocked"] is None
        assert queued["progress"] == 0 and queued["results"] == []
        assert permissions() == [(LEMON_ACCOUNT, "status")]
        assert attempts == ["password", "totp"] and not store.pending(LEMON_ACCOUNT)
        generation = store.get("source-generation:" + LEMON_SOURCE)
        assert generation is not None
        with service(store.root, "run") as next_worker:
            assert first_worker != next_worker
            completed = invoke(claude, LEMON_ACCOUNT, "--resume", task)
            assert completed == {"status": "COMPLETED", "task_id": task, "account": LEMON_ACCOUNT,
                                 "authenticated_during_task": True, "verified_now": False,
                                 "environment": "controlled-demo"}
            assert attempts == ["password", "totp"]
            session["valid"] = False
            store.put("login-attempt:" + LEMON_ACCOUNT, 0)  # Advance only the synthetic cooldown.
            fresh = invoke(codex, LEMON_ACCOUNT)
            assert fresh["status"] == "COMPLETED" and fresh["authenticated"] is True
            assert fresh["task_id"] != task and fresh["environment"] == "controlled-demo"
            assert attempts == ["password", "totp"] * 2
            assert store.get("source-generation:" + LEMON_SOURCE) == generation
            assert permissions() == [(LEMON_ACCOUNT, "status")]
            assert [item["id"] for item in store.pending("demo-web")] == [unrelated["id"]]
            assert all(s not in json.dumps([paused, completed, fresh]) for s in (USER, PASSWORD, SEED, PRIVATE))
            broker.revoke(account=LEMON_ACCOUNT)
            assert invoke(claude, LEMON_ACCOUNT, success=False)["status"] == "DENIED"
            assert attempts == ["password", "totp"] * 2


def test_pending_signin_survives_transfer_and_worker_restart():
    with tempfile.TemporaryDirectory(prefix="aa-transfer-", dir="/tmp") as folder:
        home = Path(folder).resolve()
        with environment(home / "service") as env:
            exercise(home, env)

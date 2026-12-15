import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx2 as httpx
import pytest
import uvicorn

from account_access.demo import DEMO_PASSWORD, DEMO_SEED
from account_access.install import install_skill, sync_skill
from account_access.models import TaskRequest
from account_access.owner import make_owner_server
from account_access.service import create_app
from account_access.verification_demo import environment, write_password_export


REOPENED_WORKER = """
import json, os, sqlite3, sys, time
from pathlib import Path
from account_access.broker import Broker
from account_access.models import TaskRequest
from account_access.storage import Store, load_key

root = Path(sys.argv[1])
handles = json.loads(sys.argv[2])
# Only this test's temporary synthetic vault is opened. Nothing uses the
# owner's keychain, installation or Messages database.
store = Store(root, load_key(root, root / "demo.key"))
worker = Broker(store)
messages = root / "example-messages.db"
def baseline(*_):
    with sqlite3.connect(messages) as db:
        return db.execute("SELECT COALESCE(MAX(ROWID),0) FROM message").fetchone()[0]
worker.codes.messages_baseline = baseline
worker.codes.messages = lambda source_id, source, started, used: worker.codes.messages_at(
    messages, source, started, used, after_row=store.get("code-window:" + source_id)["after_row"])
for handle in handles:
    store.put("login-attempt:" + handle, 0)  # Accelerated fixture cooldown only.
request = TaskRequest.model_validate({"key": "after-process-restart", "steps": [
    {"account": handle, "operation": "summary"} for handle in handles]})
task = worker.submit("generic", request)
deadline = time.monotonic() + 30
while time.monotonic() < deadline:
    worker.tick()
    result = worker.task("generic", task["task_id"])
    if result["status"] == "COMPLETED":
        break
    time.sleep(.1)
print(json.dumps({"pid": os.getpid(), "result": result}))
"""


def run_with_agent_launchers(broker, installation, handles):
    root = broker.store.root
    codex = Path(installation["skill_path"]) / "scripts/access"
    claude_skill = root / ".claude/skills/account-access"
    sync_skill(claude_skill, Path(installation["client_config"]))
    claude = claude_skill / "scripts/access"
    server = uvicorn.Server(uvicorn.Config(create_app(broker), uds=str(root / "service.sock"),
                                           log_level="critical", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)

    def invoke(launcher, *args):
        response = subprocess.run([launcher, *args], cwd=root, capture_output=True, text=True, timeout=65)
        assert response.returncode == 0
        assert not response.stderr
        assert DEMO_PASSWORD not in response.stdout and DEMO_SEED not in response.stdout
        return json.loads(response.stdout)

    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(.05)
        assert server.started
        discovery = invoke(codex, "accounts")
        assert discovery["environment"] == "controlled-demo"
        assert {item["account"] for item in discovery["accounts"]} == set(handles)
        assert all(item["verified_now"] is False for item in discovery["accounts"])
        steps = ",".join(f"{handle}:summary" for handle in handles)
        submit = ("task", "submit", "--key", "shared-agent-journey", "--steps", steps)
        job = invoke(codex, *submit)
        result = invoke(claude, "task", "wait", job["task_id"], "--timeout", "45")
        assert result["task_id"] == job["task_id"]
        assert [step["account"] for step in result["results"]] == handles
        assert all(step["status"] == "COMPLETED" and step["environment"] == "controlled-demo"
                   for step in result["results"])
        assert invoke(codex, *submit) == result
        return result
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


@pytest.mark.parametrize("execution", ["direct", "restart", "launchers"])
def test_owner_import_and_three_verification_channels_complete_one_task(execution):
    with tempfile.TemporaryDirectory(prefix="aa-mfa-", dir="/tmp") as temporary:
        root = Path(temporary)
        with environment(root) as (provider, broker, mailbox):
            installation = install_skill(broker.store, "generic", root / "skills")
            server, token = make_owner_server(broker, guided=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            headers = {"Authorization": "Bearer " + token, "Origin": base}
            try:
                with httpx.Client(base_url=base, trust_env=False, timeout=20) as client:
                    assert client.post("/owner/source", json={}).status_code == 403
                    for source, credential in [("demo-totp", {"seed": DEMO_SEED}),
                                               ("example-email", {"username": "demo@example.test", "password": DEMO_PASSWORD}),
                                               ("example-sms", {"enabled": True})]:
                        assert client.post("/owner/source", json={"source": source, "credential": credential}, headers=headers).status_code == 200
                    state = client.get("/owner/state", headers=headers).json()
                    assert DEMO_SEED not in json.dumps(state) and DEMO_PASSWORD not in json.dumps(state)
                    csv = write_password_export(root, broker.store.config()).read_text()
                    preview = client.post("/owner/import/preview", json={"csv": csv}, headers=headers).json()
                    assert DEMO_PASSWORD not in json.dumps(preview)
                    handles = list(broker.store.config().accounts)
                    selections = [{"row": str(index), "account": handle, "operations": ["summary"]} for index, handle in enumerate(handles)]
                    response = client.post("/owner/import/apply", json={"id": preview["id"], "selections": selections}, headers=headers)
                    assert response.status_code == 200, response.text
                    jobs = response.json()["jobs"]
                    deadline = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        state = client.get("/owner/state", headers=headers).json()
                        if all(state["connection_jobs"][job["id"]]["status"] != "RUNNING" for job in jobs):
                            break
                        time.sleep(.1)
                    assert all(state["connection_jobs"][job["id"]]["status"] == "CONNECTED" for job in jobs), json.dumps(state["connection_jobs"])
                    assert provider.totp_count == provider.email_count == provider.sms_count == 1
                    assert mailbox.fetches == 1
                    sources = {name: broker.store.get("source:" + name)
                               for name in broker.store.config().code_sources}
                    with broker.store.db() as db:
                        grants = [tuple(row) for row in db.execute("SELECT * FROM grants ORDER BY rowid")]
                        setup_events = [tuple(row) for row in db.execute(
                            "SELECT * FROM audit WHERE event IN ('password_imported','factor_enrolled') ORDER BY rowid")]
                    provider.sessions.clear()
                    if execution == "launchers":
                        for handle in handles:
                            broker.store.put("login-attempt:" + handle, 0)  # Accelerated fixture cooldown.
                        result = run_with_agent_launchers(broker, installation, handles)
                    elif execution == "restart":
                        process = subprocess.run([sys.executable, "-I", "-c", REOPENED_WORKER,
                                                  str(root), json.dumps(handles)],
                                                 capture_output=True, text=True, timeout=60)
                        assert process.returncode == 0, process.stderr
                        restarted = json.loads(process.stdout)
                        assert restarted["pid"] != os.getpid()
                        result = restarted["result"]
                    else:
                        for handle in handles:
                            broker.store.put("login-attempt:" + handle, 0)  # Accelerated fixture, not production throttle.
                        request = TaskRequest.model_validate({"key": "all-verification-types", "steps": [{"account": handle, "operation": "summary"} for handle in handles]})
                        task = broker.submit("generic", request)
                        deadline = time.monotonic() + 30
                        while time.monotonic() < deadline:
                            broker.tick()
                            result = broker.task("generic", task["task_id"])
                            if result["status"] == "COMPLETED":
                                break
                            time.sleep(.1)
                    assert result["status"] == "COMPLETED", result
                    assert result["progress"] == result["total"] == 4
                    assert provider.totp_count == provider.email_count == provider.sms_count == 2
                    assert DEMO_PASSWORD not in json.dumps(result) and DEMO_SEED not in json.dumps(result)
                    assert provider.last_login_code not in json.dumps(result)
                    assert mailbox.fetches == 2
                    assert {name: broker.store.get("source:" + name) for name in sources} == sources
                    assert all(broker.store.get("code-window:" + name) is None for name in sources)
                    with broker.store.db() as db:
                        audit = [dict(row) for row in db.execute("SELECT * FROM audit")]
                        assert [tuple(row) for row in db.execute("SELECT * FROM grants ORDER BY rowid")] == grants
                        assert [tuple(row) for row in db.execute(
                            "SELECT * FROM audit WHERE event IN ('password_imported','factor_enrolled') ORDER BY rowid")] == setup_events
                    assert {x["reason"] for x in audit if x["event"] == "login_factor_completed"} == {"totp", "email", "sms"}
                    assert provider.last_login_code not in json.dumps(audit)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

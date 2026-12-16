"""Exercise durable sign-in through both actual agents with a stopped and restarted worker.

Only the local example provider, test mail server and synthetic Messages database
are used. The compatibility entry point also runs under signed older releases.
"""

import json
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from account_access import factors, password_import
from account_access.demo import DEMO_PASSWORD
from account_access.install import install_skill, sync_skill
from account_access.models import BrowserOperation, Configuration
from account_access.verification_demo import environment, write_password_export


# Run in a fresh interpreter with no inherited broker, connections or worker state.
SERVICE = """
import sqlite3, sys, uvicorn
from pathlib import Path
from account_access.broker import Broker
from account_access.service import create_app
from account_access.storage import Store, load_key

root = Path(sys.argv[1])
messages = root / "example-messages.db"
assert messages.is_file() and (root / "demo.key").is_file()
store = Store(root, load_key(root, root / "demo.key"))
assert store.config().test_mode
broker = Broker(store)
def baseline(*_):
    with sqlite3.connect(messages) as db:
        return db.execute("SELECT COALESCE(MAX(ROWID),0) FROM message").fetchone()[0]
broker.codes.messages_baseline = baseline
broker.codes.messages = lambda source_id, source, started, used: broker.codes.messages_at(
    messages, source, started, used, after_row=store.get("code-window:" + source_id)["after_row"])
app = create_app(broker, worker=sys.argv[2] == "run")
uvicorn.run(app, uds=str(root / "service.sock"), log_level="critical", access_log=False)
"""


@contextmanager
def service(root, mode):
    sock = root / "service.sock"
    if sock.is_socket():
        sock.unlink()
    with subprocess.Popen([sys.executable, "-I", "-B", "-c", SERVICE, root, mode], cwd=root,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 45
            while not sock.is_socket():
                assert child.poll() is None, "fixture service failed to start"
                assert time.monotonic() < deadline, "fixture service startup timeout"
                time.sleep(0.05)
            yield child.pid
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise


def invoke(command, *args, success=True):
    response = subprocess.run([command, *args], cwd=command.parent, stdin=subprocess.DEVNULL,
                              text=True, capture_output=True, timeout=150)
    assert not response.stderr, "agent command produced diagnostics"
    assert response.returncode == (0 if success else 2), "unexpected agent exit"
    return json.loads(response.stdout)


def exercise(root, *, by_site, transfer=None):
    with environment(root / "service") as (provider, broker, mailbox):
        store = broker.store
        config = store.config()
        assert config.test_mode
        for spec in config.accounts.values():
            spec.operations = {"status": BrowserOperation(url=spec.operations["summary"].url,
                               session_only=True, description="Check sign-in")}
        store.configure(Configuration.model_validate(config.model_dump()))
        skills = [root / host / "skills" for host in (".agents", ".claude")]
        first = install_skill(store, "generic", skills[0])
        sync_skill(skills[1] / "account-access", Path(first["client_config"]))
        entry = "account-access/scripts/access"
        if by_site:
            from account_access import site_skill
            site_skill.install(root)
            entry = "account-signin/scripts/signin"
        codex, claude = [skill / entry for skill in skills]
        factors.enroll(store, "example-email", {"username": "demo@example.test", "password": DEMO_PASSWORD})
        factors.enroll(store, "example-sms", {"enabled": True})
        preview = password_import.preview(store, write_password_export(root, config).read_text())
        accounts = list(config.accounts)
        assert set(accounts) == {"demo-web", "example-email", "example-sms", "demo-mfa"}
        selections = [{"row": str(i), "account": name, "operations": ["status"],
                       "include_authenticator": transfer is None and name == "demo-mfa"}
                      for i, name in enumerate(accounts)]
        password_import.apply(broker, preview["id"], selections, ["generic"])
        if transfer is not None:
            from account_access import authenticator_import
            review = authenticator_import.batch_preview(store, [transfer])
            chosen = [{"source": "demo-totp", "index": 0}]
            enrollment = authenticator_import.batch_apply(store, review["id"], chosen)
            assert enrollment["status"] == "ENROLLED"

        def counts():
            return provider.login_count, provider.email_count, mailbox.fetches, provider.sms_count, provider.totp_count

        def approvals():
            return {row["account"]: row["operations"] for row in broker.accounts("generic")["accounts"]}

        grants = approvals()
        assert grants.keys() == config.accounts.keys()
        assert counts() == (0, 0, 0, 0, 0)
        tasks = {}
        for cycle, (start, follow) in enumerate(((codex, claude), (claude, codex)), 1):
            if cycle == 2:
                provider.sessions.clear()
                for name in accounts:
                    store.put("login-attempt:" + name, 0)  # Only this test provider's cooldown.
            with service(store.root, "queue") as original_pid:
                for name in accounts:
                    args = ([name, "--start"] if by_site else
                            ["task", "submit", "--key", f"cycle-{cycle}-{name}", "--steps", name + ":status"])
                    queued = invoke(start, *args)
                    assert queued["status"] == "QUEUED" and "authenticated" not in queued
                    assert queued["task_id"] not in tasks.values()
                    tasks[cycle, name] = queued["task_id"]
            assert counts() == tuple((cycle - 1) * n for n in (4, 1, 1, 1, 1))
            if by_site:
                task = tasks[cycle, "demo-web"]
                down = invoke(follow, "demo-web", "--poll", task, success=False)
                assert down["status"] == "RETRYABLE" and down["task_id"] == task
            with service(store.root, "run") as new_pid:
                assert new_pid != original_pid
                for name in accounts:
                    task = tasks[cycle, name]
                    args = [name, "--resume", task] if by_site else ["task", "wait", task, "--timeout", "60"]
                    result = invoke(follow, *args)
                    assert result["status"] == "COMPLETED" and result["task_id"] == task
                    if by_site:
                        assert result["verified_now"] is False and result["authenticated_during_task"] is True
                        assert "authenticated" not in result
                    step, = broker.task("generic", task)["results"]
                    assert step["account"] == name and step["operation"] == "status"
                    assert step["environment"] == "controlled-demo" and step["data"] == {"authenticated": True}
                assert grants == approvals()
                assert counts() == tuple(cycle * n for n in (4, 1, 1, 1, 1))
                if cycle == 2:
                    broker.revoke(account="demo-web")
                    args = ["demo-web"] if by_site else ["task", "get", tasks[cycle, "demo-web"]]
                    assert invoke(start, *args, success=False)["status"] == "DENIED"
                    assert counts() == (8, 2, 2, 2, 2)


def test_agents_recover_queued_signins_after_worker_exit_and_session_expiry():
    from test_authenticator_import import uri

    with tempfile.TemporaryDirectory(prefix="aa-reopen-", dir="/tmp") as scratch:
        # A separate synthetic Google Authenticator transfer, no key from the CSV.
        exercise(Path(scratch).resolve(), by_site=True, transfer=uri())


if __name__ == "__main__":
    if sys.argv[1:] != ["--legacy-launchers"] or not __debug__:
        raise SystemExit(2)
    with tempfile.TemporaryDirectory(prefix="aa-old-", dir="/tmp") as scratch:
        exercise(Path(scratch).resolve(), by_site=False)
    print("PASS: one import, two service restarts, eight logins, unchanged grants and revocation")

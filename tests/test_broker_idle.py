"""The background service runs all day, so a pass with nothing to do must stay cheap and still miss nothing."""

import time

import pytest

from account_access import password_sync, website
from account_access.broker import Broker
from account_access.models import Configuration, TaskRequest
from account_access.storage import Store, load_key


@pytest.fixture
def broker(tmp_path):
    store = Store(tmp_path, load_key(tmp_path, tmp_path / "test.key", create=True))
    store.configure(Configuration(test_mode=True, accounts={}))
    store.new_client("test")
    return Broker(store)


def stopped(broker, count):
    """Tasks whose websites wait for their owner, exactly as a stopped sign-in leaves them."""
    accounts, tasks = [], []
    broker.permit = lambda *args: broker.store.config()
    for index in range(count):
        account = website.register(broker.store, {"login_url": f"https://www.fictional-shop{index}.com/login", "consent": True})["account"]
        task = broker.submit("test", TaskRequest.model_validate({"key": f"task-{index}", "steps": [{"account": account, "operation": "session"}]}))
        accounts.append(account)
        tasks.append(task["task_id"] if "task_id" in task else task["id"])
    broker.run = lambda principal, account, *args, **kwargs: {
        "status": "NEEDS_USER", "reason": "website_sign_in_rejected", "account": account,
        "challenge": broker.store.challenge(account, "login", "website_sign_in_rejected")}
    for _ in range(count // 20 + 1):
        broker.tick()
    assert all(broker.store.get("job:" + task)["status"] == "NEEDS_USER" for task in tasks)
    with broker.store.db() as db:
        db.execute("UPDATE jobs SET next_at=0")  # Their short pause is over.
    return accounts, tasks


def opened(broker, monkeypatch, passes):
    counted, advance = [], Broker.advance
    monkeypatch.setattr(Broker, "advance", lambda self, job, **kwargs: counted.append(job) or advance(self, job, **kwargs))
    for _ in range(passes):
        broker.tick()
    monkeypatch.setattr(Broker, "advance", advance)
    return counted


def test_stopped_tasks_rest_and_the_right_one_continues_at_once(broker, monkeypatch):
    accounts, tasks = stopped(broker, 25)
    assert sorted(opened(broker, monkeypatch, 5)) == sorted(tasks)  # Each is opened once. Then nothing changes.
    asked = []
    broker.run = lambda principal, account, *args, **kwargs: asked.append(account) or {"status": "COMPLETED", "account": account}
    Store(broker.store.root, broker.store._key).resolve_login(accounts[7])  # The owner's side uses its own connection.
    for _ in range(2):  # More than one look only because 25 tasks do not fit in one.
        broker.tick()
    assert asked == [accounts[7]] and broker.store.get("job:" + tasks[7])["status"] == "COMPLETED"
    assert all(broker.store.get("job:" + task)["status"] == "NEEDS_USER" for task in tasks if task != tasks[7])


def test_a_new_task_is_not_held_up_by_many_stopped_ones(broker):
    stopped(broker, 45)
    for _ in range(3):
        broker.tick()
    account = website.register(broker.store, {"login_url": "https://www.fictional-new.com/login", "consent": True})["account"]
    asked = []
    broker.run = lambda principal, account, *args, **kwargs: asked.append(account) or {"status": "COMPLETED", "account": account}
    broker.submit("test", TaskRequest.model_validate({"key": "new", "steps": [{"account": account, "operation": "session"}]}))
    broker.tick()
    assert asked == [account]


def test_a_resting_task_is_looked_at_again_every_minute(broker, monkeypatch):
    _, tasks = stopped(broker, 2)
    assert sorted(opened(broker, monkeypatch, 3)) == sorted(tasks)
    broker._looked = time.monotonic() - 61
    assert sorted(opened(broker, monkeypatch, 3)) == sorted(tasks)


def test_waiting_password_links_write_nothing_and_each_due_one_gets_its_turn(broker, monkeypatch):
    store, refreshed, written = broker.store, [], []
    monkeypatch.setattr(password_sync, "refresh", lambda store, account: refreshed.append(account))
    for index in range(45):
        store.put(f"password-link:site-{index:02}", {"next_at": time.time() + (9999 if index != 44 else -1)})
    store.put("password-link:site-03", None)  # A removed link.
    put = store.put
    monkeypatch.setattr(store, "put", lambda key, *args, **kwargs: written.append(key) or put(key, *args, **kwargs))
    for _ in range(3):
        password_sync.due(store)
    assert refreshed == ["site-44"]  # Beyond the first forty, which are not due.
    with store.db() as db:
        db.execute("DELETE FROM records WHERE id LIKE 'password-link:site-%' AND id>'password-link:site-05'")
    password_sync.due(store)
    written.clear()
    for _ in range(3):
        password_sync.due(store)
    assert written == []

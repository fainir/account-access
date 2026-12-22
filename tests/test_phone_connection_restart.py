"""Check the saved Android test result through the Mac app's API after restart."""

import time

import pytest

from account_access.broker import Broker
from account_access.storage import Store, load_key
from test_phone_recovery import network, owner, pair_phone, send  # noqa: F401


@pytest.mark.usefixtures("network")
@pytest.mark.parametrize("confirmed", [True, False], ids=["received", "timed-out"])
def test_saved_pairing_and_receipt_after_restart(env, monkeypatch, confirmed):
    _, original, _ = env
    pair = pair_phone(original)
    with owner(original) as client:
        started = client.post("/owner/phone/test/start", json={}).json()
        assert started["status"] == "WAITING"
        if confirmed:
            assert send(original.store, pair) == (200, {"status": "RECEIVED"})
            assert client.post("/owner/phone/test/check", json={}).json() == {"status": "COMPLETED"}

    # Reopen the temporary demo store after the original two-minute window.
    root = original.store.root
    now = time.time
    offset = started["expires"] + 1 - now()
    monkeypatch.setattr(time, "time", lambda: now() + offset)
    reopened = Store(root, load_key(root, root / "demo.key"))
    with owner(Broker(reopened)) as client:
        saved = client.get("/owner/state").json()["android_connection_test"]
        assert saved["pairing_prepared"] is True
        assert saved["delivery_verified"] is confirmed
        # A late text must fail even before the first poll closes a stale window.
        assert send(reopened, pair) == (403, {"status": "DENIED"})
        assert client.post("/owner/phone/test/check", json={}).json() == {
            "status": "COMPLETED" if confirmed else "EXPIRED"
        }
        assert client.get("/owner/state").json()["android_connection_test"] == saved
        if not confirmed:
            # Starting a new test should reuse the original phone and certificate.
            assert client.post("/owner/phone/test/start", json={}).json()["status"] == "WAITING"
            assert send(reopened, pair) == (200, {"status": "RECEIVED"})
            assert client.post("/owner/phone/test/check", json={}).json() == {"status": "COMPLETED"}
            assert client.get("/owner/state").json()["android_connection_test"]["delivery_verified"] is True

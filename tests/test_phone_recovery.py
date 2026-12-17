"""A synthetic paired phone must recover without re-enrollment after a Wi-Fi outage."""

from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
import json
import socket
import ssl
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx2 as httpx
import pytest

import test_harel_sms_setup as harel
from account_access import phone, phone_test
from account_access.broker import Broker
from account_access.errors import AccessError
from account_access.models import TaskRequest
from account_access.owner import make_owner_server
from test_harel_setup import setup  # noqa: F401
from test_harel_sms_setup import sms  # noqa: F401

IP = "192.168.99.20"


@pytest.fixture
def network(monkeypatch):
    """Stub only interface discovery and binding. HTTPS stays on loopback."""
    class Interface:
        address = IP
        busy = False

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def connect(self, *_):
            if not self.address:
                raise OSError("No network route")

        def getsockname(self):
            return self.address, 0

    wifi = Interface()
    server = phone.ThreadingHTTPServer

    def bind(address, handler):
        assert address[0] == wifi.address
        if wifi.busy:
            raise OSError("Port occupied")
        return server(("127.0.0.1", address[1]), handler)

    monkeypatch.setattr(phone, "socket", SimpleNamespace(
        socket=lambda *_: wifi, AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM))
    monkeypatch.setattr(phone, "ThreadingHTTPServer", bind)
    return wifi


@contextmanager
def owner(broker):
    server, token = make_owner_server(broker, guided=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        with httpx.Client(base_url=url, trust_env=False,
                          headers={"Authorization": "Bearer " + token, "Origin": url}) as client:
            yield client
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def send(store, pair, message=None):
    endpoint = urlsplit(pair["url"])
    assert endpoint.scheme == "https" and endpoint.hostname == IP
    context = ssl.create_default_context(cafile=str(store.root / "phone/certificate.pem"))
    if message is None:
        message = {"id": "synthetic", "sender": pair["sender"], "recipient": pair["recipient"],
                   "body": pair["template"].replace("{code}", "123456"), "received_at": time.time()}
    client = HTTPConnection("127.0.0.1", endpoint.port, timeout=5)
    try:
        client.connect()
        client.sock = context.wrap_socket(client.sock, server_hostname=IP)
        fingerprint = hashlib.sha256(client.sock.getpeercert(binary_form=True)).hexdigest()
        assert fingerprint == pair["certificate_sha256"]
        client.request("POST", endpoint.path, json.dumps(message),
                       {"Authorization": "Bearer " + pair["token"], "Content-Type": "application/json"})
        reply = client.getresponse()
        return reply.status, json.loads(reply.read())
    finally:
        client.close()


def pair_phone(broker):
    phone_test.configure(broker, "Synthetic sender")
    with owner(broker) as client:
        result = client.post("/owner/phone/pair", json={"source": phone_test.SOURCE})
        assert result.status_code == 200
        return result.json()


@pytest.mark.parametrize("outage", ["offline", "moved", "busy"])
def test_original_phone_works_after_network_returns(env, network, outage):
    _, original, _ = env
    pair = pair_phone(original)
    store = original.store
    listener = store.get("phone-listener")
    generation = store.get("source-generation:" + phone_test.SOURCE)
    network.address = {"offline": None, "moved": "192.168.99.21", "busy": IP}[outage]
    network.busy = outage == "busy"
    broker = Broker(store)
    with owner(broker):
        assert store.get("phone-listener") == listener
        with pytest.raises(AccessError) as waiting:
            phone_test.start(broker)
        assert waiting.value.status == "RETRYABLE"
        assert store.get("code-window:" + phone_test.SOURCE) is None
        assert store.pending(phone_test.ACCOUNT) == []
        network.busy = False
        network.address = IP
        assert phone_test.start(broker)["status"] == "WAITING"
        assert send(store, pair) == (200, {"status": "RECEIVED"})
        assert phone_test.check(broker) == {"status": "COMPLETED"}
        assert send(store, pair) == (403, {"status": "DENIED"})
        assert store.get("phone-listener") == listener
        assert store.get("source-generation:" + phone_test.SOURCE) == generation


def test_temporary_network_change_cannot_replace_an_active_pairing(env, network):
    _, broker, _ = env
    store = broker.store
    pair = pair_phone(broker)
    with owner(broker) as client:
        network.address = "192.168.99.21"
        denied = client.post("/owner/phone/pair", json={"source": phone_test.SOURCE})
        assert denied.json() == {"status": "RETRYABLE", "reason": "phone_relay_unavailable"}
        with pytest.raises(AccessError, match="phone_relay_unavailable"):
            phone_test.start(broker)
        network.address = IP
        assert phone_test.start(broker)["status"] == "WAITING"
        assert send(store, pair) == (200, {"status": "RECEIVED"})
        assert phone_test.check(broker) == {"status": "COMPLETED"}


@pytest.mark.parametrize("change", ["pin", "port", "missing", "invalid"])
def test_restore_never_replaces_invalid_listener_metadata(env, network, change):
    _, broker, _ = env
    pair_phone(broker)
    store = broker.store
    original = store.get("phone-listener")
    altered = {"pin": {**original, "fingerprint": "0" * 64},
               "port": {**original, "port": 0}, "missing": None, "invalid": "invalid"}[change]
    store.put("phone-listener", altered)
    with owner(broker):
        with pytest.raises(AccessError, match="phone_not_paired"):
            phone_test.start(broker)
        assert store.get("phone-listener") == altered
        assert store.get("code-window:" + phone_test.SOURCE) is None


def test_cancel_while_offline_never_sends_after_recovery(sms, network, monkeypatch):  # noqa: F811
    manager, broker, provider, data, received = sms
    assert manager.prepare(data)["status"] == "PREPARED"
    with owner(broker) as client:
        assert client.post("/owner/phone/pair", json={"source": harel.SOURCE}).json()["status"] == "PAIRING"
        checked, finished = threading.Event(), threading.Event()
        ready, run = broker.codes.phone_ready, manager._run

        def preflight():
            try:
                ready()
            finally:
                checked.set()

        def observe(*args):
            try:
                run(*args)
            finally:
                finished.set()

        monkeypatch.setattr(manager, "_run", observe)
        broker.codes.phone_ready = preflight
        network.address = None
        assert manager.start(data["id"])["status"] == "TESTING"
        assert checked.wait(8)
        assert manager.cancel(data["id"])["status"] == "CANCELLED"
        network.address = IP
        assert finished.wait(8)
        assert manager.check(data["id"])["status"] == "CANCELLED"
        assert harel.sends(provider) == len(received) == 0
        assert broker.store.get("code-window:" + harel.SOURCE) is None


@pytest.mark.parametrize("sms", [True], indirect=True)
def test_harel_waits_for_original_phone_before_requesting_sms(sms, network, monkeypatch):  # noqa: F811
    manager, broker, provider, data, received = sms
    assert manager.prepare(data)["status"] == "PREPARED"
    with owner(broker) as client:
        pair = client.post("/owner/phone/pair", json={"source": harel.SOURCE}).json()
        assert pair["status"] == "PAIRING"

        # Replace the fictional handset's direct delivery with a real HTTPS POST.
        def handset(store, source, message, **kwargs):
            assert source == pair["source"]
            assert store.get("code-window:" + source)["started"] >= restored_at
            status, response = send(store, pair, message)
            assert status == 200
            return response

        monkeypatch.setattr(harel, "deliver", handset)
        checked = threading.Event()
        ready = broker.codes.phone_ready

        def preflight():
            try:
                ready()
            finally:
                checked.set()

        broker.codes.phone_ready = preflight
        network.address = None
        assert manager.start(data["id"])["status"] == "TESTING"
        assert checked.wait(8) and harel.sends(provider) == 0
        assert manager.check(data["id"])["status"] == "TESTING"
        restored_at = time.time()
        network.address = IP
        verified = harel.wait(manager, data["id"], {"COMPLETED", "NEEDS_USER"})
        assert verified["status"] == "COMPLETED" and harel.sends(provider) == 1

    # Restart with the original phone while Wi-Fi is unavailable. The agent
    # must wait on the same job, without sending or consuming another code.
    store = broker.store
    store.put("connection:" + harel.SMS_ACCOUNT, None)
    store.put("login-attempt:" + harel.SMS_ACCOUNT, 0)
    provider.authenticated = False
    network.address = None
    restarted = Broker(store)
    with owner(restarted):
        task = restarted.submit("generic", TaskRequest.model_validate({
            "key": "wifi-outage", "steps": [{"account": harel.SMS_ACCOUNT, "operation": "status"}]}))
        restarted.tick()
        waiting = restarted.task("generic", task["task_id"])
        assert waiting["status"] == "RETRYABLE"
        assert waiting["blocked"]["reason"] == "phone_relay_unavailable"
        assert harel.sends(provider) == len(received) == 1
        assert not store.pending(harel.SMS_ACCOUNT)
        assert store.get("code-window:" + harel.SOURCE) is None
        network.address = IP
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            restarted.tick()
            result = restarted.task("generic", task["task_id"])
            if result["status"] == "COMPLETED":
                break
            time.sleep(.2)
        assert result["status"] == "COMPLETED"
        assert result["results"][0]["data"] == {"authenticated": True}
        assert harel.sends(provider) == len(received) == 2

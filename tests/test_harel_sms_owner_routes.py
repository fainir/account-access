"""The SMS setup protocol is native-only and cannot replay a cancelled send."""

from contextlib import contextmanager
import secrets
import socket
import threading
import time

import httpx2 as httpx

from account_access.owner import make_owner_server


@contextmanager
def owner_client(broker, native):
    options = {"guided": True}
    listener = None
    if native:
        address = str(broker.store.root / "sms-owner.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(address)
        options.update(server_socket=listener, origin_port=8765, local_host_actions=False)
    server, token = make_owner_server(broker, **options)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:" + str(8765 if native else server.server_port)
    transport = httpx.HTTPTransport(uds=address) if native else None
    try:
        with httpx.Client(base_url=base, transport=transport, trust_env=False,
                          headers={"Authorization": "Bearer " + token, "Origin": base}) as client:
            yield client
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def attempt():
    return f"{int(time.time()):08x}" + secrets.token_hex(12)


def test_legacy_http_cannot_prepare_send_poll_or_cancel_native_sms(env):
    _, broker, _ = env
    with owner_client(broker, False) as client:
        for action in ("prepare", "start", "check", "cancel"):
            result = client.post("/owner/harel/sms/" + action, json={"id": attempt()})
            assert result.status_code == 403
            assert result.json()["reason"] == "trusted_owner_route_required"
        assert "harel_sms_setup" not in client.get("/owner/state").json()


def test_native_cancel_consumes_attempt_without_changing_accounts(env):
    _, broker, _ = env
    ident = attempt()
    before = broker.store.config().model_dump()
    with owner_client(broker, True) as client:
        state = client.get("/owner/state").json()
        assert state["harel_sms_setup"] == {"available": False, "connected": False}
        rejected = client.post("/owner/harel/sms/cancel", json={"id": ident, "identity": "fictional"})
        assert rejected.status_code == 400
        assert rejected.json() == {"status": "DENIED", "reason": "invalid_request"}
        cancelled = client.post("/owner/harel/sms/cancel", json={"id": ident}).json()
        assert cancelled["status"] == "CANCELLED"
        for action in ("start", "check"):
            result = client.post("/owner/harel/sms/" + action, json={"id": ident})
            assert result.status_code == 200
            assert result.json() == cancelled
        unknown = client.post("/owner/harel/sms/unknown", json={"id": ident})
        assert unknown.status_code == 400
        assert unknown.json() == {"status": "DENIED", "reason": "invalid_request"}
        assert broker.store.config().model_dump() == before

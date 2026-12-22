"""One setup and two agent sign-ins to a local website outside the catalog."""

from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qs

import pyotp
import pytest
import uvicorn

from account_access.broker import Broker
from account_access.demo import DEMO_PASSWORD, DEMO_SEED
from account_access.install import install_skill, sync_skill
from account_access.models import Configuration
from account_access.service import create_app
from account_access.storage import Store, load_key
from scripts.install_site_signin import install
from test_authenticator_import import uri
from test_phone_recovery import network, owner, send  # noqa: F401
from test_signin_restart import invoke


@contextmanager
def website(method):
    """Require a cookie-bound login and independently validate each factor."""
    state = SimpleNamespace(sessions=set(), pending={}, logins=0, factors=0, deliveries=0, public_marker=False)
    challenge = "/login/" + method

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, body="", *, redirect=None, session=None):
            self.send_response(303 if redirect else 200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            if redirect:
                self.send_header("Location", redirect)
            if session:
                self.send_header("Set-Cookie", f"sid={session}; Path=/; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(body.encode())

        def session(self):
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            return cookie["sid"].value if "sid" in cookie else None

        def do_GET(self):
            if self.path == "/account":
                if not state.public_marker and self.session() not in state.sessions:
                    return self.reply(redirect="/login")
                return self.reply('<nav><a href="/account">Account</a><form method="post" action="/logout">'
                                  '<button type="submit">Log out</button></form></nav>')
            if self.path == "/login":
                return self.reply('<form method="post" action="/login">'
                                  '<input type="email" name="email" autocomplete="username">'
                                  '<input type="password" name="password" autocomplete="current-password">'
                                  '<button type="submit">Sign in</button></form>')
            if self.path == challenge and self.session() in state.pending:
                return self.reply(f'<form method="post" action="{challenge}">'
                                  '<input type="text" name="code" autocomplete="one-time-code">'
                                  '<button type="submit">Verify</button></form>')
            self.send_error(404)

        def do_POST(self):
            data = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            if self.path == "/login":
                state.logins += 1
                if data != {"email": ["owner@example.test"], "password": [DEMO_PASSWORD]}:
                    return self.send_error(403)
                session = secrets.token_hex(16)
                if method != "password":
                    code = str(400000 + state.logins)
                    state.pending[session] = code
                    if method == "sms":
                        state.deliver(session, code)
                        state.deliveries += 1
                    return self.reply(redirect=challenge, session=session)
            elif self.path == challenge and self.session() in state.pending:
                session = self.session()
                expected = state.pending.pop(session)
                state.factors += 1
                if set(data) != {"code"} or len(data["code"]) != 1:
                    return self.send_error(403)
                code, = data["code"]
                if method == "sms" and code != expected:
                    return self.send_error(403)
                if method == "totp" and not pyotp.TOTP(DEMO_SEED).verify(code, valid_window=1):
                    return self.send_error(403)
            else:
                return self.send_error(403)
            state.sessions.add(session)
            self.reply(redirect="/account", session=session)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        state.origin = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield state
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


def setup(broker, client, site, method):
    data = {"website": site.origin, "method": method, "consent": True}
    if method == "sms":
        data.update(sender="Example", template="Example sign-in: {code}")
    added = client.post("/owner/standard-site", json=data).json()
    assert added["status"] == "ADDED"
    account = added["account"]
    store = broker.store
    csv = f"name,url,username,password\nExample,{site.origin}/login,owner@example.test,{DEMO_PASSWORD}\n"
    preview = client.post("/owner/import/preview", json={"csv": csv}).json()
    row, = preview["rows"]
    assert [match["id"] for match in row["matches"]] == [account]
    selected = [{"row": row["id"], "account": account, "operations": ["session"]}]
    imported = client.post("/owner/import/apply", json={"id": preview["id"], "selections": selected}).json()
    assert imported["accounts"] == [account] and not imported["jobs"]
    state = client.get("/owner/state").json()
    assert not next(entry for entry in state["catalog"] if entry["id"] == account)["standard_site_removable"]
    if method != "password":
        assert broker.status("generic", account, "session")["status"] == "UNCONNECTED"
        early = broker.run("generic", account, "session")
        assert early["status"] == "DENIED" and early["reason"] in {"phone_not_paired", "authenticator_not_enrolled"}
        assert not store.pending(account) and site.logins == 0
    sources = store.config().accounts[account].login.sources()
    if method == "totp":
        source, = sources
        review = client.post("/owner/authenticator/batch-preview", json={"uris": [uri()]}).json()
        result = client.post("/owner/authenticator/batch-apply", json={
            "id": review["id"], "selections": [{"source": source, "index": 0}]}).json()
        assert result["status"] == "ENROLLED" and result["sources"] == [source]
    elif method == "sms":
        source, = sources
        pair = client.post("/owner/phone/pair", json={"source": source}).json()
        assert pair["status"] == "PAIRING"
        assert not client.get("/owner/state").json()["code_sources"][0]["delivery_verified"]

        def deliver(ident, code):
            message = {"id": ident, "sender": "Example", "recipient": pair["recipient"],
                       "body": f"Example sign-in: {code}", "received_at": time.time()}
            assert send(store, pair, message) == (200, {"status": "RECEIVED"})

        site.deliver = deliver
    else:
        assert not sources
    return account


@contextmanager
def service(broker):
    server = uvicorn.Server(uvicorn.Config(create_app(broker), uds=str(broker.store.root / "service.sock"),
                                           log_level="critical", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(.05)
        assert server.started
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


@pytest.fixture
def installed(monkeypatch):
    # A short path for the real service socket, with no pre-existing accounts or grants.
    with tempfile.TemporaryDirectory(prefix="aastd-", dir="/tmp") as temporary:
        root = Path(temporary)
        # Playwright looks for its browsers under HOME. Keep the installed ones when this file runs alone.
        if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
            cache = Path.home() / ("Library/Caches" if sys.platform == "darwin" else ".cache")
            monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(cache / "ms-playwright"))
        monkeypatch.setenv("HOME", str(root))
        monkeypatch.delenv("CODEX_HOME", raising=False)
        store = Store(root, load_key(root, root / "demo.key", create=True))
        store.configure(Configuration(test_mode=True, accounts={}))
        codex, claude = root / ".agents/skills", root / ".claude/skills"
        first = install_skill(store, "generic", codex)
        sync_skill(claude / "account-access", Path(first["client_config"]))
        assert len(install(root)) == 2
        yield store, codex, claude


@pytest.mark.parametrize("method", ["password", "sms", "totp"])
@pytest.mark.usefixtures("network")
def test_one_setup_then_automatic_signin_and_recovery(installed, method):
    store, codex, claude = installed
    with website(method) as site:
        original = Broker(store)
        with owner(original) as client:
            account = setup(original, client, site, method)
        # Restart the broker and the phone listener after the single setup.
        broker = Broker(store)
        grant, = broker.accounts("generic")["accounts"]
        assert grant["account"] == account
        assert [op["name"] for op in grant["operations"]] == ["session"]
        assert site.logins == 0
        with owner(broker) as client, service(broker):
            tasks = set()
            for host, count in ((codex, 1), (claude, 1), (claude, 2)):
                if count == 2:
                    site.sessions.clear()
                    # Advance only this fictional account beyond the sign-in cooldown.
                    store.put("login-attempt:" + account, 0)
                result = invoke(host / "account-signin/scripts/signin", account)
                assert set(result) == {"status", "account", "environment", "authenticated", "task_id"}
                assert result["status"] == "COMPLETED" and result["authenticated"] is True
                assert result["account"] == account and result["environment"] == "controlled-demo"
                assert result["task_id"] not in tasks
                tasks.add(result["task_id"])
                step, = broker.task("generic", result["task_id"])["results"]
                assert step["operation"] == "session" and step["data"] == {"authenticated": True}
                assert site.logins == count and len(site.sessions) == 1 and not site.pending
                assert site.factors == (0 if method == "password" else count)
                assert site.deliveries == (count if method == "sms" else 0)
                if method == "sms":
                    assert client.get("/owner/state").json()["code_sources"][0]["delivery_verified"] is True
            broker.revoke(account=account)
            denied = invoke(codex / "account-signin/scripts/signin", account, success=False)
            assert denied["status"] == "DENIED" and site.logins == 2


def test_public_logout_navigation_cannot_confirm_a_new_session(installed):
    store, _, _ = installed
    broker = Broker(store)
    with website("totp") as site, owner(broker) as client:
        site.public_marker = True
        account = setup(broker, client, site, "totp")
        result = broker.run("generic", account, "session")
        assert result["status"] == "NEEDS_USER" and result["reason"] == "browser_state_unrecognized"
        assert not site.logins and not site.factors and not store.get("connection:" + account)

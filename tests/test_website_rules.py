"""Fast rules for owner-added websites: addresses, imports, permissions and mail codes."""

import json
import resource
import socket
import threading
import time
from contextlib import contextmanager
from email.message import EmailMessage
from types import SimpleNamespace

import httpx2 as httpx
import pytest
from playwright.sync_api import sync_playwright

from account_access import browser_diagnostics, cli, mailboxes, password_import, standard_site, storage, verification_recovery, website, website_gate as gate_module
from account_access.account_context import AgentTaskRequest
from account_access.broker import Broker
from account_access.browser import Browser
from account_access.email_codes import website_login_code
from account_access.errors import AccessError
from account_access.models import BrowserAccount, CodeSource, Configuration, TaskRequest
from account_access.owner import make_owner_server
from account_access.storage import Store, load_key
from account_access.website_form import find
from account_access.website_gate import Gate
from account_access.website_login import IN_DOUBT, SLOW, remembered
from account_access.website_network import WebsiteNetwork, encodings, mail_domain, public

LOGIN = "https://shop.fictional-store.com/login"


@pytest.fixture
def store(tmp_path):
    value = Store(tmp_path, load_key(tmp_path, tmp_path / "test.key", create=True))
    value.configure(Configuration(accounts={}))
    value.new_client("test")
    return value


@pytest.mark.parametrize("url,expected", [
    (LOGIN + "?next=private#token", LOGIN),
    ("https://fictional-store.com", "https://fictional-store.com/"),
    ("https://fictional-store.com/wiki/Special:UserLogin", "https://fictional-store.com/wiki/Special:UserLogin"),
    ("https://fictional-store.com/signup", "https://fictional-store.com/"),
    ("https://fictional-store.com/reset-password", "https://fictional-store.com/"),
    ("https://fictional-store.com/login/0123456789abcdef0123", "https://fictional-store.com/"),
    ("https://fictional-store.com/login/%22x", "https://fictional-store.com/login/%22x"),
])
def test_an_export_address_keeps_no_private_query(url, expected):
    assert website.login_address(url) == expected


@pytest.mark.parametrize("url", [
    "http://fictional-store.com/login", "https://fictional-store.com:8443/login", "https://10.0.0.8/login",
    "https://[::1]/login", "https://router.local/login", "https://localhost/login", "https://intranet/login",
    "https://user:secret@fictional-store.com/login", "https://www.harel-group.co.il/login", "https://fnx.co.il/",
    "https://xn--80ak6aa92e.com/login", "https://fictional-store.example/login", "android://hash@com.example/",
    "javascript:alert(1)", "", None, 7, "https://fictional-store.com/\u05d0",
])
def test_only_public_websites_can_be_added(url):
    with pytest.raises(ValueError):
        website.login_address(url)


def guard(*approved):
    network = WebsiteNetwork.__new__(WebsiteNetwork)
    network.approved, network.test_mode, network.page = frozenset(approved), False, None
    network.secrets, network.files, network.blocked, network.sealed = set(), {}, {}, False
    network.unsafe, network.unapproved, network.left, network.missing = False, None, None, 0
    network.gate = SimpleNamespace(recheck=lambda: None)
    return network


@pytest.mark.parametrize("secret", ["p@ss word+1", "\u05e1\u05d9\u05e1\u05de\u05d4-7", 'quote"back\\slash', "123456"])
def test_every_common_encoding_of_a_typed_value_stays_on_approved_addresses(secret):
    network = guard("https://shop.fictional-store.com")
    network.seal(secret)
    for form in encodings(secret):
        for site in ("https://shop.fictional-store.com", "https://other-company.com"):
            assert network.refuse(site + "/a?q=" + form, "GET", "fetch") == "secret_in_url"
        assert network.refuse("https://other-company.com/a", "POST", "fetch", "x=" + form) == "unapproved_address"
        assert network.refuse("https://shop.fictional-store.com/a", "POST", "fetch", "x=" + form) is None
    assert network.unsafe and network.unapproved == "https://other-company.com"


def test_nothing_reaches_another_address_after_typing():
    network = guard("https://login.fictional-store.com")
    for address in ("https://other-company.com/", "https://app.fictional-store.com/home"):
        assert network.refuse(address, "GET", "document") is None
    network.seal("fictional-password")
    for address in ("https://other-company.com/", "https://app.fictional-store.com/home"):
        for kind in ("document", "script", "fetch"):
            assert network.refuse(address, "GET", kind) == "unapproved_address"
        # The owner may approve where sign-in continues. The page cannot.
        assert network.left == network.suggestion() == "https://" + address.split("/")[2]
    assert network.refuse("https://login.fictional-store.com/home", "GET", "document") is None


@pytest.mark.parametrize("first,second,same", [
    ("https://login.fictional-store.com", "https://app.fictional-store.com", True),
    ("https://one.github.io", "https://two.github.io", False), ("https://shop.co.il", "https://bad.co.il", False),
    ("https://one.co.uk", "https://two.co.uk", False), ("https://one.com", "https://two.com", False),
    ("https://acme.zendesk.com", "https://attacker.zendesk.com", False), ("https://acme.okta.com", "https://other.okta.com", False),
    ("https://fictional-store.com", "https://notfictional-store.com", False),
])
def test_only_hosts_under_one_owned_name_are_related(first, second, same):
    assert guard(first).related(second) is same


def test_nothing_but_page_files_may_load():
    network = guard("https://shop.fictional-store.com")
    for kind in ("image", "media", "font", "websocket", "eventsource", "ping", "manifest", "other"):
        assert network.refuse("https://shop.fictional-store.com/x", "GET", kind) == "unsupported"
    assert network.refuse("https://files.other-company.com/a.js", "GET", "script") is None
    assert network.refuse("https://other-company.com/api", "POST", "fetch", "{}") == "unapproved_address"
    assert not public("https://192.168.1.1/") and not public("https://a.internal/") and public(LOGIN)


def test_the_gate_reaches_public_websites_only_and_then_approved_ones_only(monkeypatch):
    network = guard("https://shop.fictional-store.com")
    assert network.allows("files.other-company.com", 443) and network.allows("shop.fictional-store.com", 443)
    for host, port in (("127.0.0.1", 443), ("127.0.0.1", 80), ("10.0.0.8", 443), ("router.local", 443), ("localhost", 443),
                       ("[::1]", 443), ("shop.fictional-store.com", 22), ("files.other-company.com", 80)):
        assert not network.allows(host, port), host
    network.seal()
    assert network.allows("shop.fictional-store.com", 443) and not network.allows("files.other-company.com", 443)

    def ask(gate, line):
        with socket.create_connection(("127.0.0.1", gate.server.getsockname()[1]), timeout=5) as link:
            link.sendall(line.encode() + b"\r\nHost: x\r\n\r\n")
            return link.recv(100)
    gate, real = Gate(lambda host, port: True), socket.getaddrinfo
    try:
        # A public name that leads into this network goes nowhere.
        for private in ("127.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "::ffff:10.0.0.8", "fe80::1%en0"):
            monkeypatch.setattr(gate_module.socket, "getaddrinfo", lambda host, *rest, private=private, **named: (
                [(0, 0, 0, "", (private, 443))] if host == "rebound.other-company.com" else real(host, *rest, **named)))
            assert ask(gate, "CONNECT rebound.other-company.com:443 HTTP/1.1").startswith(b"HTTP/1.1 403")
        # Without a tunnel, a request could be read on its way.
        assert ask(gate, "GET http://files.other-company.com/ HTTP/1.1").startswith(b"HTTP/1.1 403")
        assert ask(gate, "nonsense") == b""
    finally:
        gate.close()


def test_sealing_cuts_connections_that_are_already_open():
    from websites import server
    open_to = {"everyone"}
    with server(lambda request, url, body: request.reply("ok")) as address:
        port = int(address.rpartition(":")[2])
        gate = Gate(lambda host, asked: bool(open_to), test_mode=True)
        try:
            with socket.create_connection(("127.0.0.1", gate.server.getsockname()[1]), timeout=5) as link:
                link.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode())
                assert link.recv(100).startswith(b"HTTP/1.1 200")
                link.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                assert link.recv(1000).startswith(b"HTTP/1.1 200")
                gate.recheck()
                open_to.clear()
                gate.recheck()
                link.settimeout(5)
                while link.recv(1000):
                    pass  # The rest of the first answer, then the end.
        finally:
            gate.close()


def test_the_owner_chooses_from_checked_mailboxes_only_and_sees_no_password(store):
    ready = {"label": "Personal", "host": "imap.example.org", "port": 993, "username": "owner@example.org",
             "password": "fictional-mail-password", "generation": "a" * 32,
             "connection_check": {"status": "VERIFIED", "checked": time.time()}}
    store.put("mailbox-profile:mailbox-" + "a" * 24, ready)
    store.put("mailbox-profile:mailbox-" + "b" * 24, {**ready, "connection_check": {"status": "UNTESTED"}})
    assert website.mailboxes(store) == [{"id": "mailbox-" + "a" * 24, "label": "Personal", "recipient": "owner@example.org"}]


@pytest.mark.parametrize("address,related", [("https://login.fictional-store.com", True), ("https://other-company.com", False)])
def test_the_owner_is_told_when_a_page_asks_for_a_different_website(store, address, related):
    account = website.register(store, {"login_url": LOGIN, "consent": True})["account"]
    store.put("website-review:" + account, {"address": address, "created": time.time()})
    seen = website.owner_view(store, account, store.config().accounts[account])
    assert (seen["address_to_review"], seen["address_is_related"]) == (address, related)
    assert seen["suggested_sender"] == "fictional-store.com"


def test_settings_stay_readable_by_the_previous_build_until_an_extra_address_is_approved(store):
    """An installer rollback must not meet a field that the older program refuses."""
    account = website.register(store, {"login_url": LOGIN, "consent": True})["account"]
    assert "login_hosts" not in store.config().model_dump_json()
    store.put("website-review:" + account, {"address": "https://login.fictional-store.com", "created": time.time()})
    website.approve_address(store, {"account": account, "address": "https://login.fictional-store.com", "consent": True})
    assert store.config().accounts[account].login_hosts == ["https://login.fictional-store.com"]


def test_a_login_browser_keeps_only_cookies_a_script_could_not_write():
    trusted, written = {"name": "device", "httpOnly": True}, {"name": "kept", "httpOnly": False}
    assert remembered({"cookies": [trusted, written], "origins": [{"origin": "x"}]}) == {"cookies": [trusted], "origins": []}
    assert remembered({"cookies": [written]}) is None and remembered(None) is None


def staged(store, *rows):
    export = "name,url,username,password\n" + "".join(f"Site,{url},{name},fictional-{index}\n"
                                                      for index, (url, name) in enumerate(rows))
    return password_import.preview(store, export)


def exported(count, password="fictional"):
    return "name,url,username,password\n" + "".join(
        f"Site,https://site{index}.fictional-store.com/login,one@example.test,{password}{index}\n" for index in range(count))


def exported_accounts(broker, count):
    preview = password_import.preview(broker.store, exported(count))
    chosen = [{"row": row["id"], "account": row["matches"][0]["id"], "operations": ["session"]} for row in preview["rows"]]
    return password_import.apply(broker, preview["id"], chosen, ["test"])["accounts"]


@contextmanager
def owner_client(broker):
    server, token = make_owner_server(broker, guided=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with httpx.Client(base_url=base, headers={"Authorization": "Bearer " + token, "Origin": base},
                          trust_env=False, timeout=60) as client:
            yield client
    finally:
        server.shutdown()
        server.server_close()


def test_one_import_saves_a_whole_browser_export_and_the_owner_screens_stay_fast(store):
    count = 700
    store.new_client("generic")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    took = {}
    with owner_client(Broker(store)) as client:
        def call(name, *args, **kwargs):
            started = time.monotonic()
            reply = client.request(*args, **kwargs)
            took[name] = round(time.monotonic() - started, 2)
            assert reply.status_code == 200, reply.text
            return reply.json()
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, hard))  # What macOS gives a background service.
            for password in ("first", "changed"):
                preview = call("preview " + password, "POST", "/owner/import/preview", json={"csv": exported(count, password)})
                chosen = [{"row": row["id"], "account": row["matches"][0]["id"], "operations": ["session"],
                           "include_authenticator": False} for row in preview["rows"]]
                saved = call("save " + password, "POST", "/owner/import/apply", json={"id": preview["id"], "selections": chosen})
                assert len(saved["accounts"]) == count and not saved["jobs"]
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 1024), hard))
        state = call("screens", "GET", "/owner/state")
    assert len(state["accounts"]) == count and all(row["sign_in_on_request"] for row in state["accounts"])
    assert sum(row.get("website") is True for row in state["catalog"]) == count
    assert store.get("credential:" + chosen[7]["account"])["password"] == "changed7"
    print("seconds", took)
    # The app waits 70 seconds for an import and 35 for its screens. A calm Mac needs about one.
    assert took["screens"] < 30 and max(took.values()) < 65, took


def test_an_import_refuses_more_websites_than_it_can_lock(store):
    preview = password_import.preview(store, exported(2))
    row = preview["rows"][0]
    choice = {"row": row["id"], "account": row["matches"][0]["id"], "operations": ["session"]}
    with pytest.raises(AccessError, match="invalid_import_selection"):
        password_import.apply(Broker(store), preview["id"], [choice] * (password_import.MAX_SELECTED + 1), ["test"])
    assert not store.config().accounts


def test_screen_reads_share_one_connection_refuse_writes_and_see_a_changed_configuration(store, monkeypatch):
    account = added(store)
    opened, connect = [], storage.sqlite3.connect
    monkeypatch.setattr(storage.sqlite3, "connect", lambda *args, **kwargs: opened.append(1) or connect(*args, **kwargs))
    with store.reading():
        store.config().accounts.clear()  # A caller's own list never changes the shared copy.
        with store.db() as db:
            db.execute("BEGIN")
            assert store.get("credential:" + account) is None and db.in_transaction
        with store.reading():
            assert account in store.config().accounts and store.pending(account) == []
        assert len(opened) == 1
        with pytest.raises(storage.sqlite3.OperationalError, match="readonly"):
            store.put("credential:" + account, {"username": "owner"})
        other = threading.Thread(target=lambda: added(store, "https://second-store.com/login"))
        other.start()
        other.join(20)
        assert len(store.config().accounts) == 2
    store.put("credential:" + account, {"username": "owner"})
    assert store.get("credential:" + account) == {"username": "owner"}


def test_an_unchanged_configuration_is_checked_once_and_every_caller_gets_its_own(store, monkeypatch):
    account, checked, check = added(store), [], storage.Configuration.model_validate_json
    store = storage.Store(store.root, key=store._key)
    monkeypatch.setattr(storage.Configuration, "model_validate_json", lambda raw: checked.append(1) or check(raw))
    first = store.config()
    fingerprint = first.fingerprint(account)
    first.accounts[account].label = "Changed by one caller"
    first.accounts[account].operations.clear()
    for config in (store.config(), store.config()):
        assert config.fingerprint(account) == fingerprint and config.accounts[account].operations
    assert len(checked) == 1
    added(store, "https://second-store.com/login")
    assert len(store.config().accounts) == 2 and len(checked) == 2
    path = store.root / "config.json"
    good = path.read_bytes()
    path.write_bytes(good.replace(b"https://second-store.com/login", b"http://second-store.com/login"))
    for _ in range(2):  # A refused file is refused every time, also after a good one.
        with pytest.raises(AccessError, match="invalid_owner_configuration"):
            store.config()
    path.write_bytes(good)
    assert len(store.config().accounts) == 2


def test_an_import_offers_a_website_once_and_saves_only_selected_rows(store):
    preview = staged(store, (LOGIN, "one@example.test"), ("https://unwanted.com/login", "two@example.test"),
                     ("https://10.0.0.4/login", "three@example.test"), ("https://pypi.org/account/login/", "four"))
    shop, other, router, listed = preview["rows"]
    match, = shop["matches"]
    assert match["new_website"] and match["login_url"] == LOGIN and other["matches"][0]["new_website"]
    assert not router["matches"] and not any(item.get("new_website") for item in listed["matches"])
    assert not store.config().accounts
    broker = Broker(store)
    result = password_import.apply(broker, preview["id"], [{"row": shop["id"], "account": match["id"], "operations": ["session"]}],
                                   ["test"])
    assert result["accounts"] == [match["id"]] == list(store.config().accounts)
    assert not store.get("credential:" + other["matches"][0]["id"])
    spec = store.config().accounts[match["id"]]
    assert spec.login_url == LOGIN and list(spec.operations) == ["session"] and spec.operations["session"].session_only
    again = staged(store, (LOGIN, "one@example.test"))["rows"][0]["matches"]
    assert [item["id"] for item in again] == [match["id"]] and not again[0].get("new_website")


def test_an_import_cannot_swap_the_website_it_showed(store):
    preview = staged(store, (LOGIN, "one@example.test"), ("https://unwanted.com/login", "two@example.test"))
    first, second = preview["rows"]
    wrong = {"row": first["id"], "account": second["matches"][0]["id"], "operations": ["session"]}
    with pytest.raises(AccessError):
        password_import.apply(Broker(store), preview["id"], [wrong], ["test"])
    assert not store.config().accounts


def added(store, url=LOGIN):
    return website.register(store, {"login_url": url, "consent": True})["account"]


def test_an_address_is_added_once_and_never_over_a_reviewed_website(store):
    account = added(store)
    assert website.HANDLE.fullmatch(account)
    for url, reason in ((LOGIN, "standard_site_in_use"), ("https://shop.fictional-store.com/other", "standard_site_in_use"),
                        ("https://pypi.org/account/login/", "standard_site_in_use"), (LOGIN + "?x=1", None),
                        ("https://10.0.0.8/", "unsupported_website")):
        with pytest.raises(AccessError) as caught:
            website.register(store, {"login_url": url, "consent": True})
        assert reason in (None, caught.value.reason)
    for data in ({"login_url": LOGIN}, {"login_url": LOGIN, "consent": 1}, {"login_url": LOGIN, "consent": True, "x": 1}, None):
        with pytest.raises(AccessError):
            website.register(store, data)
    assert standard_site.remove(store, {"account": account, "consent": True})["status"] == "REMOVED"
    assert not store.config().accounts


def used(store, url):
    """A website with a login, a session, a code source, a permission, a stop and a waiting task."""
    account = added(store, url)
    website.connect_method(store, {"account": account, "method": "sms", "consent": True, "sender": "Shop " + account[-4:],
                                   "template": "Your Shop sign-in code is {code}."})
    fingerprint, source = store.config().fingerprint(account), account + "-sms"
    for prefix in ("credential:", "connection:", "password-link:", "password-sync-hint:", "browser-session-request:",
                   "website-review:", browser_diagnostics.PREFIX, IN_DOUBT, SLOW):
        store.put(prefix + account, {"private": "value " + account, "fingerprint": fingerprint, "next_at": time.time() + 9999})
    for prefix in ("source:", "source-generation:", "code-window:", "mailbox-health:", "phone-pair:", "phone-delivery:"):
        store.put(prefix + source, {"private": "value " + account})
    store.put("login-attempt:" + account, 1234.5)
    with store.db() as db:
        db.execute("INSERT INTO grants VALUES ('test',?,'session',?,NULL)", (account, fingerprint))
    return account


def saved(store, account):
    with store.db() as db:
        return ({row[0] for row in db.execute("SELECT id FROM records WHERE id LIKE ?", ("%" + account + "%",))},
                db.execute("SELECT COUNT(*) FROM grants WHERE account=?", (account,)).fetchone()[0])


def test_removing_a_website_deletes_everything_it_saved_and_nothing_else(store):
    account, other = used(store, LOGIN), used(store, "https://second-store.com/login")
    broker = Broker(store)
    task = broker.submit("test", TaskRequest.model_validate({"key": "one", "steps": [{"account": account, "operation": "session"}]}))
    stop = store.challenge(account, "login", "website_address_not_approved")["id"]
    kept = store.challenge(other, "login", "website_address_not_approved")["id"]
    for ident in (stop, kept):
        store.put(verification_recovery.PREFIX + ident, {"source": "private"})
    for ident, target in (("old", account), ("else", other)):
        store.put("schedule:" + ident, {"steps": [{"account": target, "operation": "session"}]})
        with store.db() as db:
            db.execute("INSERT INTO schedules VALUES (?,'test',3600,?,1)", (ident, time.time() + 9999))
    staged(store, ("https://third-store.com/login", "owner"))
    store.put("authenticator-import:" + "a" * 48, {"expires": time.time() + 600, "items": ["private"]})
    before = saved(store, other)
    assert website.remove(store, {"account": account, "consent": True}) == {"status": "REMOVED", "account": account}
    # Only two records stay: the last attempt's time, for the wait between attempts, and the removal count.
    left = {"login-attempt:" + account, "website-removed:" + account}
    assert saved(store, account) == (left, 0) and store.get("website-removed:" + account) == 1
    assert isinstance(store.get("login-attempt:" + account), float)
    with store.db() as db:
        names = {row[0] for row in db.execute("SELECT id FROM records")}
        assert dict(db.execute("SELECT id,enabled FROM schedules").fetchall()) == {"old": 0, "else": 1}
    assert not [name for name in names if name.startswith(("password-import:", "authenticator-import:"))]
    assert {name for name in names if name.startswith("source-recovery:")} == {"source-recovery:" + kept}
    assert saved(store, other) == before and store.config().accounts.keys() == {other}
    assert store.config().code_sources.keys() == {other + "-sms"} and not store.pending(account)
    with pytest.raises(AccessError, match="unknown_account_or_operation"):
        broker.task("test", task["task_id"])
    broker.tick()
    with store.db() as db:
        assert db.execute("SELECT status FROM jobs").fetchone()[0] == "DENIED"
    with pytest.raises(AccessError, match="unsupported_website"):
        website.remove(store, {"account": account, "consent": True})
    # Adding it again starts from nothing: no permission, login or code connection.
    assert added(store) == account
    assert saved(store, account) == (left, 0) and not store.config().accounts[account].login.factors
    with pytest.raises(AccessError, match="standing_permission_missing"):
        broker.permit("test", account, "session")


@pytest.mark.parametrize("change", [{"consent": 1}, {"consent": False}, {"all": True}, {"account": "demo-web"}, {"account": None},
                                    {"account": "standard-" + "a" * 24}, {"account": "website-" + "0" * 24}])
def test_a_website_is_removed_only_by_an_exact_owner_request(store, change):
    account = used(store, LOGIN)
    before = saved(store, account)
    with pytest.raises(AccessError, match="unsupported_website"):
        website.remove(store, {"account": account, "consent": True, **change})
    assert saved(store, account) == before and account in store.config().accounts


def imported(store, broker, url=LOGIN):
    preview = staged(store, (url, "owner"))
    row = preview["rows"][0]
    password_import.apply(broker, preview["id"], [{"row": row["id"], "account": row["matches"][0]["id"],
                                                   "operations": ["session"]}], ["test"])
    return row["matches"][0]["id"]


@pytest.mark.parametrize("status", ["QUEUED", "RUNNING", "RETRYABLE", "NEEDS_USER"])
def test_an_old_task_never_signs_in_to_a_website_added_again(store, monkeypatch, status):
    broker = Broker(store)
    reads = []
    monkeypatch.setattr(broker.browser, "read", lambda account, *_, **__: reads.append(account) or {"authenticated": True})
    account = imported(store, broker)

    def ask(key):
        return broker.submit("test", TaskRequest.model_validate({"key": key, "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    old = ask("before")
    broker.save_job({**store.get("job:" + old), "status": status}, time.time() + 0.2)
    website.remove(store, {"account": account, "consent": True})
    assert imported(store, broker) == account
    time.sleep(0.25)
    broker.tick()
    assert not reads and store.get("job:" + old)["status"] == "DENIED"
    assert broker.task("test", old)["blocked"]["reason"] == "unknown_account_or_operation"
    new = ask("after")
    broker.tick()
    assert reads == [account] and broker.task("test", new)["status"] == "COMPLETED"


@pytest.mark.parametrize("shift", [-86400, 86400])
def test_a_changed_clock_neither_revives_an_old_task_nor_blocks_a_new_one(store, monkeypatch, shift):
    broker = Broker(store)
    reads = []
    monkeypatch.setattr(broker.browser, "read", lambda account, *_, **__: reads.append(account) or {"authenticated": True})
    account = imported(store, broker)

    def ask(key):
        return broker.submit("test", TaskRequest.model_validate({"key": key, "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    old, now = ask("before"), time.time
    monkeypatch.setattr(time, "time", lambda: now() + shift)
    website.remove(store, {"account": account, "consent": True})
    imported(store, broker)
    monkeypatch.setattr(time, "time", now)
    new = ask("after")
    for _ in range(2):
        broker.tick()
    assert store.get("job:" + old)["status"] == "DENIED"
    assert broker.task("test", new)["status"] == "COMPLETED" and reads == [account]


def test_a_task_checked_just_before_a_removal_does_not_run_after_it(store, monkeypatch):
    broker = Broker(store)
    reads = []
    monkeypatch.setattr(broker.browser, "read", lambda account, *_, **__: reads.append(account) or {"authenticated": True})
    account = imported(store, broker)
    permit = broker.permit

    def removed_after_check(*args):
        config = permit(*args)
        monkeypatch.setattr(broker, "permit", permit)
        website.remove(store, {"account": account, "consent": True})
        imported(store, broker)
        return config
    monkeypatch.setattr(broker, "permit", removed_after_check)
    task = broker.submit("test", TaskRequest.model_validate(
        {"key": "between", "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    broker.tick()
    assert not reads and store.get("job:" + task)["status"] == "DENIED"


def test_a_schedule_waiting_behind_a_removal_is_refused(store, monkeypatch, capsys):
    broker = Broker(store)
    account = imported(store, broker)
    monkeypatch.setattr(cli, "owner_store", lambda *_, **__: store)
    command = ["schedule", "test", "--interval", "3600", "--steps", account + ":session"]

    def enabled():
        with store.db() as db:
            return [row[0] for row in db.execute("SELECT enabled FROM schedules")]
    assert cli.main(command) == 0 and "SCHEDULED" in capsys.readouterr().out and enabled() == [1]
    lock = store.lock

    @contextmanager
    def late(key, timeout=10):
        if key == "schedules":
            monkeypatch.setattr(store, "lock", lock)
            website.remove(store, {"account": account, "consent": True})
        with lock(key, timeout):
            yield
    monkeypatch.setattr(store, "lock", late)
    assert cli.main(command) != 0 and enabled() == [0]


@pytest.mark.parametrize("route,body", [("/owner/credential", {"username": "owner", "password": "late password"}),
                                        ("/owner/grant", {"principal": "test", "operations": ["session"]})])
def test_a_change_waiting_behind_a_removal_leaves_nothing(store, monkeypatch, route, body):
    broker = Broker(store)
    account = imported(store, broker)
    waiting, removed, lock = threading.Event(), threading.Event(), store.lock
    main = threading.current_thread()

    @contextmanager
    def late(key, timeout=10):
        if key == "account:" + account and threading.current_thread() is not main:
            waiting.set()
            assert removed.wait(10)
        with lock(key, timeout):
            yield
    monkeypatch.setattr(store, "lock", late)
    server, token = make_owner_server(broker, guided=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    replies = []
    try:
        request = threading.Thread(target=lambda: replies.append(httpx.post(
            base + route, headers={"Authorization": "Bearer " + token, "Origin": base}, json={"account": account, **body},
            trust_env=False, timeout=30)))
        request.start()
        assert waiting.wait(10)
        website.remove(store, {"account": account, "consent": True})
        removed.set()
        request.join(20)
        assert replies[0].status_code == 403 and replies[0].json()["status"] == "DENIED"
    finally:
        removed.set()
        server.shutdown()
        server.server_close()
    assert saved(store, account) == ({"website-removed:" + account}, 0)
    assert added(store) == account


def test_an_export_that_was_not_imported_in_time_is_deleted_without_another_import(store, monkeypatch):
    ready = staged(store, (LOGIN, "owner"))["id"]
    store.put("authenticator-import:" + "a" * 48, {"expires": time.time() + 600, "items": ["private"]})

    def held():
        with store.db() as db:
            return {row[0] for row in db.execute("SELECT id FROM records WHERE id LIKE '%-import:%'")}
    assert held() == {"password-import:" + ready, "authenticator-import:" + "a" * 48}
    Broker(store).tick()
    assert len(held()) == 2
    now = time.time()
    monkeypatch.setattr(password_import.time, "time", lambda: now + password_import.LIFETIME + 1)
    with store.lock("password-import-staging"):
        password_import.discard_expired(store)  # A busy import is left for the next check.
    assert held() == {"password-import:" + ready}
    with store.db() as db:
        db.execute("INSERT INTO records VALUES (?,?)", ("password-import:" + "b" * 48, b"damaged record"))
    store.put("password-import:" + "c" * 48, {"rows": ["no expiry"]})
    Broker(store).tick()
    assert not held()


def test_the_owner_app_can_remove_a_website_and_agents_cannot(store):
    account = used(store, LOGIN)
    server, token = make_owner_server(Broker(store), guided=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base, body = f"http://127.0.0.1:{server.server_port}", {"account": account, "consent": True}
    try:
        with httpx.Client(base_url=base, trust_env=False) as client:
            assert client.post("/owner/website/remove", headers={"Origin": base}, json=body).status_code in {401, 403}
            assert account in store.config().accounts
            headers = {"Authorization": "Bearer " + token, "Origin": base}
            assert client.post("/owner/website/remove", headers=headers, json={"account": account}).status_code == 403
            assert client.post("/owner/website/remove", headers=headers, json=body).json()["status"] == "REMOVED"
            state = client.get("/owner/state", headers=headers).json()
            assert account not in json.dumps(state)
    finally:
        server.shutdown()
        server.server_close()


def test_an_interrupted_removal_leaves_no_login_and_can_be_repeated(store, monkeypatch):
    account = used(store, LOGIN)
    with monkeypatch.context() as patch:
        patch.setattr(store, "configure", lambda _: (_ for _ in ()).throw(OSError("disk full")))
        with pytest.raises(OSError):
            website.remove(store, {"account": account, "consent": True})
    assert saved(store, account) == ({"login-attempt:" + account, "website-removed:" + account}, 0)
    assert account in store.config().accounts
    assert website.remove(store, {"account": account, "consent": True})["status"] == "REMOVED"
    assert not store.config().accounts and not store.config().code_sources


@pytest.mark.parametrize("change", [
    {"ready_selector": "body"}, {"login_hosts": ["http://other-company.com"]}, {"login_hosts": ["https://other-company.com/x"]},
    {"login_url": "https://other-company.com/login"}, {"login_post_urls": [LOGIN]}, {"label": "Bank"},
    {"password_import_origins": ["https://other-company.com"]}, {"javascript": False},
])
def test_a_changed_profile_is_refused(store, change):
    account = added(store)
    data = store.config().model_dump()
    data["accounts"][account].update(change)
    with pytest.raises(ValueError):
        Configuration.model_validate(data)


def test_adding_a_method_keeps_the_owners_existing_permission(store):
    account = added(store)
    fingerprint = store.config().fingerprint(account)
    with store.db() as db:
        db.execute("INSERT INTO grants VALUES ('test',?,'session',?,NULL)", (account, fingerprint))
    store.put("connection:" + account, {"state": {}, "fingerprint": fingerprint})
    result = website.connect_method(store, {"account": account, "method": "sms", "consent": True, "sender": "Shop",
                                            "template": "Your Shop sign-in code is {code}."})
    changed = store.config().fingerprint(account)
    with store.db() as db:
        assert [row["fingerprint"] for row in db.execute("SELECT fingerprint FROM grants")] == [changed] != [fingerprint]
    assert store.get("connection:" + account)["fingerprint"] == changed
    assert result == {"status": "SAVED", "account": account, "source": account + "-sms"}
    second = added(store, "https://second-store.com/login")
    with pytest.raises(AccessError, match="standard_source_in_use"):
        website.connect_method(store, {"account": second, "method": "sms", "consent": True, "sender": "Shop",
                                       "template": "Your Shop sign-in code is {code}."})
    for template in ("Hello {code} there", "Approve payment with code {code} now", "{code} {code} is your sign-in code",
                     "Your 482913 sign-in code is {code}"):
        with pytest.raises(AccessError, match="invalid_login_message"):
            website.connect_method(store, {"account": second, "method": "sms", "consent": True, "sender": "Other",
                                           "template": template})


def test_existing_websites_keep_their_saved_permission_fingerprints():
    from account_access.catalog import entries
    for key, spec in entries().items():
        if isinstance(spec, BrowserAccount):
            assert not spec.login_hosts and spec.login_challenge != "website-v1", key


SOURCE = CodeSource(kind="imap", host="imap.example.org", sender="fictional-store.com", recipient="owner@example.org",
                    message_purpose="website-login-code")


def mail(body, *, subject="Your sign-in code", sender="Shop <no-reply@mail.fictional-store.com>", to="owner@example.org",
         html=False):
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, to, subject
    message.set_content(body, subtype="html" if html else "plain")
    return message.as_bytes()


@pytest.mark.parametrize("raw,expected", [
    (mail("Your verification code is 482913. It expires in 10 minutes."), "482913"),
    (mail("Use 482 913 to sign in to Shop. Never share this code."), "482913"),
    (mail("<p>Your login code</p><h1>482913</h1><p>Order support: +1 555 010 9999, 2026</p>", html=True), "482913"),
    (mail("Hello", subject="482913 is your Shop verification code"), "482913"),
    (mail("\u05e7\u05d5\u05d3 \u05d4\u05db\u05e0\u05d9\u05e1\u05d4 \u05e9\u05dc\u05da \u05d4\u05d5\u05d0 482913",
          subject="\u05e7\u05d5\u05d3 \u05d0\u05d9\u05de\u05d5\u05ea"), "482913"),
    (mail("Your code is 482913.", sender="Shop <no-reply@fictional-store.com.evil.org>"), None),
    (mail("Your code is 482913.", sender="Shop <no-reply@notfictional-store.com>"), None),
    (mail("Your code is 482913.", to="someone@example.org"), None),
    (mail("Your code is 482913.", subject="Reset your password"), None),
    (mail("Enter code 482913 to confirm your payment of $20."), None),
    (mail("Your sign-in code is 482913. Your other sign-in code is 771204."), None),
    (mail("Thanks for signing in. Order number 482913 has shipped."), None),
    (mail("Your sign-in code is $482913."), None),
    (b"", None), (b"\xff\xfe broken", None),
])
def test_a_mail_code_is_used_only_when_it_is_the_single_sign_in_code(raw, expected):
    assert website_login_code(raw, SOURCE) == expected


@pytest.mark.parametrize("change", [
    {"sender": "no-reply@fictional-store.com"}, {"sender": "com"}, {"sender": "*.fictional-store.com"},
    {"sender": "co.il"}, {"sender": "github.io"}, {"sender": "gmail.com"},
    {"subject": "Code"}, {"template": "Code {code}"}, {"recipient": "everyone"}, {"kind": "phone_relay"},
])
def test_website_mail_needs_one_sender_domain_and_one_mailbox(change):
    with pytest.raises(ValueError):
        CodeSource.model_validate({**SOURCE.model_dump(), **change})


def test_forms_are_found_by_meaning():
    pages = {
        '<form><input type="search" name="q"><button>Go</button></form><form><input name="acct"><input type="password" name="pw">'
        '<input type="submit" value="login"></form><form><input name="acct"><input type="password" name="pw">'
        '<input type="submit" value="create account"></form>': ("password", True),
        '<div><p>Welcome</p><div><input type="email" autocomplete="username"></div><div><input type="password">'
        '<button type="button">Show password</button></div><button type="button">\u05d4\u05ea\u05d7\u05d1\u05e8\u05d5\u05ea</button></div>':
            ("password", True),
        '<form><input type="password" name="p"><button>Log in</button></form>': ("password", False),
        '<form><input type="password" name="p"><input type="email" name="e"><button>Continue with email</button></form>':
            ("identity", True),
        '<form><input autocomplete="username"></form>': ("identity", True),
        '<h1>Account</h1><a href="/logout">Log out</a><input name="search">': ("none", False),
        '<p>Making sure you are not a bot!</p>': ("captcha", False),
        '<h1>Two-step verification</h1><button>Text me</button><button>Use an app</button>': ("choice", False),
        '<h1>Choose how to get your code</h1><button>Text me</button><a href="/logout">Sign out</a>': ("choice", False),
        '<h1>Account</h1><p>Set up two-factor authentication</p><a href="/logout">Sign out</a>': ("none", False),
        '<h1>Welcome</h1><p>Protected by two-factor authentication.</p><a href="/login">Log in</a>': ("none", False),
        '<form>Old <input type="password" name="old"> New <input type="password" name="new_password"><button>Save</button></form>':
            ("recovery", False),
        '<form><p>Enter the promo code</p><input name="promo_code"><button>Apply</button></form>': ("none", False),
    }
    with sync_playwright() as driver:
        browser = driver.chromium.launch(headless=True, chromium_sandbox=True)
        page = browser.new_page()
        for content, (kind, named) in pages.items():
            page.set_content(content)
            form = find(page)
            assert (form.kind, form.username is not None) == (kind, named), content
            if kind == "password":
                assert form.password is not None and form.submit is not None
        page.set_content('<h1>Account</h1><a href="/logout">Log out</a>')
        assert find(page).member and not find(page).asks
        browser.close()


def test_words_that_can_mean_no_or_wait_for_the_owner_are_noticed(store):
    """After an unclear answer such a page gets no second password."""
    from playwright.sync_api import sync_playwright
    from websites import code_form
    clear = ["Your workspace. Everything your team needs is in one place.", "Welcome back. Unlock more storage for your team.",
             "Dashboard. 3 projects. Account settings", "החשבון שלך. ברוכים הבאים", ""]
    no = ["Your account has been locked", "You are locked out", "Too many requests", "Access denied", "We noticed unusual activity",
          "This account is suspended", "Your account is blocked", "Wrong password", "Login unsuccessful", "Account frozen",
          "Your session has expired", "Please try again later", "החשבון נחסם", "החשבון חסום", "סיסמה שגויה",
          "הכניסה נכשלה", "הפרטים אינם נכונים", "יותר מדי ניסיונות"]
    owner = ["Check your inbox", "We sent you a link", "We emailed you a link", "Your account needs attention", "Confirm your identity",
             "Approve this sign-in", "שלחנו לך הודעה"]
    with sync_playwright() as driver:
        browser = driver.chromium.launch(headless=True, chromium_sandbox=True)
        page = browser.new_page()
        for text in clear + no + owner:
            page.set_content("<main><h1>" + text + "</h1></main>")
            assert (find(page).refuses, find(page).waits) == (text in no, text in owner), text
        page.set_content('<h1>Your workspace</h1><p style="display:none">Wrong password</p>')
        assert not find(page).refuses
        for text, refuses in [("Did not get the code? Try again.", False), ("We noticed an unusual sign-in", False),
                              ("Your account is locked", True), ("Too many codes", True)]:
            page.set_content(code_form("We sent a text message to your phone.") + "<p>" + text + "</p>")
            assert (find(page).kind, find(page).refuses) == ("code", refuses), text
        browser.close()


def test_other_ways_to_confirm_a_sign_in_are_read_only_from_one_clear_control(store):
    from playwright.sync_api import sync_playwright
    from websites import WAYS
    two = "<h1>Two-factor authentication</h1>"
    field = '<form><label>Code <input name="otp" autocomplete="one-time-code"></label><button>Verify</button>{}</form>'
    pages = {  # What the page is, the codes it names, the other ways it offers, and whether more are hidden.
        two + "<p>Use your passkey to verify it is you.</p>" + WAYS.format(""): ("passkey", (), {"totp", "sms"}, False),
        two + "<p>Use your passkey to verify it is you.</p><button>More options</button>" + WAYS.format(" hidden"): ("passkey", (), set(), True),
        two + field.format("") + "<p>Open your two-factor authenticator (TOTP) app.</p>" + WAYS.format(""): ("code", ("totp",), {"totp", "sms"}, False),
        "<h1>Device verification</h1><p>We just sent your authentication code via email to o***@example.test.</p>" + field.format("")
        + '<a href="/mobile">Use Example Mobile</a>': ("code", ("email",), set(), False),
        "<h1>Device verification</h1><p>We sent a request to your Example Mobile app.</p><button>Send a code by email instead</button>":
            ("choice", (), {"email"}, False),
        two + '<button>Email me a code</button><button>Text +972 ** *** **12</button>': ("choice", (), {"email", "sms"}, False),
        two + "<button>Set up an authenticator app</button><button>Change text message number</button><button>Email support</button>":
            ("choice", (), set(), False),
        two + "<button>Approve a request on my Authenticator app</button><button>Lost your authenticator?</button>": ("choice", (), set(), False),
        two + '<a href="https://elsewhere.example.org/sms">Text message</a>': ("choice", (), set(), False),
        two + "<button>Text message to 12</button><button>Text message to 34</button>": ("choice", (), set(), False),
        "<h1>אימות דו-שלבי</h1><button>שליחת קוד במסרון</button>"
        "<button>אפליקציית אימות</button>": ("choice", (), {"sms", "totp"}, False),
        # The page's own words come first. A button counts only when nothing else names the code.
        two + field.format("<button type=button>Resend SMS</button>"): ("code", ("sms",), set(), False),
        two + field.format("<p>Open your authenticator app.</p><a href='/x'>authenticator app</a>"): ("code", ("totp",), {"totp"}, False),
        two + field.format("<p>The code we sent to your mobile appears within a minute.</p>"): ("code", ("sms",), set(), False),
        two + "<p>We will send a text message to your phone.</p><button>Send code</button>": ("choice", (), {"sms"}, False),
        two + "<p>We emailed you a link.</p><form><textarea></textarea><button>Send code</button></form>": ("choice", (), set(), False),
        two + "<button disabled>Text me a code</button>": ("choice", (), set(), False),
        two + "<button>Authenticator app<br><small>Get a code from the app on your phone</small></button>": ("choice", (), {"totp"}, False),
        two + '<p>Settings</p><a href="/app">Authenticator app</a><a href="/logout">Sign out</a>': ("choice", (), set(), False),
        two + "<button>\u05e9\u05dc\u05d7 \u05e7\u05d5\u05d3 \u05d1\u05de\u05d9\u05d9\u05dc</button><button>\u05d4\u05e9\u05d1\u05ea \u05de\u05e1\u05e8\u05d5\u05df</button>":
            ("choice", (), {"email"}, False),
        two + "<button>Sign in with email</button>": ("none", (), set(), False),
        two + field.format('<span style="display:contents">Open your authenticator app.</span>') + "<p>Or we can send a text message.</p>":
            ("code", ("totp",), set(), False),
        two + field.format('<p>Enter the code from your <a href="/x">authenticator app</a></p>') + "<footer>SMS rates apply</footer>":
            ("code", ("totp",), {"totp"}, False),
        two + field.format('<p>Open your authenticator app. Or <a href="/sms">get a code by SMS</a></p>'): ("code", ("totp",), {"sms"}, False),
        two + field.format('<p>Enter the code from your authenticator app. <a href="/sms">Use SMS</a></p>'): ("code", ("totp",), {"sms"}, False),
        two + field.format('<p>We sent a text message to your phone. Alternatively, <a href="/app">use your authenticator app</a></p>'):
            ("code", ("sms",), {"totp"}, False),
        two + field.format('<p>Open your authenticator app. You can also <a href="/sms">get an SMS</a></p>'): ("code", ("totp",), {"sms"}, False),
        '<h1>Home</h1><p>Verify your device to turn on sync</p><a href="/logout">Sign out</a>': ("none", (), set(), False),
        '<h1>Verify your device</h1><p>Open the link we sent.</p><div hidden><div role="menuitem">Sign out</div></div>': ("choice", (), set(), False),
        '<h1>Home</h1><p>Device verification: on</p><a href="/logout">Sign out</a>': ("none", (), set(), False),
        '<h1>Two-factor authentication is on</h1><button>Email</button><button>Text</button><a href="/logout">Sign out</a>': ("choice", (), set(), False),
        two + "<div><textarea></textarea><button>Send email</button></div>": ("choice", (), set(), False),
        two + "<p>We sent a text message to your phone.</p><button>Send code</button>": ("choice", (), set(), False),
        two + "<p>Check your phone for the code we sent.</p><button>Send SMS</button>": ("device", (), set(), False),
        **{two + f"<button>{label}</button>": ("choice", (), set(), False) for label in (
            "Disable authenticator app", "Turn off SMS", "Make SMS my default", "Trust this device and text me", "Email preferences",
            "Resend SMS", "Text me again", "Send a new code by email", "Send message", "Email us",
            "Change authenticator app", "Get the authenticator app", "Text us", "Use a recovery code")},
        **{two + f"<button>{label}</button>": ("choice", (), {kind}, False) for label, kind in (
            ("Use an authenticator app", "totp"), ("Enter a code from your authenticator app", "totp"), ("Google Authenticator", "totp"),
            ("Get a verification code from the Google Authenticator app", "totp"), ("Use SMS", "sms"), ("SMS/Text message", "sms"),
            ("Text me a code", "sms"), ("Send code to my phone", "sms"), ("Get a code by text message", "sms"), ("Text +972 ** *** **12", "sms"),
            ("Send a code by email instead", "email"), ("Email me a code", "email"), ("Email o***@example.test", "email"))},
        **{two + f"<button>{label}</button>": ("choice", (), set(), True) for label in (
            "More options", "Try another way", "Use a different verification method", "Other sign-in options")},
    }
    with sync_playwright() as driver:
        browser = driver.chromium.launch(headless=True, chromium_sandbox=True)
        page = browser.new_page()
        page.route("**/*", lambda route: route.fulfill(content_type="text/html", body="<p>empty</p>"))
        page.goto("https://www.fictional-store.com/second")
        wrong = []
        for content, expected in pages.items():
            page.set_content(content)
            form = find(page)
            seen = form.kind, form.methods, set(form.offers), form.more is not None
            if seen != expected:
                wrong.append((content[-170:], seen, expected))
        browser.close()
    assert not wrong


@pytest.mark.parametrize("earlier", [False, True])
def test_every_stopped_website_keeps_its_page_details(store, monkeypatch, earlier):
    account = added(store, "https://github.com/login")
    broker, given = Broker(store), []

    def read(*args, on_attention=None, **kwargs):
        given.append(on_attention)
        raise AccessError("NEEDS_USER", "website_code_method_unknown", "method")
    monkeypatch.setattr(broker.browser, "read", read)
    if earlier:  # The earlier GitHub connector has diagnostics of its own.
        config = store.config()
        config.accounts["github"] = config.accounts[account].model_copy(update={"login_challenge": "standard-v1"})
        monkeypatch.setattr(store, "config", lambda: config)
        account = "github"
    monkeypatch.setattr(broker, "permit", lambda *args: store.config())
    broker.run("test", account, "session")
    assert [bool(item) for item in given] == [not earlier]


def test_a_page_that_opens_a_live_connection_cannot_freeze_the_shared_browser(store):
    from websites import website as local
    with local("busy") as site, sync_playwright() as driver:
        browser = driver.chromium.launch(headless=True, chromium_sandbox=True)
        account = website.profile(site.origin + "/users/sign_in", test_mode=True)[1]
        config = account.model_copy(update={"login_challenge": None, "login_resources": [
            site.origin + "/users/sign_in"], "javascript": True})

        context = Browser(store, None).context(browser, config)
        page = context.new_page()
        started = time.monotonic()
        page.set_content(f"<script>new WebSocket({json.dumps(site.origin.replace('http', 'ws') + '/live')})</script><p>Ready</p>")
        page.wait_for_timeout(300)
        assert page.inner_text("p") == "Ready" and time.monotonic() - started < 20
        assert not any(path == "/live" for _, path, _ in site.paths)
        browser.close()


def pending_mail_code(store, account):
    return store.challenge(account, "email", "browser_email_required")


@pytest.fixture
def mailbox(store):
    ident = "mailbox-" + "b" * 24
    store.put("mailbox-profile:" + ident, {"label": "Main", "username": "owner@example.org", "password": "fictional-app-password",
              "host": "imap.example.org", "port": 993, "generation": "c" * 32,
              "connection_check": {"status": "VERIFIED", "checked": time.time()}})
    assert [item["id"] for item in website.mailboxes(store)] == [ident]
    return ident


def test_one_mailbox_choice_covers_every_website_that_emails_a_code(store, mailbox):
    broker = Broker(store)
    first, second, third = exported_accounts(broker, 3)
    with pytest.raises(AccessError, match="mailbox_not_connected"):
        website.choose_mailbox(store, {"mailbox": "mailbox-" + "d" * 24, "consent": True})
    for data in ({"mailbox": mailbox}, {"mailbox": mailbox, "consent": 1}, {"mailbox": mailbox, "consent": True, "sender": "evil.org"}):
        with pytest.raises(AccessError, match="unsupported_website"):
            website.choose_mailbox(store, data)
    pending_mail_code(store, first)
    assert not website.connect_chosen_mailbox(store, first) and store.pending(first)  # Nothing happens before the owner chooses.
    assert website.choose_mailbox(store, {"mailbox": mailbox, "consent": True}) == {"status": "CONNECTED"}
    assert not store.pending(first)  # A sign-in that already waits for this continues.
    source = store.config().code_sources[first + "-email"]
    assert (source.sender, source.recipient) == (store.config().accounts[first].label, "owner@example.org")
    assert set(store.config().code_sources) == {first + "-email"}  # The others stay untouched until they ask.
    pending_mail_code(store, second)
    store.put("website-attempt:" + second, {"started": 1.0, "tries": 1, "repeated": False})
    assert website.connect_chosen_mailbox(store, second) and not store.pending(second)
    assert store.get("website-attempt:" + second)["tries"] == 1  # No step of the owner, so this is no new start.
    assert not website.connect_chosen_mailbox(store, second)  # A configured method is never replaced.
    assert broker.permit("test", second, "session")
    assert website.choose_mailbox(store, {"mailbox": None, "consent": True}) == {"status": "DISCONNECTED"}
    pending_mail_code(store, third)
    assert not website.connect_chosen_mailbox(store, third) and store.pending(third)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    mailboxes.remove(store, mailbox)
    assert website.chosen_mailbox(store) is None and store.get(website.MAILBOX) is None


def test_a_request_continues_after_the_owner_connects_what_it_waited_for(store, mailbox, monkeypatch):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    host = store.config().accounts[account].label
    stops = iter(["browser_email_required", None])

    def read(name, operation, spec, **_):
        if reason := next(stops):
            raise AccessError("NEEDS_USER", reason, "email")
        return {"authenticated": True}
    monkeypatch.setattr(broker.browser, "read", read)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    task = broker.submit("test", AgentTaskRequest.model_validate({"key": "one", "session_site": host,
                         "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    broker.advance(task)
    waiting = broker.task("test", task)
    assert waiting["status"] == "RETRYABLE" and not store.pending(account)
    broker.advance(task)
    assert broker.task("test", task)["status"] == "COMPLETED"  # The same request, with no second question.


def test_only_owner_approved_changes_carry_a_waiting_request(store):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    before = store.config().fingerprint(account)
    website.connect_method(store, {"account": account, "method": "totp", "consent": True})
    current = store.config().fingerprint(account)
    assert website.carried(store, account, before, current)
    assert not website.carried(store, account, "f" * 64, current) and not website.carried(store, account, before, "f" * 64)
    website.remove(store, {"account": account, "consent": True})
    assert not website.carried(store, account, before, current)


def test_importing_again_keeps_the_same_login_and_marks_a_different_one(store):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    login_url, saved = store.config().accounts[account].login_url, store.get("credential:" + account)
    store.put("connection:" + account, {"kept": True})
    text = "name,url,username,password\n" + "".join(f"Site,{login_url},{user},{secret}\n" for user, secret in [
        (saved["username"], saved["password"]), ("other@example.test", "fictional-other")])
    preview = password_import.preview(store, text)
    same, other = preview["rows"]
    assert (same["saved_username"], other["saved_username"]) == (True, False)
    chosen = [{"row": same["id"], "account": account, "operations": ["session"]}]
    password_import.apply(broker, preview["id"], chosen, ["test"])
    assert store.get("connection:" + account) == {"kept": True}  # An unchanged login keeps its session.
    preview = password_import.preview(store, text)
    chosen[0]["row"] = preview["rows"][1]["id"]
    password_import.apply(broker, preview["id"], chosen, ["test"])
    assert store.get("credential:" + account)["username"] == "other@example.test" and not store.get("connection:" + account)


def test_a_failed_import_leaves_no_website_behind(store, monkeypatch):
    broker = Broker(store)
    preview = password_import.preview(store, exported(1))
    row, = preview["rows"]
    chosen = [{"row": row["id"], "account": row["matches"][0]["id"], "operations": ["session"]}]
    original = store.put

    def broken(key, value, **kwargs):
        if key.startswith("password-sync-hint:"):
            raise OSError("disk full")
        return original(key, value, **kwargs)
    monkeypatch.setattr(store, "put", broken)
    with pytest.raises(OSError):
        password_import.apply(broker, preview["id"], chosen, ["test"])
    monkeypatch.setattr(store, "put", original)
    assert not store.config().accounts and not store.get("credential:" + chosen[0]["account"])
    assert password_import.apply(broker, preview["id"], chosen, ["test"])["status"] == "IMPORTED"  # The same review still works.


def test_the_owner_app_opens_while_an_older_password_link_is_completed(store):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    store.put("password-link:" + account, {"status": "ACTIVE", "checked": time.time()})
    with owner_client(broker) as client:
        state = client.get("/owner/state")
    assert state.status_code == 200 and state.json()["password_sync"][0]["generation"]
    assert store.get("password-link:" + account)["generation"]


def test_every_authenticator_key_in_an_import_has_room_for_both_of_its_locks(monkeypatch):
    asked = []
    monkeypatch.setattr(password_import.resource, "getrlimit", lambda _: (256, 10_000))
    monkeypatch.setattr(password_import.resource, "setrlimit", lambda _, limits: asked.append(limits))
    password_import._allow_open_files(300 + 2 * 300)
    assert asked == [(1156, 10_000)]


def email_ready(store, account):
    """Whether this website's sign-in may read its emailed codes now."""
    try:
        return mailboxes.enrollment(store, account + "-email").get("enabled") is True
    except AccessError as error:
        assert error.reason == "mailbox_not_connected"
        return False


def test_stopping_the_choice_stops_every_website_that_used_it_and_nothing_else(store, mailbox):
    broker = Broker(store)
    shared, own, waiting = exported_accounts(broker, 3)
    website.connect_method(store, {"account": own, "method": "email", "mailbox": mailbox, "sender": "fictional-store.com", "consent": True})
    pending_mail_code(store, shared)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    assert email_ready(store, shared) and email_ready(store, own)
    website.choose_mailbox(store, {"mailbox": None, "consent": True})
    assert not email_ready(store, shared) and email_ready(store, own)
    spec = store.config().accounts[shared]
    assert standard_site.missing_factor(store, spec) == "mailbox_not_connected"
    assert website.owner_view(store, shared, spec)["methods"] == []
    pending_mail_code(store, shared)
    website.methods_ready(store)
    website.connect_waiting(store)
    assert store.pending(shared)  # Nothing starts again by itself.
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    assert email_ready(store, shared) and not store.pending(shared)
    assert store.config().code_sources[own + "-email"].sender == "fictional-store.com"  # The owner's own choice stays.


def test_the_choice_never_moves_to_another_address(store, mailbox):
    broker = Broker(store)
    account, other = exported_accounts(broker, 2)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    pending_mail_code(store, account)
    website.connect_waiting(store)
    saved = store.get("mailbox-profile:" + mailbox)
    store.put("mailbox-profile:" + mailbox, {**saved, "username": "second@example.org"})
    assert website.chosen_mailbox(store) is None
    pending_mail_code(store, other)
    website.connect_waiting(store)
    assert store.pending(other) and other + "-email" not in store.config().code_sources
    with pytest.raises(AccessError, match="mailbox_source_mismatch"):
        mailboxes.enrollment(store, account + "-email")
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})  # Also moves the websites of the earlier choice.
    assert email_ready(store, account)
    assert store.config().code_sources[account + "-email"].recipient == "second@example.org"


@pytest.mark.parametrize("host,expected", [
    ("fictional-store.com", "fictional-store.com"), ("www.fictional-store.com", "fictional-store.com"),
    ("login.fictional-store.co.uk", "fictional-store.co.uk"), ("auth.app.fictional-store.com", "fictional-store.com"),
    ("shop.fictional-store.com", "shop.fictional-store.com"), ("evil.gitbook.io", "evil.gitbook.io"),
    ("login.uk.com", "login.uk.com"), ("evil.uk.com", "evil.uk.com"), ("shop.tokyo.jp", "shop.tokyo.jp"),
    ("www.evil.github.io", "evil.github.io"), ("login.co.uk", "login.co.uk"), ("login.vercel.app", "login.vercel.app"),
    ("cloud.fictional-store.com", "fictional-store.com"), ("users.fictional-store.co.uk", "fictional-store.co.uk"),
    ("myaccount.fictional-store.com", "fictional-store.com"), ("cloud.github.io", "cloud.github.io"),
    ("users.co.uk", "users.co.uk"), ("cloud.evil.github.io", "evil.github.io"), ("store.fictional-store.com", "store.fictional-store.com"),
])
def test_a_shared_choice_reads_only_mail_from_a_domain_the_website_owns(host, expected):
    assert mail_domain(f"https://{host}/login") == expected


def test_a_change_during_the_connection_wins(store, mailbox, monkeypatch):
    broker = Broker(store)
    stopped, own = exported_accounts(broker, 2)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    connect = website.connect_method

    def stop_first(*args, choice=None):
        store.put(website.MAILBOX, None)
        return connect(*args, choice=choice)
    monkeypatch.setattr(website, "connect_method", stop_first)
    assert not website.connect_chosen_mailbox(store, stopped) and stopped + "-email" not in store.config().code_sources
    monkeypatch.setattr(website, "connect_method", connect)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})

    def own_first(*args, choice=None):
        connect(store, {"account": own, "method": "email", "mailbox": mailbox, "sender": "mail.fictional-store.com", "consent": True})
        return connect(*args, choice=choice)
    monkeypatch.setattr(website, "connect_method", own_first)
    assert not website.connect_chosen_mailbox(store, own)
    assert store.config().code_sources[own + "-email"].sender == "mail.fictional-store.com"


def test_a_busy_moment_does_not_leave_a_website_waiting_for_its_owner(store, mailbox):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    pending_mail_code(store, account)
    with store.lock("catalog"):
        done = threading.Thread(target=website.connect_waiting, args=(store,))
        done.start()
        done.join()
        assert store.pending(account)
    broker.tick()  # The worker tries again without another question.
    assert not store.pending(account) and email_ready(store, account)


def test_choosing_a_mailbox_answers_quickly_with_many_waiting_websites(store, mailbox, monkeypatch):
    broker = Broker(store)
    accounts = exported_accounts(broker, 6)
    for account in accounts:
        pending_mail_code(store, account)
    connect = website.connect_method
    monkeypatch.setattr(website, "connect_method", lambda *args, **options: (time.sleep(0.3), connect(*args, **options))[1])
    monkeypatch.setattr(website.connect_waiting, "__defaults__", (0.5,))
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    left = sum(bool(store.pending(account)) for account in accounts)
    assert 0 < left < 6
    for _ in range(6):
        website.connect_waiting(store)
    assert not any(store.pending(account) for account in accounts)


def test_both_ways_to_remove_a_website_end_its_earlier_requests(store):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    task = broker.submit("test", AgentTaskRequest.model_validate({"key": "one", "session_site": store.config().accounts[account].label,
                         "steps": [{"account": account, "operation": "session"}]}))["task_id"]
    website.connect_method(store, {"account": account, "method": "totp", "consent": True})
    broker.revoke(account=account)
    with store.db() as db:
        db.executemany("DELETE FROM records WHERE id=?", [(prefix + account,) for prefix in ("credential:", "connection:", "password-link:")])
    assert standard_site.remove(store, {"account": account, "consent": True}) == {"status": "REMOVED"}
    assert not store.get("website-carried:" + account) and store.get("website-removed:" + account) == 1
    assert exported_accounts(broker, 1) == [account]
    broker.advance(task)
    assert store.get("job:" + task)["status"] not in {"COMPLETED", "QUEUED", "RUNNING", "RETRYABLE"}


def test_stopping_during_a_sign_in_and_choosing_again_lets_it_continue(store, mailbox):
    broker = Broker(store)
    shared, own = exported_accounts(broker, 2)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    pending_mail_code(store, shared)
    website.connect_waiting(store)
    website.connect_method(store, {"account": own, "method": "email", "mailbox": mailbox, "sender": "fictional-store.com", "consent": True})
    website.choose_mailbox(store, {"mailbox": None, "consent": True})
    for account in (shared, own):
        store.challenge(account, "email", "mailbox_not_connected")
    website.methods_ready(store)
    assert store.pending(shared) and store.pending(own)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    assert not store.pending(shared)
    assert store.pending(own)  # Its own mailbox is checked separately before it continues.


def test_a_database_error_while_connecting_changes_nothing(store, mailbox, monkeypatch):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    before = store.config()
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    pending_mail_code(store, account)

    def locked(*args, **kwargs):
        raise storage.sqlite3.OperationalError("database is locked")
    commit = store.db

    @contextmanager
    def full_disk():
        with commit() as db:
            yield db
            if any(key.startswith("source:") for (key,) in db.execute("SELECT id FROM records")):
                monkeypatch.setattr(storage, "private_file", locked)  # Going back may not need new space either.
                locked()
    real = storage.private_file
    for name, target, broken in (("replace_source", website, locked), ("private_file", storage, locked), ("db", store, full_disk)):
        with monkeypatch.context() as patch:
            patch.setattr(target, name, broken)
            with pytest.raises(storage.sqlite3.OperationalError):
                website.connect_waiting(store)
        monkeypatch.setattr(storage, "private_file", real)
        assert store.config() == before and store.pending(account)
        assert not list(store.root.glob("config-*.tmp"))
        assert broker.permit("test", account, "session")
    website.connect_waiting(store)
    assert email_ready(store, account) and not store.pending(account) and broker.permit("test", account, "session")


def test_the_worker_looks_for_websites_to_move_only_after_a_new_choice(store, mailbox, monkeypatch):
    broker = Broker(store)
    account, = exported_accounts(broker, 1)
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    pending_mail_code(store, account)
    website.connect_waiting(store)
    looked, follows = [], website._follows_choice
    monkeypatch.setattr(website, "_follows_choice", lambda *args: looked.append(1) or follows(*args))
    for _ in range(3):
        website.connect_waiting(store)
    assert len(looked) <= 1
    looked.clear()
    website.choose_mailbox(store, {"mailbox": mailbox, "consent": True})
    assert looked

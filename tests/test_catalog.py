import json
import time

import pytest

from account_access import website
from account_access.catalog import NAMECHEAP_LOGIN, NAMECHEAP_USER, PYPI_ACCOUNT, add, namecheap
from account_access.errors import AccessError
from account_access.password_import import apply, preview


def earlier(broker):
    """A Mac that already has the fixed Namecheap connection from an earlier version."""
    config = broker.store.config()
    config.accounts["personal-namecheap"] = namecheap()
    broker.store.configure(config)


def test_a_new_owner_adds_namecheap_like_any_other_website(env):
    _, broker, _ = env
    staged = preview(broker.store, "url,username,password\n" + NAMECHEAP_LOGIN + ",fictional-user,fictional-password\n")
    match, = staged["rows"][0]["matches"]
    assert match["new_website"] and match["id"] == website.handle_for(NAMECHEAP_LOGIN) and match["login_url"] == NAMECHEAP_LOGIN
    apply(broker, staged["id"], [{"row": "0", "account": match["id"], "operations": ["session"]}], ["test"])
    assert broker.store.get("credential:" + match["id"])["username"] == "fictional-user"


def test_an_earlier_namecheap_connection_stays_reviewed_and_does_not_approve_other_reads(env):
    _, broker, _ = env
    earlier(broker)
    staged = preview(broker.store, "url,username,password\n"
                     + NAMECHEAP_LOGIN + ",fictional-user,fictional-password\n"
                     + "https://www.namecheap.com.attacker.example/,wrong,not-retained\n")
    assert staged["rows"][0]["matches"] == [{
        "id": "personal-namecheap", "label": "Namecheap", "authenticator_supported": False,
        "environment": "live", "environment_source": "connector-configuration",
        "operations": [{"name": "status", "description": "Confirm your signed-in Namecheap username"}]}]
    assert not staged["rows"][1]["matches"]
    assert "fictional-password" not in json.dumps(staged)
    assert "not-retained" not in json.dumps(broker.store.get("password-import:" + staged["id"]))
    selection = {"row": "0", "account": "personal-namecheap", "operations": ["domains"]}
    with pytest.raises(AccessError, match="invalid_import_selection"):
        apply(broker, staged["id"], [selection], ["test"])
    apply(broker, staged["id"], [{**selection, "operations": ["status"]}], ["test"])
    spec = broker.store.config().accounts["personal-namecheap"]
    assert spec.operations["status"].fields == {"username": NAMECHEAP_USER}
    assert broker.store.get("credential:personal-namecheap")["username"] == "fictional-user"
    assert broker.run("test", "personal-namecheap", "domains")["status"] == "DENIED"


def test_the_website_sign_in_takes_over_the_earlier_login_and_only_its_sign_in_permission(env):
    _, broker, _ = env
    store, later = broker.store, time.time() + 3600
    earlier(broker)
    store.put("credential:personal-namecheap", {"username": "fictional-user", "password": "fictional-password"})
    store.put("connection:personal-namecheap", {"fingerprint": "old"})
    broker.grant("test", "personal-namecheap", ["status"])
    broker.grant("second", "personal-namecheap", ["status"], expires=later)
    broker.grant("ended", "personal-namecheap", ["status"], expires=time.time() - 1)
    waiting = store.challenge("personal-namecheap", "login", "browser_login_required")
    others = {key: spec for key, spec in store.config().accounts.items() if key != "personal-namecheap"}
    change = {"login_url": NAMECHEAP_LOGIN, "earlier": "personal-namecheap", "consent": True}
    refused = [({**change, "consent": False}, "unsupported_website"), ({**change, "earlier": "demo-web"}, "unsupported_website"),
               ({**change, "earlier": None}, "unsupported_website"),
               # Another address never receives this login, and adding the website by hand never moves it.
               ({**change, "login_url": "https://www.namecheap.com.lookalike-store.com/login"}, "standard_site_in_use"),
               ({**change, "login_url": "https://ap.www.namecheap.com/login"}, "standard_site_in_use"),
               ({"login_url": NAMECHEAP_LOGIN, "consent": True}, "standard_site_in_use")]
    for request, reason in refused:
        with pytest.raises(AccessError, match=reason):
            website.register(store, request)
    assert website.movable(store, store.config(), "personal-namecheap") == NAMECHEAP_LOGIN
    assert store.get("credential:personal-namecheap")["password"] == "fictional-password"
    handle = website.handle_for(NAMECHEAP_LOGIN)
    assert website.register(store, change) == {"status": "ADDED", "account": handle, "login_url": NAMECHEAP_LOGIN}
    config = store.config()
    assert "personal-namecheap" not in config.accounts and config.accounts.items() >= others.items()
    assert config.accounts[handle] == website.profile(NAMECHEAP_LOGIN, test_mode=config.test_mode)[1]
    assert store.get("credential:" + handle) == {"username": "fictional-user", "password": "fictional-password"}
    assert store.get("credential:personal-namecheap") is None and store.get("connection:personal-namecheap") is None
    with store.db() as db:
        grants = {tuple(row) for row in db.execute("SELECT principal,account,operation,fingerprint,expires FROM grants "
                                                   "WHERE account IN (?,'personal-namecheap')", (handle,))}
        assert db.execute("SELECT resolved FROM challenges WHERE id=?", (waiting["id"],)).fetchone()[0]
    assert grants == {("test", handle, "session", config.fingerprint(handle), None),
                      ("second", handle, "session", config.fingerprint(handle), later)}
    # A task made for the earlier connection ends. It never signs in through the new entry.
    assert store.get("website-removed:personal-namecheap") == 1
    assert broker.run("test", "personal-namecheap", "status")["status"] == "DENIED"
    with pytest.raises(AccessError, match="standard_site_in_use"):
        website.register(store, change)


@pytest.mark.parametrize("stop", ["linked", "save", "no login"])
def test_a_take_over_that_cannot_finish_changes_nothing(env, monkeypatch, stop):
    _, broker, _ = env
    store = broker.store
    earlier(broker)
    store.put("credential:personal-namecheap", {"username": "fictional-user", "password": "fictional-password"})
    broker.grant("test", "personal-namecheap", ["status"])
    if stop == "linked":
        store.put("password-link:personal-namecheap", {"fingerprint": "linked"})
    elif stop == "no login":
        store.put("credential:personal-namecheap", {"password": "fictional-password"})
    else:
        put = store.put

        def full(key, value, db=None):
            if key.startswith("credential:website-"):
                raise OSError("disk full")
            put(key, value, db)
        monkeypatch.setattr(store, "put", full)
    before = store.config()
    assert (website.movable(store, before, "personal-namecheap") is None) == (stop != "save")
    with pytest.raises((AccessError, OSError), match="standard_site_in_use|disk full"):
        website.register(store, {"login_url": NAMECHEAP_LOGIN, "earlier": "personal-namecheap", "consent": True})
    assert store.config() == before and store.get("credential:personal-namecheap")["password"] == "fictional-password"
    broker.permit("test", "personal-namecheap", "status")


@pytest.mark.parametrize("newer", [False, True])
def test_a_power_cut_during_the_move_keeps_the_login_and_leaves_none_behind(env, newer):
    _, broker, _ = env
    store, handle = broker.store, website.handle_for(NAMECHEAP_LOGIN)
    saved = {"username": "fictional-user", "password": "fictional-password"}
    earlier(broker)
    store.put("credential:personal-namecheap", saved)
    broker.grant("test", "personal-namecheap", ["status"])
    broker.tick()
    assert store.get("credential:personal-namecheap") == saved  # A connection that is still there keeps its login.
    config = store.config()
    del config.accounts["personal-namecheap"]
    store.configure(config)
    website.finish_move(store)
    assert store.get("credential:personal-namecheap") == saved  # No move: this list was changed by hand.
    # The new list of websites was saved, its records were not.
    config.accounts[handle] = website.profile(NAMECHEAP_LOGIN, test_mode=config.test_mode)[1]
    store.configure(config)
    if newer:
        store.put("credential:" + handle, {**saved, "password": "imported-later"})
    website.finish_move(store)
    assert store.get("credential:personal-namecheap") is None
    assert store.get("credential:" + handle)["password"] == ("imported-later" if newer else "fictional-password")
    with store.db() as db:
        assert not db.execute("SELECT 1 FROM grants WHERE account IN (?,'personal-namecheap')", (handle,)).fetchone()


def test_a_permission_removed_during_the_move_stays_removed(env, monkeypatch):
    _, broker, _ = env
    store = broker.store
    earlier(broker)
    store.put("credential:personal-namecheap", {"username": "fictional-user", "password": "fictional-password"})
    broker.grant("test", "personal-namecheap", ["status"])
    configuring = store.configuring

    def removed_first(config):
        broker.revoke(principal="test")
        return configuring(config)
    monkeypatch.setattr(store, "configuring", removed_first)
    moved = website.register(store, {"login_url": NAMECHEAP_LOGIN, "earlier": "personal-namecheap", "consent": True})["account"]
    with store.db() as db:
        assert not db.execute("SELECT 1 FROM grants WHERE account=?", (moved,)).fetchone()


@pytest.mark.parametrize("extra_step", [False, True])
def test_namecheap_password_pilot_reuses_session_or_stops_on_unreviewed_verification(env, extra_step):
    """Provider-shaped fixture; never substitute this for a private live login."""
    provider, broker, _ = env
    parent = provider.server.RequestHandlerClass
    attempts = []
    spec = namecheap()
    spec.login_url = provider.base + "/namecheap/login/"
    spec.login_resources = [provider.base + "/namecheap/landing/"]
    spec.login_post_urls = [spec.login_url]
    spec.operations["status"].url = spec.login_url

    class Handler(parent):
        def do_GET(self):
            if self.path == "/namecheap/login/":
                if self.headers.get("Cookie") == "namecheap_fixture=connected":
                    self.page("<div id='fixture_alreadyLoggedInDiv'>"
                              "You are already logged in as "
                              "<strong id='fixture_ltUsername'>fictional-user</strong></div>")
                else:
                    self.page("<form method='post' action='/namecheap/login/'>"
                              "<div id='fixture_loginDiv'><input name='LoginUserName'>"
                              "<input type='password' name='LoginPassword'>"
                              "<input type='submit' id='fixture_LoginButton'></div></form>")
            elif self.path == "/namecheap/landing/":
                if extra_step:
                    self.page("<form method='post' action='/unreviewed-verification'>"
                              "<input name='verification-code'><button>Verify</button></form>")
                else:
                    self.page("<a href='https://www.namecheap.com/myaccount/signout'>Sign out</a>")
            else:
                super().do_GET()

        def do_POST(self):
            if self.path != "/namecheap/login/":
                attempts.append("unexpected_post")
                return self.send(400, "Unexpected request")
            from urllib.parse import parse_qs
            fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            assert fields == {"LoginUserName": ["fictional-user"], "LoginPassword": ["fictional-password"]}
            attempts.append("password")
            self.send_response(303)
            self.send_header("Location", "/namecheap/landing/")
            if not extra_step:
                self.send_header("Set-Cookie", "namecheap_fixture=connected; Path=/; HttpOnly")
            self.send_header("Content-Length", "0")
            self.end_headers()

    provider.server.RequestHandlerClass = Handler
    config = broker.store.config()
    config.accounts["namecheap-fixture"] = spec
    broker.store.configure(config)
    broker.store.put("credential:namecheap-fixture", {"username": "fictional-user", "password": "fictional-password"})
    broker.grant("test", "namecheap-fixture", ["status"])
    result = broker.run("test", "namecheap-fixture", "status")
    if extra_step:
        assert result["status"] == "NEEDS_USER"
        assert result["challenge"]["kind"] == "unknown"
        assert not broker.store.get("connection:namecheap-fixture")
    else:
        assert result["status"] == "COMPLETED"
        assert result["data"] == {"username": "fictional-user"}
        assert broker.run("test", "namecheap-fixture", "status")["status"] == "COMPLETED"
    assert attempts == ["password"]


def test_catalog_add_keeps_existing_connections(env):
    _, broker, _ = env
    before = broker.store.config().accounts
    add(broker.store, PYPI_ACCOUNT)
    assert broker.store.config().accounts.items() >= before.items()
    with pytest.raises(AccessError, match="account_already_added"):
        add(broker.store, PYPI_ACCOUNT)
    with pytest.raises(AccessError, match="unsupported_service"):
        add(broker.store, "personal-namecheap")  # Only an earlier Mac still has it.


def test_reviewed_export_alias_matches_without_widening_network_or_using_suffixes(env):
    _, broker, _ = env
    earlier(broker)
    csv = ("url,username,password\n"
           "https://ap.www.namecheap.com/profile/,fictional-user,fictional-password\n"
           "https://evil.ap.www.namecheap.com/,wrong,not-retained\n"
           "http://ap.www.namecheap.com/,wrong,not-retained\n")
    staged = preview(broker.store, csv)
    assert staged["rows"][0]["matches"][0]["id"] == "personal-namecheap"
    # Another host never matches the connector. It can only be added as itself.
    other, = staged["rows"][1]["matches"]
    assert other["new_website"] and other["id"].startswith("website-") and other["label"] == "evil.ap.www.namecheap.com"
    assert not staged["rows"][2]["matches"]
    apply(broker, staged["id"], [{"row": "0", "account": "personal-namecheap", "operations": ["status"]}], ["test"])
    spec = broker.store.config().accounts["personal-namecheap"]
    assert spec.login_post_urls == [NAMECHEAP_LOGIN]
    assert not spec.read_resources
    assert all("/profile/" not in url for url in spec.login_resources)


@pytest.mark.parametrize("alias", ["https://ap.www.namecheap.com/", "https://ap.www.namecheap.com/profile",
                                   "https://ap.www.namecheap.com?secret=x", "https://user:password@ap.www.namecheap.com",
                                   "http://ap.www.namecheap.com", "https://ap.www.namecheap.com#secret"])
def test_password_import_aliases_reject_non_origins(alias):
    from pydantic import ValidationError
    from account_access.models import Configuration
    spec = namecheap()
    spec.password_import_origins = [alias]
    with pytest.raises(ValidationError):
        Configuration(accounts={"namecheap": spec})


def test_empty_alias_preserves_legacy_grants_but_new_alias_invalidates_them(env, monkeypatch):
    from account_access.models import BrowserAccount
    _, broker, _ = env
    config = broker.store.config()
    original_dump = BrowserAccount.model_dump
    actual = config.fingerprint("demo-web")

    def legacy_dump(self, **kwargs):
        data = original_dump(self, **kwargs)
        data.pop("password_import_origins", None)
        return data

    with monkeypatch.context() as legacy:
        legacy.setattr(BrowserAccount, "model_dump", legacy_dump)
        assert config.fingerprint("demo-web") == actual
    config.accounts["demo-web"].password_import_origins = ["https://reviewed.example"]
    assert config.fingerprint("demo-web") != actual

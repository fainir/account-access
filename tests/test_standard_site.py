"""A website is authorized locally before import. An export cannot add one."""

import pytest
from playwright.sync_api import sync_playwright

from account_access import authenticator_import, catalog, password_import
from account_access.browser import Browser
from account_access.errors import AccessError
from account_access.models import Configuration
from account_access.standard_site import register, remove
from test_authenticator_import import uri
from account_access.storage import Store, load_key
from test_phone_recovery import owner


@pytest.fixture
def store(tmp_path):
    result = Store(tmp_path, load_key(tmp_path, tmp_path / "test.key", create=True))
    result.configure(Configuration(accounts={}))
    return result


SITE = {"website": "https://app.example.org", "method": "totp", "consent": True}
SMS = {**SITE, "method": "sms", "sender": "Example", "template": "Example sign-in: {code}"}


@pytest.mark.parametrize("website", [
    "https://localhost", "http://127.0.0.1:3210", "https://127.0.0.1", "https://2130706433",
    "https://app.local", "https://app.example.org:443", "https://app.example.org/",
    "https://app.example.org/authorize", "https://app.example.org?redirect=/", "https://app.example.org#fragment",
    "https://app.example.org@other.org", "https://example.org\n", "https://app.example.org.",
    "https://APP.example.org", "https://xn--label.example.org", "https://éxample.org",
    "https://www.harel-group.co.il", "https://www.fnx.co.il", "https://app.lemonsqueezy.com",
    "https://auth.lemonsqueezy.com", "https://betterloopai.com", "https://www.namecheap.com",
])
def test_unreviewed_origin_or_existing_connector_is_unchanged(store, website):
    if "namecheap" in website:  # A new owner adds it like any website. Only an earlier Mac has a connection for it.
        config = store.config()
        config.accounts["personal-namecheap"] = catalog.namecheap()
        store.configure(config)
    before = store.config()
    with pytest.raises(AccessError):
        register(store, {**SITE, "website": website})
    assert store.config() == before


@pytest.mark.parametrize("change", [
    {"sender": " Example"}, {"sender": ""}, {"template": "Example: {code}"},
    {"template": "Sign-in code 000000 {code}"}, {"template": "Sign-in: {code} {code}"},
    {"template": "Sign-in to approve payment {code}"}, {"template": "Reset login: {code}"},
    {"consent": 1}, {"consent": False}, {"agents": ["all"]}, {"operations": ["read"]},
    {"selector": "input"}, {"password": "unused"}, {"method": "totp"}, {"method": "unknown"},
])
def test_registration_cannot_import_logins_or_grant_authority(store, change):
    with pytest.raises(AccessError):
        register(store, {**SMS, **change})
    assert not store.config().accounts and not store.config().code_sources


def test_owner_registration_has_no_implicit_grant_or_site_visit(env):
    _, broker, _ = env
    original = broker.accounts("test")
    with owner(broker) as client:
        result = client.post("/owner/standard-site", json=SMS).json()
        state = client.get("/owner/state").json()
    account = result["account"]
    assert state["standard_site_available"]
    assert next(spec for spec in state["catalog"] if spec["id"] == account)["standard_site"]
    assert broker.accounts("test") == original
    assert broker.store.get("credential:" + account) is None
    assert broker.store.get("connection:" + account) is None
    spec = broker.store.config().accounts[account]
    source, = spec.login.sources()
    assert broker.store.get("phone-pair:" + source) is None
    assert password_import.matching_origin(spec, "https://app.example.org/login")
    assert not password_import.matching_origin(spec, "https://evil.app.example.org/login")
    assert not password_import.matching_origin(spec, "http://app.example.org/login")
    with pytest.raises(AccessError, match="standard_site_in_use"):
        register(broker.store, SITE)
    with pytest.raises(AccessError, match="standard_source_in_use"):
        register(broker.store, {**SMS, "website": "https://other.example.org"})
    broker.store.put("source:" + source, {"enabled": True})
    with owner(broker) as client:
        state = client.get("/owner/state").json()
    assert not next(item for item in state["code_sources"] if item["id"] == source)["enrolled"]


def test_configuration_cannot_expand_the_standard_profile(store):
    account = register(store, SITE)["account"]
    config = store.config()
    for field, value in [("javascript", True), ("ready_selector", "body"), ("read_resources", []),
                         ("login_post_urls", ["https://app.example.org/other"]),
                         ("password_import_origins", ["https://example.org"])]:
        data = config.model_dump()
        data["accounts"][account][field] = value
        with pytest.raises(ValueError):
            Configuration.model_validate(data)


def test_only_an_unused_profile_can_be_corrected(store):
    account = register(store, SITE)["account"]
    source, = store.config().accounts[account].login.sources()
    with pytest.raises(AccessError, match="unknown_authenticator_source"):
        authenticator_import.preview(store, source, uri())
    with pytest.raises(AccessError, match="unknown_authenticator_source"):
        authenticator_import.batch_preview(store, [uri()])
    request = {"account": account, "consent": True}
    with pytest.raises(AccessError):
        remove(store, {**request, "consent": False})
    assert remove(store, request) == {"status": "REMOVED"}
    assert not store.config().code_sources and not store.config().accounts
    assert register(store, SMS)["account"] == account
    store.put("credential:" + account, {"username": "fixture"})
    with pytest.raises(AccessError, match="standard_site_in_use"):
        remove(store, request)
    assert store.get("credential:" + account) == {"username": "fixture"}
    assert store.config().accounts[account].login.factor("sms")


def test_standard_forms_and_status_fail_closed_on_ambiguous_pages(store):
    account = register(store, SITE)["account"]
    spec = store.config().accounts[account]
    browser = Browser(store, None)
    form = ('<form method="post" action="/login"><input type="email" name="email" autocomplete="username">'
            '<input type="password" name="password" autocomplete="current-password">'
            '<button type="submit">Sign in</button></form>')
    marker = ('<nav><a href="/account">Account</a><form method="post" action="/logout">'
              '<button type="submit">Log out</button></form></nav>')
    with sync_playwright() as pw:
        chromium = pw.chromium.launch(headless=True, chromium_sandbox=True)
        try:
            page = chromium.new_page(java_script_enabled=False)
            page.route("**/*", lambda route: route.fulfill(content_type="text/html", body=form))
            page.goto(spec.login_url)
            browser.check_form(page, spec.login.password_selector, spec)
            for mutation in [form + form, form.replace("post", "get"), form.replace("current-", "new-"),
                             form.replace("<button", "<button formaction='/logout'"),
                             form.replace("<button", "<button formmethod='get'"),
                             "<base href='https://elsewhere.example.org'>" + form]:
                page.set_content(mutation)
                with pytest.raises(AccessError, match="login_form_destination_changed"):
                    browser.check_form(page, spec.login.password_selector, spec)
            page.set_content(marker)
            assert not browser.ready(page, spec)
            page.goto(spec.operations["session"].url)
            with pytest.raises(AccessError):
                browser.check_form(page, spec.login.password_selector, spec)
            for content in [marker + form, marker + marker, marker.replace("/logout", "/login")]:
                page.set_content(content)
                assert not browser.ready(page, spec)
            page.set_content(marker)
            assert browser.ready(page, spec)
        finally:
            chromium.close()

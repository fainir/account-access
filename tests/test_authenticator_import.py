import base64
import json
import time
import threading
from urllib.parse import quote

import pytest
import httpx2 as httpx
from fastapi.testclient import TestClient

from account_access import authenticator_import as transfer
from account_access.errors import AccessError
from account_access.owner import make_owner_server
from account_access.service import create_app


def varint(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    return bytes(result + bytes([value]))


def field(number, value):
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    return varint((number << 3) | 2) + varint(len(value)) + value


def uri(parameters=None, batch_size=1, batch_index=None, batch_id=None):
    if parameters is None:
        parameters = [field(1, b"Hello!\xde\xad\xbe\xef") + field(2, b"owner@example.test")
                      + field(3, b"Example") + field(4, 1) + field(5, 1) + field(6, 2)]
    payload = b"".join(field(1, item) for item in parameters) + field(2, 1) + field(3, batch_size)
    if batch_index is not None:
        payload += field(4, batch_index)
    if batch_id is not None:
        payload += field(5, batch_id)
    return "otpauth-migration://offline?data=" + quote(base64.b64encode(payload).decode(), safe="")


def batch_fixture(broker):
    from account_access.catalog import LEMON_SOURCE, LEMON_ACCOUNT, add
    add(broker.store, LEMON_ACCOUNT)
    first = field(1, b"Hello!\xde\xad\xbe\xef") + field(2, b"owner@example.test") + field(4, 1) + field(5, 1) + field(6, 2)
    second = field(1, b"separate-second-key") + field(2, b"other@example.test") + field(4, 1) + field(5, 1) + field(6, 2)
    review = transfer.batch_preview(broker.store, [uri([first, second])])
    return review, [{"source": "demo-totp", "index": 0}, {"source": LEMON_SOURCE, "index": 1}]


def test_one_transfer_enrolls_selected_sources_without_adding_credentials_or_grants(env):
    provider, broker, _ = env
    review, selections = batch_fixture(broker)
    with broker.store.db() as db:
        grants = [tuple(row) for row in db.execute("SELECT * FROM grants")]
    assert {item["id"] for item in review["sources"]} >= {item["source"] for item in selections}
    assert "seed" not in json.dumps(review) and "JBSWY3DPEHPK3PXP" not in json.dumps(review)
    assert transfer.batch_apply(broker.store, review["id"], selections)["status"] == "ENROLLED"
    assert broker.store.get("source:demo-totp")["seed"] == "JBSWY3DPEHPK3PXP"
    assert broker.store.get("source:personal-lemonsqueezy-totp") is not None
    assert broker.store.get("credential:personal-lemonsqueezy") is None
    with broker.store.db() as db:
        assert [tuple(row) for row in db.execute("SELECT * FROM grants")] == grants
    # The original supported fixture can then sign in without owner code entry.
    result = broker.run("test", "demo-mfa", "summary")
    assert result["status"] == "COMPLETED", result
    assert provider.totp_count == 1
    with pytest.raises(AccessError, match="authenticator_preview_expired"):
        transfer.batch_apply(broker.store, review["id"], selections)


@pytest.mark.parametrize("change", ["generation", "configuration", "account", "expiry"])
def test_stale_batch_changes_no_selected_source(env, change):
    from account_access.factors import revoke
    _, broker, _ = env
    review, selections = batch_fixture(broker)
    if change == "generation":
        revoke(broker.store, selections[1]["source"])
    elif change in {"configuration", "account"}:
        config = broker.store.config()
        if change == "configuration":
            config.code_sources[selections[1]["source"]].sender = "changed"
        else:
            config.accounts["personal-lemonsqueezy"].operations["status"].description = "Changed read"
        broker.store.configure(config)
    else:
        staged = broker.store.get("authenticator-import:" + review["id"])
        staged["expires"] = time.time() - 1
        broker.store.put("authenticator-import:" + review["id"], staged)
    before = {item["source"]: broker.store.get("source:" + item["source"]) for item in selections}
    with pytest.raises(AccessError, match="authenticator_(selection_changed|preview_expired)"):
        transfer.batch_apply(broker.store, review["id"], selections)
    assert {key: broker.store.get("source:" + key) for key in before} == before


@pytest.mark.parametrize("selections", [[], [{"source": "demo-totp", "index": True}],
    [{"source": "unknown", "index": 0}], [{"source": "demo-totp", "index": -1}],
    [{"source": "demo-totp", "index": 100}],
    [{"source": "demo-totp", "index": 0}, {"source": "demo-totp", "index": 1}],
    [{"source": "demo-totp", "index": 0}, {"source": "personal-lemonsqueezy-totp", "index": 0}],
    [{"source": "demo-totp", "index": 0, "grant": True}]])
def test_invalid_batch_selection_is_atomic(env, selections):
    _, broker, _ = env
    review, valid = batch_fixture(broker)
    before = {item["source"]: broker.store.get("source:" + item["source"]) for item in valid}
    with pytest.raises(AccessError, match="invalid_authenticator_selection"):
        transfer.batch_apply(broker.store, review["id"], selections)
    assert {key: broker.store.get("source:" + key) for key in before} == before


def test_batch_commit_failure_rolls_back_every_source_and_preview(env, monkeypatch):
    _, broker, _ = env
    review, selections = batch_fixture(broker)
    before = {item["source"]: broker.store.get("source:" + item["source"]) for item in selections}
    original = broker.store.put

    def fail(key, value, db=None):
        if key == "authenticator-import:" + review["id"] and value is None:
            raise OSError("controlled batch interruption")
        return original(key, value, db=db)

    monkeypatch.setattr(broker.store, "put", fail)
    with pytest.raises(OSError, match="controlled batch interruption"):
        transfer.batch_apply(broker.store, review["id"], selections)
    assert {key: broker.store.get("source:" + key) for key in before} == before
    assert broker.store.get("authenticator-import:" + review["id"]) is not None
    monkeypatch.setattr(broker.store, "put", original)
    transfer.batch_apply(broker.store, review["id"], selections)


def test_batch_and_single_reviews_cannot_be_used_interchangeably_or_after_cancel(env):
    _, broker, _ = env
    review, selections = batch_fixture(broker)
    with pytest.raises(AccessError, match="invalid_authenticator_selection"):
        transfer.apply(broker.store, review["id"], 0)
    single = transfer.preview(broker.store, "demo-totp", uri())
    with pytest.raises(AccessError, match="invalid_authenticator_selection"):
        transfer.batch_apply(broker.store, single["id"], selections)
    transfer.discard(broker.store, review["id"])
    with pytest.raises(AccessError, match="authenticator_preview_expired"):
        transfer.batch_apply(broker.store, review["id"], selections)


def test_unselected_source_changes_do_not_expand_or_invalidate_selected_import(env):
    from account_access.factors import enroll
    _, broker, _ = env
    review, selections = batch_fixture(broker)
    other = selections[1]["source"]
    enroll(broker.store, other, {"seed": "JBSWY3DPEHPK3PXP"})
    before = broker.store.get("source:" + other)
    generation = broker.store.get("source-generation:" + other)
    result = transfer.batch_apply(broker.store, review["id"], selections[:1])
    assert result["sources"] == ["demo-totp"]
    assert broker.store.get("source:" + other) == before
    assert broker.store.get("source-generation:" + other) == generation


def test_batch_endpoints_require_owner_origin_and_do_not_accept_agent_credentials(env):
    _, broker, client_token = env
    server, token = make_owner_server(broker, guided=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with httpx.Client(base_url=base, trust_env=False) as client:
            owner = {"Authorization": "Bearer " + token, "Origin": base}
            for headers in [{}, {"Authorization": "Bearer " + client_token, "Origin": base},
                            {"Authorization": "Bearer " + token, "Origin": "https://attacker.example"}]:
                assert client.post("/owner/authenticator/batch-preview", json={"uris": [uri()]}, headers=headers).status_code == 403
                assert client.post("/owner/authenticator/batch-apply", json={}, headers=headers).status_code == 403
            response = client.post("/owner/authenticator/batch-preview", json={"uris": [uri()]}, headers=owner)
            assert response.status_code == 200
            assert "seed" not in response.text and "JBSWY3DPEHPK3PXP" not in response.text
            ident = response.json()["id"]
            assert client.post("/owner/authenticator/batch-apply", json={"id": ident, "selections": [
                {"source": "demo-totp", "index": True}]}, headers=owner).status_code == 403
            response = client.post("/owner/authenticator/batch-apply", json={"id": ident, "selections": [
                {"source": "demo-totp", "index": 0}]}, headers=owner)
            assert response.status_code == 200 and response.json()["sources"] == ["demo-totp"]
            assert client.post("/owner/authenticator/batch-preview", json={"uris": [uri()], "grant": True}, headers=owner).status_code == 400
        with TestClient(create_app(broker, worker=False)) as agent:
            for route in ["batch-preview", "batch-apply"]:
                assert agent.post("/owner/authenticator/" + route, json={},
                                  headers={"Authorization": "Bearer " + client_token}).status_code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_owner_selects_one_key_then_real_browser_sign_in(env):
    provider, broker, _ = env
    broker.store.put("source:demo-totp", None)
    first = field(1, b"Hello!\xde\xad\xbe\xef") + field(2, b"owner@example.test") + field(4, 1) + field(5, 1) + field(6, 2)
    second = field(1, b"separate-second-key") + field(2, b"other@example.test") + field(4, 1) + field(5, 1) + field(6, 2)
    preview = transfer.preview(broker.store, "demo-totp", uri([first, second]))
    assert len(preview["accounts"]) == 2
    assert "seed" not in json.dumps(preview) and "JBSWY3DPEHPK3PXP" not in json.dumps(preview)
    assert broker.store.get("source:demo-totp") is None
    assert transfer.apply(broker.store, preview["id"], 0)["status"] == "ENROLLED"
    assert broker.store.get("authenticator-import:" + preview["id"]) is None
    result = broker.run("test", "demo-mfa", "summary")
    assert result["status"] == "COMPLETED"
    assert provider.totp_count == 1
    assert provider.last_login_code not in json.dumps(result)
    with pytest.raises(AccessError, match="authenticator_preview_expired"):
        transfer.apply(broker.store, preview["id"], 1)


def test_import_binds_review_to_unchanged_source_and_account(env):
    _, broker, _ = env
    preview = transfer.preview(broker.store, "demo-totp", uri())
    before = broker.store.get("source:demo-totp")
    config = broker.store.config()
    config.accounts["demo-mfa"].operations["summary"].description = "Changed permission"
    broker.store.configure(config)
    with pytest.raises(AccessError, match="authenticator_selection_changed"):
        transfer.apply(broker.store, preview["id"], 0)
    assert broker.store.get("source:demo-totp") == before


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("change", ["replace", "forget", "forget_and_restore"])
def test_changed_saved_login_invalidates_authenticator_review(env, batch, change):
    from account_access.account_data import forget_login
    _, broker, _ = env
    store = broker.store
    if batch:
        review, selections = batch_fixture(broker)
    else:
        review = transfer.preview(store, "demo-totp", uri())
    saved = store.get("credential:demo-mfa")
    if change == "replace":
        store.put("credential:demo-mfa", {**saved, "username": "other@example.test"})
    else:
        forget_login(store, "demo-mfa")
        if change == "forget_and_restore":
            store.put("credential:demo-mfa", saved)
    with pytest.raises(AccessError, match="authenticator_selection_changed"):
        if batch:
            transfer.batch_apply(store, review["id"], selections)
        else:
            transfer.apply(store, review["id"], 0)
    assert store.get("source-generation:demo-totp") is None
    if batch:
        assert store.get("source:" + selections[1]["source"]) is None


def test_batch_login_revisions_apply_only_to_selected_sources(env):
    from account_access.account_data import forget_login
    _, broker, _ = env
    review, selections = batch_fixture(broker)
    forget_login(broker.store, "demo-mfa")
    result = transfer.batch_apply(broker.store, review["id"], selections[1:])
    assert result["sources"] == [selections[1]["source"]]
    assert broker.store.get("source-generation:demo-totp") is None


def test_cancel_expiry_and_staging_limit(env):
    _, broker, _ = env
    preview = transfer.preview(broker.store, "demo-totp", uri())
    transfer.discard(broker.store, preview["id"])
    for _ in range(8):
        last = transfer.preview(broker.store, "demo-totp", uri())
    with pytest.raises(AccessError, match="too_many_import_previews"):
        transfer.preview(broker.store, "demo-totp", uri())
    staged = broker.store.get("authenticator-import:" + last["id"])
    staged["expires"] = time.time() - 1
    broker.store.put("authenticator-import:" + last["id"], staged)
    with pytest.raises(AccessError, match="authenticator_preview_expired"):
        transfer.apply(broker.store, last["id"], 0)
    assert transfer.preview(broker.store, "demo-totp", uri())["status"] == "PREVIEW"


def test_complete_multiframe_export_is_ordered_and_imports_only_selected_key(env):
    provider, broker, _ = env
    broker.store.put("source:demo-totp", None)
    other = field(1, b"separate-second-key") + field(2, b"other@example.test") + field(4, 1) + field(5, 1) + field(6, 2)
    first = uri(batch_size=2, batch_index=0, batch_id=42)
    second = uri([other], batch_size=2, batch_index=1, batch_id=42)
    preview = transfer.preview(broker.store, "demo-totp", [second, first])
    assert [entry["index"] for entry in preview["accounts"]] == [0, 1]
    assert "owner@example.test" in preview["accounts"][0]["label"]
    assert "other@example.test" in preview["accounts"][1]["label"]
    assert "JBSWY3DPEHPK3PXP" not in json.dumps(preview)
    assert broker.store.get("source:demo-totp") is None
    transfer.apply(broker.store, preview["id"], 0)
    assert broker.store.get("authenticator-import:" + preview["id"]) is None
    result = broker.run("test", "demo-mfa", "summary")
    assert result["status"] == "COMPLETED" and provider.totp_count == 1
    assert provider.last_login_code not in json.dumps(result)


@pytest.mark.parametrize("parts,reason", [
    ([uri(batch_size=2, batch_index=0, batch_id=42)], "authenticator_export_incomplete"),
    ([uri(batch_size=2, batch_index=0, batch_id=42)] * 2, "authenticator_export_mismatch"),
    ([uri(batch_size=2, batch_index=0, batch_id=42), uri(batch_size=2, batch_index=1, batch_id=43)], "authenticator_export_mismatch"),
    ([uri(batch_size=2, batch_index=0, batch_id=42), uri(batch_size=3, batch_index=1, batch_id=42)], "authenticator_export_mismatch"),
    ([uri(), uri()], "authenticator_export_incomplete"),
    ([uri(batch_size=2, batch_index=2, batch_id=42)], "invalid_authenticator_export"),
    ([uri(batch_size=2, batch_index=0)], "invalid_authenticator_export"),
    ([uri(batch_size=17, batch_index=0, batch_id=42)], "invalid_authenticator_export"),
    ([], "invalid_authenticator_export"),
    ([uri()] * 17, "invalid_authenticator_export"),
    ([None], "invalid_authenticator_export"),
    (["\ud800"], "invalid_authenticator_export"),
    (["otpauth-migration://offline?data=" + "A" * 31000] * 2, "invalid_authenticator_export"),
])
def test_incomplete_mixed_duplicate_or_unbounded_exports_never_stage_keys(env, parts, reason):
    _, broker, _ = env
    before = broker.store.get("source:demo-totp")
    with pytest.raises(AccessError, match=reason):
        transfer.preview(broker.store, "demo-totp", parts)
    assert broker.store.get("source:demo-totp") == before
    with broker.store.db() as db:
        assert db.execute("SELECT count(*) FROM records WHERE id LIKE 'authenticator-import:%'").fetchone()[0] == 0


def test_export_total_accounts_are_bounded():
    parameter = field(1, b"Hello!\xde\xad\xbe\xef") + field(4, 1) + field(5, 1) + field(6, 2)
    parts = [uri([parameter] * 51, batch_size=2, batch_index=index, batch_id=42) for index in range(2)]
    with pytest.raises(AccessError, match="invalid_authenticator_export"):
        transfer.parse_many(parts)


@pytest.mark.parametrize("change", ["revoke", "reenroll"])
def test_owner_source_change_invalidates_an_old_authenticator_preview(env, change):
    from account_access.factors import enroll, revoke
    _, broker, _ = env
    preview = transfer.preview(broker.store, "demo-totp", uri())
    if change == "revoke":
        revoke(broker.store, "demo-totp")
    else:
        enroll(broker.store, "demo-totp", {"seed": "JBSWY3DPEHPK3PXP"})
    current = broker.store.get("source:demo-totp")
    with pytest.raises(AccessError, match="authenticator_selection_changed"):
        transfer.apply(broker.store, preview["id"], 0)
    assert broker.store.get("source:demo-totp") == current


def test_selection_and_preview_consumption_commit_atomically(env, monkeypatch):
    _, broker, _ = env
    preview = transfer.preview(broker.store, "demo-totp", uri())
    before = broker.store.get("source:demo-totp")
    original = broker.store.put

    def fail(key, value, db=None):
        if key == "authenticator-import:" + preview["id"] and value is None:
            raise OSError("controlled transaction interruption")
        return original(key, value, db=db)

    monkeypatch.setattr(broker.store, "put", fail)
    with pytest.raises(OSError, match="controlled transaction interruption"):
        transfer.apply(broker.store, preview["id"], 0)
    assert broker.store.get("source:demo-totp") == before
    assert broker.store.get("authenticator-import:" + preview["id"]) is not None
    monkeypatch.setattr(broker.store, "put", original)
    assert transfer.apply(broker.store, preview["id"], 0)["status"] == "ENROLLED"


def test_transfer_endpoints_require_owner_origin_and_never_return_keys(env):
    _, broker, client_token = env
    server, token = make_owner_server(broker, guided=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    before = broker.store.get("source:demo-totp")
    try:
        with httpx.Client(base_url=base, trust_env=False) as client:
            payload = {"source": "demo-totp", "uri": uri()}
            owner = {"Authorization": "Bearer " + token, "Origin": base}
            for headers in [{}, {"Authorization": "Bearer " + client_token, "Origin": base},
                            {"Authorization": "Bearer " + token, "Origin": "https://attacker.example"}]:
                assert client.post("/owner/authenticator/preview", json=payload, headers=headers).status_code == 403
            response = client.post("/owner/authenticator/preview", json=payload, headers=owner)
            assert response.status_code == 200
            assert "JBSWY3DPEHPK3PXP" not in response.text and "seed" not in response.text
            ident = response.json()["id"]
            assert client.post("/owner/authenticator/apply", json={"id": ident, "index": True}, headers=owner).status_code == 403
            assert broker.store.get("source:demo-totp") == before
            assert client.post("/owner/authenticator/discard", json={"id": ident}, headers=owner).status_code == 200
            parts = [uri(batch_size=2, batch_index=i, batch_id=42) for i in range(2)]
            response = client.post("/owner/authenticator/preview", json={"source": "demo-totp", "uris": parts}, headers=owner)
            assert response.status_code == 200 and len(response.json()["accounts"]) == 2
            assert "JBSWY3DPEHPK3PXP" not in response.text
        with TestClient(create_app(broker, worker=False)) as agent:
            assert agent.post("/owner/authenticator/preview", json=payload,
                              headers={"Authorization": "Bearer " + client_token}).status_code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("value", ["", "otpauth-migration://online?data=AA==", uri(batch_size=2),
                                   "otpauth-migration://offline?data=////", uri([b"\x00"]),
                                   uri([field(1, b"too short")]),
                                   uri([field(1, b"1234567890") + field(4, 1) + field(5, 1) + field(6, 1)]),
                                   uri([field(1, b"1234567890") + field(4, 1) * 2 + field(5, 1) + field(6, 2)]),
                                   "otpauth-migration://offline?data=" + "A" * 40000])
def test_malformed_unsupported_and_partial_exports_do_not_guess(value):
    with pytest.raises(AccessError):
        transfer.parse(value)


def key(secret, name, issuer="", *, algorithm=1, extra=b""):
    return (field(1, secret) + field(2, name.encode()) + (field(3, issuer.encode()) if issuer else b"")
            + field(4, algorithm) + field(5, 1) + field(6, 2) + extra)


KEYS = [key(b"fictional-key-0001", "GitHub:owner-name", "GitHub"),
        key(b"fictional-key-0002", "work@example.test", "Google"),
        key(b"fictional-key-0003", "Unknown Service:owner"),
        key(b"fictional-key-0004", "owner@example.test", "shop.fictional-store.com")]


@pytest.fixture
def websites(tmp_path):
    """Imported websites, as one password export leaves them: a saved login, a permission and no code source."""
    from account_access import website
    from account_access.models import Configuration
    from account_access.storage import Store, load_key
    store = Store(tmp_path, load_key(tmp_path, tmp_path / "test.key", create=True))
    store.configure(Configuration(accounts={}))
    store.new_client("test")
    accounts = {}
    for host, username in {"github.com": "owner@example.test", "accounts.google.com": "work@example.test",
                           "admin.google.com": "home@example.test", "shop.fictional-store.com": "owner@example.test",
                           "without-login.com": None}.items():
        account = accounts[host] = website.register(store, {"login_url": f"https://{host}/login", "consent": True})["account"]
        if username:
            store.put("credential:" + account, {"username": username, "password": "fictional-password"})
        with store.db() as db:
            db.execute("INSERT INTO grants VALUES ('test',?,'session',?,NULL)", (account, store.config().fingerprint(account)))
    return store, accounts


def permitted(store, account):
    with store.db() as db:
        return [row["fingerprint"] for row in db.execute("SELECT fingerprint FROM grants WHERE account=?", (account,))] \
            == [store.config().fingerprint(account)]


def test_one_transfer_connects_every_imported_website_it_names(websites):
    store, accounts = websites
    before = store.config()
    review = transfer.batch_preview(store, [uri(KEYS)])
    assert store.config() == before and "fictional-password" not in json.dumps(review)
    assert {source["id"] for source in review["sources"]} == {
        account + "-totp" for host, account in accounts.items() if host != "without-login.com"}
    named = {"github.com": 0, "accounts.google.com": 1, "shop.fictional-store.com": 3}
    assert {item["index"]: item["suggested"] for item in review["accounts"] if "suggested" in item} == {
        index: accounts[host] + "-totp" for host, index in named.items()}
    # GitHub accepted the password and asked for a code. The owner's own check then stopped before typing.
    github, google = accounts["github.com"], accounts["accounts.google.com"]
    store.challenge(github, "method", "website_code_method_unknown")
    store.challenge(github, "unknown", "website_sign_in_unconfirmed")
    store.challenge(google, "unknown", "website_sign_in_unconfirmed")
    result = transfer.batch_apply(store, review["id"], [
        {"source": item["suggested"], "index": item["index"]} for item in review["accounts"] if "suggested" in item])
    assert set(result["sources"]) == {accounts[host] + "-totp" for host in named}
    for host, account in accounts.items():
        assert permitted(store, account)
        assert set(store.config().accounts[account].login.factors) == ({"totp"} if host in named else set())
    assert store.get("source:" + github + "-totp") == {"seed": base64.b32encode(b"fictional-key-0001").decode().rstrip("=")}
    assert not store.pending(github)
    assert [stop["reason"] for stop in store.pending(google)] == ["website_sign_in_unconfirmed"]  # Nothing explains this one.
    again = transfer.batch_preview(store, [uri(KEYS)])
    assert {source["id"] for source in again["sources"]} == {source["id"] for source in review["sources"]}


@pytest.mark.parametrize("change", ["login", "removed", "address", "connected", "expired"])
def test_a_website_that_changed_during_the_review_gets_no_key(websites, change):
    from account_access import website
    store, accounts = websites
    github, shop = accounts["github.com"], accounts["shop.fictional-store.com"]
    review = transfer.batch_preview(store, [uri(KEYS)])
    config = store.config()
    if change == "login":
        store.put("credential:" + github, {"username": "owner@example.test", "password": "another-password"})
    elif change == "removed":
        del config.accounts[github]
        store.configure(config)
    elif change == "address":
        _, config.accounts[github] = website.profile("https://github.com/login", (), ["https://github.io"])
        store.configure(config)
    elif change == "connected":
        website.connect_method(store, {"account": github, "method": "totp", "consent": True})
    else:
        staged = store.get("authenticator-import:" + review["id"])
        store.put("authenticator-import:" + review["id"], {**staged, "expires": time.time() - 1})
    before = store.config()
    with pytest.raises(AccessError, match="authenticator_(selection_changed|preview_expired)"):
        transfer.batch_apply(store, review["id"], [{"source": github + "-totp", "index": 0}, {"source": shop + "-totp", "index": 3}])
    assert store.config() == before and not store.get("source:" + shop + "-totp") and not store.get("source:" + github + "-totp")


def test_a_failed_save_connects_no_website(websites, monkeypatch):
    from account_access import website
    store, accounts = websites
    review = transfer.batch_preview(store, [uri(KEYS)])
    before = store.config()
    selections = [{"source": item["suggested"], "index": item["index"]} for item in review["accounts"] if "suggested" in item]
    publish, calls = website._publish, []

    def fail(*args):
        calls.append(args)
        if len(calls) == 2:
            raise OSError("controlled interruption")
        publish(*args)

    with monkeypatch.context() as patch:
        patch.setattr(website, "_publish", fail)
        with pytest.raises(OSError, match="controlled interruption"):
            transfer.batch_apply(store, review["id"], selections)
    assert store.config() == before and all(permitted(store, account) for account in accounts.values())
    assert not any(store.get("source:" + item["source"]) for item in selections)
    assert transfer.batch_apply(store, review["id"], selections)["status"] == "ENROLLED"


@pytest.mark.parametrize("names,expected", [
    ([("GitHub:owner", "")], {0: "hub"}),                       # The issuer can be part of the name only.
    ([("owner", "github.com")], {0: "hub"}),
    ([("owner", "Git Hub")], {0: "hub"}),
    ([("owner", "GitHub Enterprise")], {}),                      # Close is not the same.
    ([("owner@example.test", "")], {}),                          # A name alone says nothing about the website.
    ([("nobody", "Google")], {}),                                # Two websites and neither has this username.
    ([("Google:WORK@example.test", "Google")], {0: "work"}),
    ([("a", "GitHub"), ("b", "GitHub")], {}),                    # Two keys for one website.
    ([("a", "GitHub"), ("me@example.test", "GitHub")], {1: "hub"}),
    ([("owner", "co.uk")], {}),
])
def test_a_suggestion_needs_one_clear_answer(names, expected):
    targets = {"hub": (transfer._names("https://github.com/login"), "me@example.test"),
               "work": (transfer._names("https://accounts.google.com/"), "work@example.test"),
               "home": (transfer._names("https://mail.google.com/"), "home@example.test"),
               "shop": (transfer._names("https://www.fictional.co.uk/"), "owner")}
    items = [{"name": name, "issuer": issuer, "seed": f"SEED{index}"} for index, (name, issuer) in enumerate(names)]
    assert transfer._suggest(items, targets, {}) == expected
    # A website that already has a key keeps it, unless the export holds that same key.
    assert "hub" not in transfer._suggest(items, targets, {"hub": "OTHER"}).values()
    assert transfer._suggest(items, targets, {"hub": "SEED0"})[0] == "hub"
    # Connecting one website never turns its key into a suggestion for a similar one.
    connected = transfer._suggest(items, targets, {"work": "OTHER"})
    assert connected == {index: target for index, target in expected.items() if target != "work"}
    assert transfer._suggest(items * 2, targets, {"home": "SEED0"}).get(len(items)) is None  # The same key twice.


def test_a_second_export_never_preselects_another_key_over_a_working_one(websites):
    store, accounts = websites
    hub = accounts["github.com"] + "-totp"
    review = transfer.batch_preview(store, [uri(KEYS[:1])])
    assert not any(source["connected"] for source in review["sources"])
    transfer.batch_apply(store, review["id"], [{"source": hub, "index": 0}])
    saved = store.get("source:" + hub)
    # The same key again is recognised by the key itself, whatever its label says now.
    again = [key(b"fictional-key-0001", "renamed"), key(b"fictional-key-0009", "other-person", "GitHub")]
    review = transfer.batch_preview(store, [uri(again)])
    assert [source["id"] for source in review["sources"] if source["connected"]] == [hub]
    assert [item.get("suggested") for item in review["accounts"]] == [hub, None]
    assert saved["seed"] not in json.dumps(review) and store.get("source:" + hub) == saved
    # Its owner can still choose to replace it.
    transfer.batch_apply(store, review["id"], [{"source": hub, "index": 1}])
    assert store.get("source:" + hub)["seed"] != saved["seed"]


def test_a_busy_website_saves_nothing_and_the_same_review_works_afterwards(websites, monkeypatch):
    store, accounts = websites
    hub, google = accounts["github.com"], accounts["accounts.google.com"]
    review = transfer.batch_preview(store, [uri(KEYS)])
    chosen = [{"source": hub + "-totp", "index": 0}, {"source": google + "-totp", "index": 1}]
    before, wait = store.config(), store.lock
    signing_in = [google]

    def lock(name, *args, **kwargs):
        if name.removeprefix("account:") in signing_in:
            raise AccessError("RETRYABLE", "account_busy")
        return wait(name, *args, **kwargs)

    monkeypatch.setattr(store, "lock", lock)
    with pytest.raises(AccessError, match="account_busy"):
        transfer.batch_apply(store, review["id"], chosen)
    assert store.config() == before and not store.get("source:" + hub + "-totp")
    signing_in.clear()
    assert len(transfer.batch_apply(store, review["id"], chosen)["sources"]) == 2


@pytest.mark.parametrize("secret", [b"a", b"short", b"x" * 129])  # The first one reads as the letters ME.
def test_a_key_of_an_unusual_length_does_not_block_the_others(websites, secret):
    store, _ = websites
    review = transfer.batch_preview(store, [uri([key(secret, "MEMBER", "Bank"), KEYS[0]])])
    assert review["unsupported"] == ["Bank · MEMBER"] and [item["index"] for item in review["accounts"]] == [0]
    assert "suggested" in review["accounts"][0]


def test_one_unusual_key_does_not_block_the_others_and_later_fields_are_skipped(websites):
    store, _ = websites
    later = field(9, b"later") + field(70, 5) + varint(11 << 3 | 1) + bytes(8) + varint(12 << 3 | 5) + bytes(4)
    review = transfer.batch_preview(store, [uri([key(b"fictional-key-0009", "Bank:owner", "Bank", algorithm=2),
                                                 key(b"fictional-key-0001", "owner", "GitHub", extra=later)])])
    assert review["unsupported"] == ["Bank · Bank:owner"]
    assert [(item["index"], item["label"]) for item in review["accounts"]] == [(0, "GitHub · owner")]
    assert "suggested" in review["accounts"][0]


def test_hundreds_of_websites_are_offered_and_connected_quickly(websites):
    from account_access import website
    store, _ = websites
    config = store.config()
    with store.db() as db:
        for number in range(480):
            handle, config.accounts[handle] = website.profile(f"https://service-{number}.com/login")
            store.put("credential:" + handle, {"username": "owner@example.test", "password": "fictional"}, db=db)
    store.configure(config)
    keys = [key(b"fictional-key-%04d" % number, "owner", f"service-{number}") for number in range(100)]
    started = time.monotonic()
    review = transfer.batch_preview(store, [uri(keys)])
    previewed = time.monotonic()
    chosen = [{"source": item["suggested"], "index": item["index"]} for item in review["accounts"]]
    assert len(chosen) == 100 and len(review["sources"]) == 484
    assert len(transfer.batch_apply(store, review["id"], chosen)["sources"]) == 100
    assert previewed - started < 5 and time.monotonic() - previewed < 10, (previewed - started, time.monotonic() - previewed)

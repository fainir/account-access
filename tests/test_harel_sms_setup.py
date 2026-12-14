"""Native SMS enrollment with a fictional Harel transport and real relay validation."""

from contextlib import contextmanager
import json
import threading
import time

import httpx2 as httpx
import pytest

from account_access import harel_login, harel_protocol, harel_setup, harel_sms_setup
from account_access.errors import AccessError
from account_access.factors import replace_source, source_mutation
from account_access.harel_login import ACCOUNT, SMS_ACCOUNT, SOURCES
from account_access.phone import deliver
from test_harel_protocol import CODE, IDENTITY, PHONE, Provider, response, USER
from test_harel_setup import attempt_id, setup  # noqa: F401


SOURCE = SOURCES["sms"]


def wait(manager, ident, states):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = manager.check(ident)
        if result["status"] in states:
            return result
        time.sleep(0.05)
    pytest.fail("Controlled SMS setup did not reach its expected state: " + str(manager.check(ident)))


@pytest.fixture
def sms(setup, monkeypatch, request):  # noqa: F811
    email, broker, _, _, email_data = setup
    if getattr(request, "param", False):
        email.start(email_data)
        assert wait(email, email_data["id"], {"WAITING_CODE", "NEEDS_USER"})["status"] == "WAITING_CODE"
        email.code(email_data["id"], CODE)
        first = wait(email, email_data["id"], {"REVIEW", "NEEDS_USER"})
        assert first["status"] == "REVIEW"
        broker.store.put("login-attempt:" + ACCOUNT, 0)
        email.approve(email_data["id"], first["candidate"])
        assert wait(email, email_data["id"], {"COMPLETED", "NEEDS_USER"})["status"] == "COMPLETED"
    else:
        # Rejection/revocation cases start from a controlled, already qualified
        # email fixture. The integration case below runs the full email setup.
        config = broker.store.config()
        config.accounts[ACCOUNT] = harel_login.configuration("email")
        profile = harel_sms_setup._profile(broker.store, email_data["mailbox"])
        config.code_sources[SOURCES["email"]] = harel_setup._source(profile, {
            "sender": "login@example.test", "recipient": profile["username"],
            "subject": "Harel sign-in", "template": "Harel sign-in: {code}"})
        harel_sms_setup._write_config(broker.store, config)
        with broker.store.db() as db:
            replace_source(broker.store, SOURCES["email"], {
                "enabled": True, "mailbox": email_data["mailbox"]}, db=db)
            broker.store.put("credential:" + ACCOUNT, {"identity": IDENTITY, "phone": PHONE}, db=db)
            broker.store.put("connection:" + ACCOUNT, {"state": {"cookies": []}, "generation": "fixture",
                            "fingerprint": config.fingerprint(ACCOUNT)}, db=db)
            db.execute("INSERT INTO grants VALUES (?,?,?,?,?)", (
                "generic", ACCOUNT, "status", config.fingerprint(ACCOUNT), None))
    before = {key: broker.store.get(key) for key in (
        "credential:" + ACCOUNT, "connection:" + ACCOUNT, "source:" + SOURCES["email"],
        "source-generation:" + SOURCES["email"])}
    fingerprint = broker.store.config().fingerprint(ACCOUNT)
    provider = Provider()
    received = []
    manager = harel_sms_setup.HarelSmsSetup(broker)
    data = {"id": attempt_id(), "sender": "Harel Fixture", "template": "Harel sign-in: {code}", "consent": True}

    def transport(request):
        if str(request.url) == harel_protocol.ENTRY and "HarelVerified=fixture" not in request.headers.get("Cookie", ""):
            provider.authenticated = False
        result = provider(request)
        if request.url.path.endswith("SCValidateOTP"):
            result.headers["Set-Cookie"] = "HarelVerified=fixture; Secure; HttpOnly; Path=/"
        if request.url.path.endswith("StartProcess") and result.status_code == 200:
            message = {"id": "fixture-" + str(len(received)), "sender": data["sender"], "recipient": "owner",
                       "body": "Harel sign-in: " + CODE, "received_at": time.time()}
            assert deliver(broker.store, SOURCE, message, pair_token="fixture-token") == {"status": "RECEIVED"}
            received.append(message)
        return result

    monkeypatch.setattr(harel_login, "HarelLogin", lambda channel, state=None: harel_protocol.HarelLogin(
        channel, state=state, transport=httpx.MockTransport(transport)))
    try:
        yield manager, broker, provider, data, received
    finally:
        manager.close()
        assert {key: broker.store.get(key) for key in before if key.startswith(("credential:", "connection:"))} == {
            key: value for key, value in before.items() if key.startswith(("credential:", "connection:"))}
        assert broker.store.config().fingerprint(ACCOUNT) == fingerprint


def pair(broker):
    with source_mutation(broker.store, SOURCE), broker.store.db() as db:
        broker.store.put("phone-pair:" + SOURCE, {"token": "fixture-token"}, db=db)
        replace_source(broker.store, SOURCE, {"enabled": True}, db=db)


def complete(sms):
    manager, broker, _, data, _ = sms
    assert manager.prepare(data)["status"] == "PREPARED"
    pair(broker)
    assert manager.start(data["id"])["status"] == "TESTING"
    return wait(manager, data["id"], {"COMPLETED", "NEEDS_USER", "CANCELLED"})


def sends(provider):
    return len([request for request in provider.requests if request.url.path.endswith("StartProcess")])


def test_prepare_requires_verified_email_and_creates_only_disabled_phone_source(sms):
    manager, broker, provider, data, _ = sms
    assert manager.state() == {"available": True, "connected": False}
    result = manager.prepare(data)
    assert result["status"] == "PREPARED" and result["source"] == SOURCE
    assert manager.prepare(data) == result
    assert broker.store.get("source:" + SOURCE) == {"enabled": False}
    assert broker.store.get("phone-pair:" + SOURCE) is None
    assert SMS_ACCOUNT not in broker.store.config().accounts
    assert broker.store.get("credential:" + SMS_ACCOUNT) is None
    assert sends(provider) == 0
    with broker.store.db() as db:
        assert db.execute("SELECT COUNT(*) FROM grants WHERE account=?", (SMS_ACCOUNT,)).fetchone()[0] == 0
    with pytest.raises(AccessError, match="phone_not_paired"):
        manager.start(data["id"])
    assert manager.check(data["id"])["status"] == "PREPARED"


@pytest.mark.parametrize("sms", [True], indirect=True)
def test_automatic_sms_test_publishes_only_status_then_recovers_with_same_pairing(sms):
    manager, broker, provider, data, received = sms
    email_source = broker.store.get("source:" + SOURCES["email"])
    email_generation = broker.store.get("source-generation:" + SOURCES["email"])
    result = complete(sms)
    assert result["status"] == "COMPLETED", result
    assert result["authenticated"] is True and sends(provider) == 1
    assert manager.state() == {"available": False, "connected": True}
    for repeated in (manager.start(data["id"]), manager.prepare(data), manager.check(data["id"])):
        assert repeated["status"] == "COMPLETED"
    assert sends(provider) == 1
    assert broker.run("generic", SMS_ACCOUNT, "status")["data"] == {"authenticated": True}
    assert sends(provider) == 1
    before_generation = broker.store.get("source-generation:" + SOURCE)
    broker.store.put("connection:" + SMS_ACCOUNT, None)
    broker.store.put("login-attempt:" + SMS_ACCOUNT, 0)
    provider.authenticated = False
    second = broker.run("generic", SMS_ACCOUNT, "status")
    assert second["status"] == "COMPLETED" and second["data"] == {"authenticated": True}
    assert sends(provider) == 2 and len(received) == 2
    assert broker.store.get("source-generation:" + SOURCE) == before_generation
    assert broker.store.get("source:" + SOURCES["email"]) == email_source
    assert broker.store.get("source-generation:" + SOURCES["email"]) == email_generation
    assert broker.store.get("code-window:" + SOURCE) is None
    assert broker.store.get("credential:" + SMS_ACCOUNT) == {"identity": IDENTITY, "phone": PHONE}
    with broker.store.db() as db:
        grants = [dict(row) for row in db.execute("SELECT * FROM grants WHERE account=?", (SMS_ACCOUNT,))]
    assert len(grants) == 1 and grants[0]["principal"] == "generic" and grants[0]["operation"] == "status"
    serialized = json.dumps([result, second, manager.state(), manager.check(data["id"])])
    assert all(private not in serialized for private in (IDENTITY, PHONE, CODE, "fixture-token", "Fixture"))


@pytest.mark.parametrize("field,value", [
    ("consent", False), ("sender", "bad\nsender"), ("sender", ""),
    ("template", "Harel code 123456"), ("template", "Other login: {code}"),
    ("template", "Harel: {code} {code}"), ("id", "x" * 32),
])
def test_prepare_rejects_invalid_review_without_sending(sms, field, value):
    manager, broker, provider, data, _ = sms
    with pytest.raises(AccessError):
        manager.prepare({**data, field: value})
    assert sends(provider) == 0
    assert SOURCE not in broker.store.config().code_sources


def test_cancel_before_prepare_is_durable_and_stale_mutations_cannot_send(sms):
    manager, broker, provider, data, _ = sms
    assert manager.cancel(data["id"])["status"] == "CANCELLED"
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    assert recreated.prepare(data)["status"] == "CANCELLED"
    assert recreated.start(data["id"])["status"] == "CANCELLED"
    assert sends(provider) == 0
    assert SOURCE not in broker.store.config().code_sources


def test_check_before_prepare_returns_a_stable_native_terminal_revision_and_never_sends(sms):
    manager, broker, provider, data, _ = sms
    checked = manager.check(data["id"])
    assert checked["status"] == "NEEDS_USER" and checked["revision"] > 0
    assert checked["reason"] == "harel_sms_setup_interrupted"
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    assert recreated.check(data["id"]) == checked
    assert recreated.prepare(data) == checked
    assert recreated.start(data["id"]) == checked
    assert recreated.check(data["id"]) == checked
    assert SOURCE not in broker.store.config().code_sources
    assert SMS_ACCOUNT not in broker.store.config().accounts
    assert broker.store.get("credential:" + SMS_ACCOUNT) is None
    assert sends(provider) == 0


def test_admission_limit_is_durable_across_manager_recreation(sms):
    manager, broker, provider, data, _ = sms
    for _ in range(8):
        assert manager.cancel(attempt_id())["status"] == "CANCELLED"
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    denied = recreated.prepare(data)
    assert denied["status"] == "NEEDS_USER" and denied["reason"] == "harel_sms_setup_limit"
    assert broker.store.get(harel_sms_setup.LIMIT) > time.time()
    assert SOURCE not in broker.store.config().code_sources
    assert sends(provider) == 0


def test_cancelled_preparation_can_be_replaced_without_an_orphaned_pair(sms):
    manager, broker, provider, data, _ = sms
    manager.prepare(data)
    pair(broker)
    before_generation = broker.store.get("source-generation:" + SOURCE)
    assert manager.cancel(data["id"])["status"] == "CANCELLED"
    other = {**data, "id": attempt_id()}
    assert manager.prepare(other)["status"] == "PREPARED"
    assert broker.store.get("phone-pair:" + SOURCE) is None
    assert broker.store.get("source-generation:" + SOURCE) != before_generation
    assert sends(provider) == 0


def test_reopened_preparation_can_start_fresh_without_replaying_old_id(sms):
    manager, broker, provider, data, _ = sms
    manager.prepare(data)
    pair(broker)
    generation = broker.store.get("source-generation:" + SOURCE)
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    fresh = {**data, "id": attempt_id()}
    assert recreated.prepare(fresh)["status"] == "PREPARED"
    assert manager.start(data["id"])["reason"] == "harel_sms_setup_interrupted"
    assert broker.store.get("source-generation:" + SOURCE) != generation
    assert broker.store.get("phone-pair:" + SOURCE) is None
    assert sends(provider) == 0
    recreated.close()


def test_email_without_a_verified_session_cannot_prepare_sms(sms):
    manager, broker, provider, data, _ = sms
    previous = broker.store.get("connection:" + ACCOUNT)
    broker.store.put("connection:" + ACCOUNT, None)
    try:
        assert manager.state() == {"available": False, "connected": False}
        with pytest.raises(AccessError, match="harel_email_setup_required"):
            manager.prepare(data)
        assert SOURCE not in broker.store.config().code_sources
        assert sends(provider) == 0
    finally:
        broker.store.put("connection:" + ACCOUNT, previous)


def test_abrupt_exit_during_prepare_keeps_a_recoverable_disabled_draft(sms, monkeypatch):
    manager, broker, provider, data, _ = sms

    def interrupted(*_):
        raise SystemExit("Simulated abrupt process exit")

    with monkeypatch.context() as patch:
        patch.setattr(harel_sms_setup, "_write_config", interrupted)
        with pytest.raises(SystemExit):
            manager.prepare(data)
    assert SOURCE not in broker.store.config().code_sources
    assert broker.store.get("source:" + SOURCE) == {"enabled": False}
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    assert recreated.check(data["id"])["reason"] == "harel_sms_setup_interrupted"
    assert recreated.prepare(data)["reason"] == "harel_sms_setup_interrupted"
    assert recreated.prepare({**data, "id": attempt_id()})["status"] == "PREPARED"
    assert sends(provider) == 0
    recreated.close()


def test_replacement_preserves_a_source_definition_changed_since_prepare(sms):
    manager, broker, provider, data, _ = sms
    manager.prepare(data)
    manager.cancel(data["id"])
    config = broker.store.config()
    config.code_sources[SOURCE].template = "Harel owner revision: {code}"
    harel_sms_setup._write_config(broker.store, config)
    before = config.model_dump()
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    with pytest.raises(AccessError, match="harel_sms_setup_changed"):
        recreated.prepare({**data, "id": attempt_id()})
    assert broker.store.config().model_dump() == before
    assert sends(provider) == 0


@pytest.mark.parametrize("saved_owner_data", [False, True])
def test_abrupt_exit_during_publication_recovers_only_our_empty_account(sms, monkeypatch, saved_owner_data):
    manager, broker, provider, data, _ = sms
    manager.prepare(data)
    pair(broker)
    saved = broker.store.get(harel_sms_setup.OPERATIONS + data["id"])
    saved.update(status="TESTING", revision=2, issued=True,
                 generation=broker.store.get("source-generation:" + SOURCE),
                 pair=harel_sms_setup.digest(broker.store.get("phone-pair:" + SOURCE)))
    broker.store.put(harel_sms_setup.OPERATIONS + data["id"], saved)
    manager.jobs[data["id"]] = threading.Event()
    work = {**saved, "deadline": time.monotonic() + 120}
    original = broker.store.put

    def interrupted(key, value, db=None):
        if key == "credential:" + SMS_ACCOUNT:
            raise SystemExit("Simulated abrupt process exit")
        return original(key, value, db=db)

    with monkeypatch.context() as patch, broker.store.lock("account:" + SMS_ACCOUNT):
        patch.setattr(broker.store, "put", interrupted)
        with pytest.raises(SystemExit):
            manager._publish(data["id"], work, {"identity": IDENTITY, "phone": PHONE}, {"state": {}})
    assert SMS_ACCOUNT in broker.store.config().accounts
    assert broker.store.get("credential:" + SMS_ACCOUNT) is None
    assert broker.store.get("connection:" + SMS_ACCOUNT) is None
    if saved_owner_data:
        original("credential:" + SMS_ACCOUNT, {"identity": IDENTITY, "phone": PHONE})
    recreated = harel_sms_setup.HarelSmsSetup(broker)
    assert recreated.start(data["id"])["reason"] == "harel_sms_setup_interrupted"
    assert recreated.state() == {"available": True, "connected": False}
    if saved_owner_data:
        with pytest.raises(AccessError, match="harel_sms_already_connected"):
            recreated.prepare({**data, "id": attempt_id()})
        assert SMS_ACCOUNT in broker.store.config().accounts
        assert broker.store.get("credential:" + SMS_ACCOUNT) == {"identity": IDENTITY, "phone": PHONE}
    else:
        assert recreated.prepare({**data, "id": attempt_id()})["status"] == "PREPARED"
        assert SMS_ACCOUNT not in broker.store.config().accounts
    assert recreated.start(data["id"])["status"] == "NEEDS_USER"
    assert sends(provider) == 0
    recreated.close()


@contextmanager
def held_provider(provider):
    entered, release = threading.Event(), threading.Event()

    def blocked(_):
        entered.set()
        assert release.wait(20)
        provider.authenticated = True
        return response({"ProcessSuccess": "UserLoggedIn", "current": USER})

    provider.replace["SCValidateOTP"] = blocked
    try:
        yield entered, release
    finally:
        release.set()


@pytest.mark.parametrize("change", ["cancel", "pair", "source", "email_credential", "email_enrollment",
                                    "email_grant", "mailbox", "session"])
def test_revocation_while_provider_replies_cannot_publish(sms, change):
    manager, broker, provider, data, _ = sms
    manager.prepare(data)
    pair(broker)
    with held_provider(provider) as (entered, release):
        manager.start(data["id"])
        assert entered.wait(20)
        if change == "cancel":
            manager.cancel(data["id"])
        elif change == "pair":
            pair(broker)
        elif change == "source":
            with source_mutation(broker.store, SOURCE), broker.store.db() as db:
                replace_source(broker.store, SOURCE, {"enabled": False}, db=db)
        elif change == "email_credential":
            credential = broker.store.get("credential:" + ACCOUNT)
            broker.store.put("credential:" + ACCOUNT, {**credential, "phone": "0511111111"})
        elif change == "email_enrollment":
            # Even same pair re-enrollment is a new authority revision.
            with source_mutation(broker.store, SOURCES["email"]), broker.store.db() as db:
                source = broker.store.get("source:" + SOURCES["email"])
                replace_source(broker.store, SOURCES["email"], source, db=db)
        elif change == "email_grant":
            with broker.store.db() as db:
                db.execute("DELETE FROM grants WHERE account=?", (ACCOUNT,))
        elif change == "mailbox":
            email_source = broker.store.get("source:" + SOURCES["email"])
            key = "mailbox-profile:" + email_source["mailbox"]
            profile = broker.store.get(key)
            broker.store.put(key, {**profile, "generation": "f" * 32})
        else:
            key = "connection:" + ACCOUNT
            connection = broker.store.get(key)
            broker.store.put(key, {**connection, "state": {"cookies": [], "changed": True}})
        release.set()
        stopped = wait(manager, data["id"], {"NEEDS_USER", "CANCELLED"})
        if change == "session":
            broker.store.put(key, connection)
        elif change == "email_credential":
            broker.store.put("credential:" + ACCOUNT, credential)
    assert stopped["status"] != "COMPLETED"
    assert SMS_ACCOUNT not in broker.store.config().accounts
    assert broker.store.get("connection:" + SMS_ACCOUNT) is None
    assert broker.store.get("credential:" + SMS_ACCOUNT) is None


def test_recreated_manager_never_replays_an_issued_attempt(sms):
    manager, broker, provider, data, _ = sms
    manager.prepare(data)
    pair(broker)
    with held_provider(provider) as (entered, release):
        manager.start(data["id"])
        assert entered.wait(20)
        recreated = harel_sms_setup.HarelSmsSetup(broker)
        assert recreated.start(data["id"])["reason"] == "harel_sms_setup_interrupted"
        release.set()
        assert wait(manager, data["id"], {"NEEDS_USER"})["status"] == "NEEDS_USER"
    assert sends(provider) == 1
    assert recreated.start(data["id"])["status"] == "NEEDS_USER"
    assert sends(provider) == 1

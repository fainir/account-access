"""Owner-reviewed Harel SMS enrollment after verified Harel email setup."""

from contextlib import ExitStack
import hashlib
import json
import re
import threading
import time

from .device_email_setup import _authority, _profile, _write_config
from .errors import AccessError
from .factors import replace_source
from .harel_login import ACCOUNT, SMS_ACCOUNT, SOURCES, configuration, read as login_read
from .harel_setup import _age_valid, _created
from .models import CodeSource, Configuration

SOURCE = SOURCES["sms"]
OPERATIONS = "harel-sms-setup:"
OPERATIONS_LOCK = "harel-sms-setup-operations"
DRAFT = "harel-sms-source-draft"
LIMIT = "harel-sms-admission-limit"
TERMINAL_REVISION = 2**53 - 1


def fail(reason="harel_sms_setup_changed"):
    raise AccessError("NEEDS_USER", reason, "sms")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def email_authority(store):
    config = store.config()
    if config.accounts.get(ACCOUNT) != configuration("email"):
        fail("harel_email_setup_required")
    credential = store.get("credential:" + ACCOUNT)
    connection = store.get("connection:" + ACCOUNT)
    source = store.get("source:" + SOURCES["email"]) or {}
    if (not isinstance(credential, dict) or set(credential) != {"identity", "phone"}
            or not re.fullmatch(r"[0-9]{5,9}", str(credential["identity"]))
            or not re.fullmatch(r"05[0-9]{8}", str(credential["phone"]))
            or not isinstance(connection, dict) or connection.get("revoked") or connection.get("invalid")
            or connection.get("fingerprint") != config.fingerprint(ACCOUNT)
            or not isinstance(connection.get("state"), dict) or source.get("enabled") is not True):
        fail("harel_email_setup_required")
    profile = _profile(store, source.get("mailbox"))
    with store.db() as db:
        grants = [list(row) for row in db.execute(
            "SELECT principal,operation,fingerprint,expires FROM grants WHERE account=? ORDER BY principal,operation",
            (ACCOUNT,))]
    if not any(principal == "generic" and operation == "status" and fingerprint == config.fingerprint(ACCOUNT)
               and (expires is None or expires > time.time()) for principal, operation, fingerprint, expires in grants):
        fail("harel_email_setup_required")
    bound = {"fingerprint": config.fingerprint(ACCOUNT), "credential": credential,
             "connection": connection, "source": source,
             "source_definition": config.code_sources[SOURCES["email"]].model_dump(),
             "source_generation": store.get("source-generation:" + SOURCES["email"]),
             "mailbox": _authority(profile), "grants": grants}
    return digest(bound), credential


class _SmsEnrollmentStore:
    def __init__(self, store, config, credential, active):
        self.store, self.configuration, self.credential, self.active = store, config, credential, active
        self.connection = None

    def __getattr__(self, name):
        return getattr(self.store, name)

    def config(self):
        self.active()
        return self.configuration

    def get(self, key, default=None):
        if key == "credential:" + SMS_ACCOUNT:
            self.active()
            return dict(self.credential)
        if key == "connection:" + SMS_ACCOUNT:
            self.active()
            return self.connection or default
        return self.store.get(key, default)

    def put(self, key, value, db=None):
        if key == "connection:" + SMS_ACCOUNT:
            self.active()
            self.connection = value
        else:
            self.store.put(key, value, db=db)

    def resolve_login(self, account, db=None):
        pass


class HarelSmsSetup:
    def __init__(self, broker):
        self.broker = broker
        self.guard = threading.RLock()
        self.jobs = {}
        self.prepared = set()

    def state(self):
        store = self.broker.store
        config = store.config()
        credential = store.get("credential:" + SMS_ACCOUNT)
        connection = store.get("connection:" + SMS_ACCOUNT)
        connected = (config.accounts.get(SMS_ACCOUNT) == configuration("sms")
                     and isinstance(credential, dict) and isinstance(connection, dict)
                     and not connection.get("revoked") and not connection.get("invalid")
                     and connection.get("fingerprint") == config.fingerprint(SMS_ACCOUNT)
                     and isinstance(connection.get("state"), dict))
        try:
            email_authority(store)
            available = not connected
        except AccessError:
            available = False
        return {"available": available, "connected": connected}

    def _recover_publication(self, config, draft, db):
        """Undo only this setup's config write if its database commit never ran.

        Credentials, connection, grant and COMPLETED are one transaction. The
        file write precedes it, so an abrupt process exit can leave that exact
        account definition with none of those records. A matching source draft
        identifies our unfinished write; any saved owner authority prevents
        recovery from touching it.
        """
        store = self.broker.store
        if (not draft or draft["id"] in self.jobs or draft["id"] in self.prepared
                or config.accounts.get(SMS_ACCOUNT) != configuration("sms")):
            return config
        prior = self._get(db, OPERATIONS + draft["id"])
        source = config.code_sources.get(SOURCE)
        if (not prior or prior["status"] not in {"TESTING", "NEEDS_USER", "CANCELLED"}
                or source is None or source.model_dump() != draft.get("source")
                or source.model_dump() != prior.get("source")
                or self._get(db, "credential:" + SMS_ACCOUNT) is not None
                or self._get(db, "connection:" + SMS_ACCOUNT) is not None
                or db.execute("SELECT 1 FROM grants WHERE account=? LIMIT 1", (SMS_ACCOUNT,)).fetchone()):
            return config
        config = config.model_copy(deep=True)
        del config.accounts[SMS_ACCOUNT]
        config = Configuration.model_validate(config.model_dump())
        _write_config(store, config)
        return config

    def _reserve(self, ident, state, db):
        if not _age_valid(ident):
            fail("harel_sms_setup_expired")
        rows = db.execute("SELECT id,value FROM records WHERE id LIKE ?", (OPERATIONS + "%",)).fetchall()
        draft = self._get(db, DRAFT) or {}
        for row in rows:
            if row["id"] != OPERATIONS + draft.get("id", "") and not _age_valid(row["id"][len(OPERATIONS):]):
                db.execute("DELETE FROM records WHERE id=?", (row["id"],))
        rows = db.execute("SELECT value FROM records WHERE id LIKE ?", (OPERATIONS + "%",)).fetchall()
        until = self._get(db, LIMIT) or 0
        if len(rows) >= 8 or until > time.time():
            self.broker.store.put(LIMIT, max(until, time.time() + 605), db=db)
            return False
        self.broker.store.put(OPERATIONS + ident, state, db=db)
        return True

    def _get(self, db, key):
        row = db.execute("SELECT value FROM records WHERE id=?", (key,)).fetchone()
        return self.broker.store.unseal(key, row[0]) if row else None

    def _load(self, ident):
        _created(ident)
        store = self.broker.store
        with store.lock(OPERATIONS_LOCK, timeout=2), store.db() as db:
            if not _age_valid(ident):
                return {"status": "NEEDS_USER", "reason": "harel_sms_setup_expired", "revision": TERMINAL_REVISION}
            saved = self._get(db, OPERATIONS + ident)
            if saved is None:
                saved = {"status": "NEEDS_USER", "reason": "harel_sms_setup_interrupted", "revision": 1}
                if not self._reserve(ident, saved, db):
                    return {"status": "NEEDS_USER", "reason": "harel_sms_setup_limit", "revision": TERMINAL_REVISION}
            if saved["status"] == "TESTING" and ident not in self.jobs:
                saved.update(status="NEEDS_USER", reason="harel_sms_setup_interrupted")
                store.put(OPERATIONS + ident, saved, db=db)
            if saved["status"] == "PREPARED" and not self._prepared_valid(ident, saved):
                saved.update(status="NEEDS_USER", reason="harel_sms_setup_interrupted",
                             revision=saved["revision"] + 1)
                store.put(OPERATIONS + ident, saved, db=db)
            return saved

    def _prepared_valid(self, ident, saved):
        store = self.broker.store
        source = store.config().code_sources.get(SOURCE)
        return (source is not None and source.model_dump() == saved["source"]
                and store.get(DRAFT) == {"id": ident, "source": saved["source"]})

    def _view(self, ident, saved):
        result = {"id": ident, "status": saved["status"], "revision": saved["revision"]}
        if saved.get("reason"):
            result["reason"] = saved["reason"]
        if saved["status"] == "PREPARED":
            result["source"] = SOURCE
        if saved["status"] == "COMPLETED":
            result["authenticated"] = True
        return result

    def prepare(self, data):
        if (not isinstance(data, dict) or set(data) != {"id", "sender", "template", "consent"}
                or data["consent"] is not True or not isinstance(data["id"], str)
                or not isinstance(data["sender"], str) or not 1 <= len(data["sender"]) <= 200
                or not data["sender"].isprintable()
                or not isinstance(data["template"], str) or not 1 <= len(data["template"]) <= 2000
                or data["template"].count("{code}") != 1
                or not re.search(r"harel|הראל", data["template"], re.I)
                or re.search(r"[0-9]{6}", data["template"])):
            fail("invalid_harel_sms_setup")
        _created(data["id"])
        store = self.broker.store
        source = CodeSource(kind="phone_relay", sender=data["sender"], recipient="owner",
                            template=data["template"])
        request = digest(data)
        with self.guard, ExitStack() as held:
            self.prepared = {ident for ident in self.prepared if _age_valid(ident)}
            for ident in list(self.jobs):
                if not _age_valid(ident):
                    self.jobs.pop(ident).set()
            for name in ["account:" + ACCOUNT, "account:" + SMS_ACCOUNT, "catalog", "mailbox-profiles",
                         "source:" + SOURCES["email"], "code-window:" + SOURCES["email"],
                         "source:" + SOURCE, "code-window:" + SOURCE, "configuration", OPERATIONS_LOCK]:
                held.enter_context(store.lock(name, timeout=2))
            with store.db() as db:
                previous = self._get(db, OPERATIONS + data["id"])
                if previous is not None:
                    if previous.get("request") not in (None, request):
                        fail()
                    if previous["status"] == "PREPARED":
                        if not self._prepared_valid(data["id"], previous):
                            previous.update(status="NEEDS_USER", reason="harel_sms_setup_interrupted",
                                            revision=previous["revision"] + 1)
                            store.put(OPERATIONS + data["id"], previous, db=db)
                        else:
                            self.prepared.add(data["id"])
                    return self._view(data["id"], previous)
                authority, _ = email_authority(store)
                config = store.config()
                draft = self._get(db, DRAFT)
                existing_source = config.code_sources.get(SOURCE)
                if draft and existing_source:
                    prior = self._get(db, OPERATIONS + draft["id"])
                    if (not prior or prior.get("source") != draft.get("source")
                            or existing_source.model_dump() != draft.get("source")):
                        fail()
                config = self._recover_publication(config, draft, db)
                if (SMS_ACCOUNT in config.accounts
                        or any(spec.login and SOURCE in spec.login.sources() for spec in config.accounts.values()
                               if hasattr(spec, "login"))
                        or (SOURCE in config.code_sources and not draft)
                        or store.get("credential:" + SMS_ACCOUNT) is not None
                        or store.get("connection:" + SMS_ACCOUNT) is not None):
                    fail("harel_sms_already_connected")
                if draft:
                    prior = self._get(db, OPERATIONS + draft["id"])
                    if prior and prior["status"] in {"PREPARED", "TESTING"} and _age_valid(draft["id"]):
                        if draft["id"] in self.prepared or draft["id"] in self.jobs:
                            fail("harel_sms_setup_busy")
                        prior.update(status="NEEDS_USER", reason="harel_sms_setup_interrupted",
                                     revision=prior["revision"] + 1)
                        store.put(OPERATIONS + draft["id"], prior, db=db)
                config.code_sources[SOURCE] = source
                config = Configuration.model_validate(config.model_dump())
                saved = {"status": "PREPARED", "revision": 1, "request": request,
                         "authority": authority, "source": source.model_dump(), "issued": False}
                if not self._reserve(data["id"], saved, db):
                    return self._view(data["id"], {"status": "NEEDS_USER", "reason": "harel_sms_setup_limit",
                                                  "revision": TERMINAL_REVISION})
                # Persist the reserved, disabled source before publishing its
                # definition. An exit between the database and file writes
                # leaves a recognizable draft rather than an ownerless source.
                replace_source(store, SOURCE, {"enabled": False}, db=db)
                store.put("phone-pair:" + SOURCE, None, db=db)
                store.put(DRAFT, {"id": data["id"], "source": source.model_dump()}, db=db)
            try:
                _write_config(store, config)
            except Exception:
                with store.db() as db:
                    saved.update(status="NEEDS_USER", reason="harel_sms_setup_failed",
                                 revision=saved["revision"] + 1)
                    store.put(OPERATIONS + data["id"], saved, db=db)
                raise
            self.prepared.add(data["id"])
        return self._view(data["id"], saved)

    def _active(self, ident, saved):
        store = self.broker.store
        current = store.get(OPERATIONS + ident) or {}
        if current.get("status") != "TESTING" or self.jobs[ident].is_set():
            fail("harel_sms_setup_cancelled")
        if not _age_valid(ident) or time.monotonic() >= saved["deadline"]:
            fail("login_code_window_expired")
        authority, _ = email_authority(store)
        pair = store.get("phone-pair:" + SOURCE) or {}
        config = store.config()
        source = config.code_sources.get(SOURCE)
        if (SMS_ACCOUNT in config.accounts or authority != saved["authority"]
                or source is None or source.model_dump() != saved["source"]
                or store.get("source-generation:" + SOURCE) != saved["generation"]
                or digest(pair) != saved["pair"] or store.get("source:" + SOURCE) != {"enabled": True}
                or store.get(DRAFT) != {"id": ident, "source": saved["source"]}):
            fail()

    def start(self, ident):
        with self.guard:
            saved = self._load(ident)
            if saved["status"] != "PREPARED":
                return self._view(ident, saved)
            store = self.broker.store
            with store.lock(OPERATIONS_LOCK, timeout=2), store.db() as db:
                current = self._get(db, OPERATIONS + ident)
                if current != saved:
                    fail()
                authority, _ = email_authority(store)
                pair = store.get("phone-pair:" + SOURCE) or {}
                if authority != saved["authority"]:
                    fail()
                if not pair.get("token") or store.get("source:" + SOURCE) != {"enabled": True}:
                    fail("phone_not_paired")
                saved.update(status="TESTING", revision=saved["revision"] + 1, issued=True,
                             generation=store.get("source-generation:" + SOURCE), pair=digest(pair))
                store.put(OPERATIONS + ident, saved, db=db)
            self.jobs[ident] = threading.Event()
            work = {**saved, "deadline": time.monotonic() + 120}
            threading.Thread(target=self._run, args=(ident, work), daemon=True).start()
            return self._view(ident, saved)

    def check(self, ident):
        with self.guard:
            return self._view(ident, self._load(ident))

    def cancel(self, ident):
        _created(ident)
        with self.guard:
            store = self.broker.store
            with store.lock(OPERATIONS_LOCK, timeout=2), store.db() as db:
                saved = self._get(db, OPERATIONS + ident)
                if saved is None:
                    saved = {"status": "CANCELLED", "revision": 1}
                    if not self._reserve(ident, saved, db):
                        return self._view(ident, {"status": "CANCELLED", "reason": "harel_sms_setup_limit",
                                                 "revision": TERMINAL_REVISION})
                elif saved["status"] in {"PREPARED", "TESTING"}:
                    saved.update(status="CANCELLED", revision=saved["revision"] + 1)
                    store.put(OPERATIONS + ident, saved, db=db)
            if ident in self.jobs:
                self.jobs[ident].set()
            return self._view(ident, saved)

    def _wait_for_phone(self, ident, saved):
        # Only the listener check is repeatable. Never retry a provider request.
        while True:
            self._active(ident, saved)
            try:
                self.broker.codes.phone_ready()
            except AccessError as error:
                if error.status != "RETRYABLE" or error.reason != "phone_relay_unavailable":
                    raise
                self.jobs[ident].wait(min(2, max(0, saved["deadline"] - time.monotonic())))
            else:
                self._active(ident, saved)
                return

    def _run(self, ident, saved):
        store = self.broker.store
        try:
            with store.lock("account:" + SMS_ACCOUNT, timeout=0):
                self._active(ident, saved)
                _, credential = email_authority(store)
                config = store.config().model_copy(deep=True)
                config.accounts[SMS_ACCOUNT] = configuration("sms")
                config = Configuration.model_validate(config.model_dump())
                local = _SmsEnrollmentStore(store, config, credential, lambda: self._active(ident, saved))
                from .browser import Browser
                from .codes import Codes
                browser = Browser(local, Codes(local, self.broker.oauth))
                if self.broker.codes.phone_ready is not None:
                    # A network wait must not count toward code freshness or
                    # allow an earlier message into the new delivery window.
                    self._wait_for_phone(ident, saved)
                    browser.codes.phone_ready = self.broker.codes.phone_ready
                spec = config.accounts[SMS_ACCOUNT]
                login_read(browser, SMS_ACCOUNT, spec.operations["status"], spec, state=None,
                           setup_method="sms", review_stop=self.jobs[ident])
                self._publish(ident, saved, credential, local.connection)
        except AccessError as error:
            self._failed(ident, error.reason)
        except Exception:
            self._failed(ident, "harel_sms_setup_failed")

    def _publish(self, ident, saved, credential, connection):
        store = self.broker.store
        with self.guard, ExitStack() as held:
            for name in ["account:" + ACCOUNT, "catalog", "mailbox-profiles",
                         "source:" + SOURCES["email"], "code-window:" + SOURCES["email"], "source:" + SOURCE,
                         "code-window:" + SOURCE, "configuration", OPERATIONS_LOCK]:
                held.enter_context(store.lock(name, timeout=2))
            self._active(ident, saved)
            before = store.config()
            if SMS_ACCOUNT in before.accounts or not isinstance(connection, dict):
                fail()
            updated = before.model_copy(deep=True)
            updated.accounts[SMS_ACCOUNT] = configuration("sms")
            updated = Configuration.model_validate(updated.model_dump())
            try:
                with store.db() as db:
                    _write_config(store, updated)
                    store.put("credential:" + SMS_ACCOUNT, credential, db=db)
                    store.put("connection:" + SMS_ACCOUNT, connection, db=db)
                    db.execute("INSERT INTO grants VALUES (?,?,?,?,?)",
                               ("generic", SMS_ACCOUNT, "status", updated.fingerprint(SMS_ACCOUNT), None))
                    result = self._get(db, OPERATIONS + ident)
                    result.update(status="COMPLETED", revision=result["revision"] + 1)
                    store.put(OPERATIONS + ident, result, db=db)
                    store.put(DRAFT, None, db=db)
            except Exception:
                _write_config(store, before)
                raise

    def _failed(self, ident, reason):
        store = self.broker.store
        with self.guard, store.lock(OPERATIONS_LOCK, timeout=2), store.db() as db:
            saved = self._get(db, OPERATIONS + ident)
            if saved and saved["status"] == "TESTING":
                saved.update(status="NEEDS_USER", reason=reason, revision=saved["revision"] + 1)
                store.put(OPERATIONS + ident, saved, db=db)

    def close(self):
        with self.guard:
            for ident in self.prepared | self.jobs.keys():
                self.cancel(ident)

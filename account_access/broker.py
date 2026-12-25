"""The authority boundary: identity comes from the service, never from tool arguments."""

import secrets
import time

from . import __version__
from .browser import Browser
from .codes import Codes
from .errors import AccessError
from .models import BrowserAccount, OAuthAccount, TaskRequest, origin
from .standard_site import missing_factor
from .providers import OAuth, credential_values, redact
from .account_context import aggregate, describe, environment, result_view, session_route

MESSAGES = {
    "login": "Complete sign-in for this account in the local owner setup flow.",
    "email": "Complete the email login challenge or reconnect its approved mailbox source.",
    "sms": "Complete the SMS login challenge or reconnect its approved SMS source.",
    "totp": "Complete the authenticator login challenge or enroll its approved code source.",
    "method": "Connect one of this website's approved email, SMS or authenticator methods locally.",
    "device": "Approve the provider's sign-in request on your genuine device.",
    "passkey": "Complete the provider's passkey or biometric verification on your device.",
    "captcha": "Review the website's browser security check in the local owner flow. This connector cannot complete that verification automatically.",
    "admin": "An administrator must approve the required access through the provider.",
    "action": "This is an action authorization challenge. Review it directly with the provider.",
    "recovery": "The provider opened account recovery. Complete a supported sign-in method in the local website window.",
    "unknown": "The page needs review because its authentication state was not recognized.",
    "vault": "Unlock or repair the credential store locally.",
}


class Broker:
    def __init__(self, store):
        from .worker_health import WorkerHealth
        from .browser_health import BrowserHealth
        self.worker_health = WorkerHealth()
        self.browser_health = BrowserHealth()
        self._last_job_row = 0
        self._staged_checked = 0
        self._resting, self._settled, self._looked = set(), None, 0
        self.store = store
        self.oauth = OAuth(store)
        self.codes = Codes(store, self.oauth)
        self.browser = Browser(store, self.codes)

    def permit(self, principal, account, operation):
        config = self.store.config()
        if not self.store.principal_active(principal):
            raise AccessError("DENIED", "client_revoked")
        if account not in config.accounts or operation not in config.accounts[account].operations:
            raise AccessError("DENIED", "unknown_account_or_operation")
        with self.store.db() as db:
            grant = db.execute("SELECT * FROM grants WHERE principal=? AND account=? AND operation=?",
                               (principal, account, operation)).fetchone()
        self._check_grant(grant, config.fingerprint(account))
        return config

    @staticmethod
    def _check_grant(grant, fingerprint):
        if not grant:
            raise AccessError("DENIED", "standing_permission_missing")
        if grant["expires"] and grant["expires"] <= time.time():
            raise AccessError("DENIED", "standing_permission_expired")
        if grant["fingerprint"] != fingerprint:
            raise AccessError("DENIED", "owner_configuration_changed")

    def grant(self, principal, account, operations, expires=None):
        with self.store.lock("account:" + account):
            # The owner may have removed or changed this account while we waited.
            config = self.store.config()
            if account not in config.accounts:
                raise AccessError("DENIED", "unknown_account")
            if not operations or not set(operations) <= config.accounts[account].operations.keys():
                raise AccessError("DENIED", "unknown_operation")
            with self.store.db() as db:
                db.execute("DELETE FROM grants WHERE principal=? AND account=?", (principal, account))
                for operation in operations:
                    db.execute("INSERT OR REPLACE INTO grants VALUES (?,?,?,?,?)",
                               (principal, account, operation, config.fingerprint(account), expires))
            self.store.audit("owner", account, "", "permission_granted")

    def revoke(self, account=None, principal=None):
        if account:
            with self.store.lock("account:" + account):
                connection = self.store.get("connection:" + account)
                if connection:
                    connection["revoked"] = True
                    # Stop locally first. Best-effort remote revocation is a separate owner action.
                    self.store.put("connection:" + account, connection)
                with self.store.db() as db:
                    db.execute("DELETE FROM grants WHERE account=?", (account,))
                self.store.audit("owner", account, "", "account_revoked")
        if principal:
            with self.store.db() as db:
                db.execute("UPDATE clients SET revoked=1 WHERE principal=?", (principal,))
                db.execute("DELETE FROM grants WHERE principal=?", (principal,))
            self.store.audit("owner", "", "", "client_revoked")

    def challenge_view(self, challenge):
        return {"id": challenge["id"], "account": challenge["account"], "kind": challenge["kind"],
                "reason": challenge["reason"], "required_action": MESSAGES.get(challenge["kind"], MESSAGES["unknown"]),
                "created": challenge["created"]}

    def error(self, exc, account, *, challenge=True):
        result = {"status": exc.status, "reason": exc.reason, "account": account}
        if exc.status == "NEEDS_USER" and challenge:
            saved = self.store.challenge(account, exc.kind, exc.reason)
            from .verification_recovery import remember
            remember(self.store, saved, exc.source_id, exc.reason)
            result["challenge"] = self.challenge_view(saved)
        return result

    def after_stop(self, exc, account, operation, fingerprint, attention):
        """Keep why a sign-in stopped. A website goes on by itself with the mailbox or phone its owner connected."""
        result = self.error(exc, account, challenge=exc.status != "DENIED")
        if exc.status == "NEEDS_USER" and attention and result.get("challenge"):
            from .browser_diagnostics import remember
            remember(self.store, account, operation, fingerprint, result["challenge"], attention)
        if exc.reason in {"browser_email_required", "mailbox_not_connected"} and account.startswith("website-"):
            from .website import connect_chosen_mailbox
            if connect_chosen_mailbox(self.store, account):
                return {"status": "RETRYABLE", "reason": "website_mailbox_connected", "account": account}
        if exc.reason == "browser_sms_required" and account.startswith("website-"):
            from .website import connect_phone
            if connect_phone(self.store, account):
                return {"status": "RETRYABLE", "reason": "website_phone_connected", "account": account}
        return result

    def _granted(self, db, principal, config, account):
        grants = {row["operation"]: row for row in db.execute(
            "SELECT operation,expires,fingerprint FROM grants WHERE principal=? AND account=? "
            "AND EXISTS (SELECT 1 FROM clients WHERE principal=? AND revoked=0)",
            (principal, account, principal))}
        if not grants:
            return
        fingerprint = config.fingerprint(account)
        for name in config.accounts[account].operations:
            try:
                self._check_grant(grants.get(name), fingerprint)
            except AccessError:
                continue
            yield name

    def accounts(self, principal):
        result = []
        config = self.store.config()
        # One read snapshot per discovery, as in the owner dashboard. No data
        # is cached between calls. Submission and execution check fresh grants.
        with self.store.db() as db:
            db.execute("BEGIN")

            def record(key):
                value = db.execute("SELECT value FROM records WHERE id=?", (key,)).fetchone()
                return (self.store.unseal(key, value[0]) or {}) if value else {}

            for account, spec in config.accounts.items():
                granted = list(self._granted(db, principal, config, account))
                if not granted:
                    continue
                operations = [{"name": name, "description": spec.operations[name].description} for name in granted]
                pending = db.execute("SELECT 1 FROM challenges WHERE account=? AND resolved IS NULL LIMIT 1",
                                     (account,)).fetchone()
                observed = (record("connection:" + account), record("credential:" + account), bool(pending))
                result.append({"account": account, **describe(spec, test_mode=config.test_mode), "route": spec.kind,
                               **session_route(account, spec, granted),
                               **self.connection_view(account, config, display_snapshot=observed),
                               "operations": operations})
        return {"status": "OK", "accounts": result, "service_version": __version__,
                "background_recovery": self.worker_health.view(),
                "browser_runtime": self.browser_health.view(),
                "environment": aggregate(result, test_mode=config.test_mode)}

    def connection_view(self, account, config, *, display_snapshot=None):
        """Saved credentials alone are not evidence of a successful sign-in.

        Owner rendering may supply its single-response read snapshot. Actual
        status/operation callers keep the fresh defaults; this is not authority.
        """
        spec = config.accounts[account]
        if display_snapshot is None:
            saved = self.store.get("connection:" + account) or {}
            credential = self.store.get("credential:" + account) or {}
            pending = None
        else:
            saved, credential, pending = display_snapshot
        ready = bool(isinstance(spec, BrowserAccount) and spec.login and spec.login.credential_ready(credential))
        if ready and missing_factor(self.store, spec):
            ready = False
        if saved.get("revoked"):
            state = "revoked"
        elif saved and saved.get("fingerprint") != config.fingerprint(account):
            state = "needs_review"
        elif (self.store.pending(account) if display_snapshot is None else pending):
            state = "needs_attention"
        elif saved:
            state = "saved_access"
        else:
            state = "login_recovery_ready" if ready else "needs_setup"
        return {"connected": state == "saved_access", "verified_now": False,
                "connection_state": state,
                "automatic_recovery_available": ready and state in {"saved_access", "login_recovery_ready"}}

    def status(self, principal, account, operation):
        try:
            self.permit(principal, account, operation)
            pending = self.store.pending(account)
            if pending:
                return {"status": "NEEDS_USER", "account": account,
                        "challenge": self.challenge_view(pending[0])}
            view = self.connection_view(account, self.store.config())
            return {"status": "AVAILABLE" if view["connected"] else "RECOVERABLE" if view["automatic_recovery_available"] else "UNCONNECTED", "account": account,
                    "verified_now": False}
        except AccessError as exc:
            return self.error(exc, account, challenge=False)

    def _check_session(self, principal, config, account, operation, site):
        spec = config.accounts[account]
        with self.store.db() as db:
            granted = set(self._granted(db, principal, config, account))
        route = session_route(account, spec, granted)
        if (route.get("session_operation") != operation
                or (site != account and "https://" + site not in route["sign_in_origins"])):
            raise AccessError("DENIED", "session_check_not_permitted")
        return config.fingerprint(account)

    def _unchanged(self, account, session, current):
        """A request stays valid only through changes the owner approved for this website."""
        from .website import carried
        if current != session["fingerprint"] and not carried(self.store, account, session["fingerprint"], current):
            raise AccessError("DENIED", "owner_configuration_changed")

    def run(self, principal, account, operation, *, session=None):
        attention = None
        attention_seen = False
        diagnostic_fingerprint = None

        def stopped(status, reason, kind, diagnostics):
            nonlocal attention, attention_seen
            if attention_seen:
                return
            attention_seen = True
            attention = {"status": status, "reason": reason, "kind": kind, "diagnostics": diagnostics}

        try:
            with self.store.lock("account:" + account):
                config = self.permit(principal, account, operation)
                spec = config.accounts[account]
                if session is not None:
                    current = self._check_session(principal, config, account, operation, session["site"])
                    self._unchanged(account, session, current)
                    session = {**session, "fingerprint": current}
                if isinstance(spec, BrowserAccount) and not (spec.login and spec.login.identity_contact):
                    from .password_sync import refresh
                    refresh(self.store, account)
                pending = self.store.pending(account)
                if pending:
                    return {"status": "NEEDS_USER", "account": account,
                            "challenge": self.challenge_view(pending[0])}
                op = spec.operations[operation]
                if session is not None:
                    # Preserve the approved URL and all checks. Suppress field
                    # extraction before the browser sees the requested operation.
                    op = op.model_copy(update={"session_only": True, "fields": {}})
                secrets_seen = credential_values(self.store.get("credential:" + account, {}))
                secrets_seen |= credential_values(self.store.get("password-link:" + account, {}))
                password_link = self.store.get("password-link:" + account) or {}
                if password_link.get("provider") == "bitwarden":
                    from .bitwarden_source import secret_values
                    secrets_seen |= secret_values(self.store, password_link)
                if isinstance(spec, BrowserAccount) and spec.login:
                    for source_id in spec.login.sources():
                        secrets_seen |= credential_values(self.store.get("source:" + source_id, {}))
                        from .mailboxes import enrollment
                        try:
                            secrets_seen |= credential_values(enrollment(self.store, source_id))
                        except AccessError:
                            # An existing website session can still be read
                            # after its mailbox is disconnected. Recovery will
                            # stop before password submission if it is needed.
                            pass
                        source_account = config.code_sources[source_id].account
                        if source_account:
                            secrets_seen |= credential_values(self.store.get("connection:" + source_account, {}))
                if isinstance(spec, OAuthAccount):
                    data = self.oauth.read(account, op, config)
                elif isinstance(spec, BrowserAccount):
                    diagnostic_fingerprint = config.fingerprint(account)
                    # Only the earlier GitHub connector has its own owner diagnostics.
                    earlier = origin(spec.login_url) == "https://github.com" and not account.startswith("website-")
                    attention_callback = None if earlier else stopped
                    data = self.browser.read(account, op, spec, secret_values=secrets_seen,
                                             on_attention=attention_callback)
                else:
                    raise AccessError("DENIED", "unsupported_connector")
                # Catch permission revocation that occurred concurrently during an in-flight request.
                current = self.permit(principal, account, operation)
                if session is not None:
                    if current.fingerprint(account) != session["fingerprint"]:
                        raise AccessError("DENIED", "owner_configuration_changed")
                    if data != {"authenticated": True} or data["authenticated"] is not True:
                        raise AccessError("DENIED", "unconfirmed_browser_session")
                secrets_seen |= credential_values(self.store.get("connection:" + account, {}))
                self.store.audit(principal, account, operation, "operation_completed")
                return {"status": "COMPLETED", "account": account, "operation": operation,
                        **({"session_site": session["site"]} if session is not None else {}),
                        "environment": environment(spec, test_mode=config.test_mode),
                        "environment_source": "connector-configuration",
                        "data": redact(data, secrets_seen), "untrusted_data": True}
        except AccessError as exc:
            self.store.audit(principal, account, operation, "operation_blocked", exc.reason)
            return self.after_stop(exc, account, operation, diagnostic_fingerprint, attention)
        except Exception:
            self.store.audit(principal, account, operation, "operation_failed", "internal_error")
            return {"status": "RETRYABLE", "reason": "internal_error", "account": account}

    def submit(self, principal, request: TaskRequest):
        site = getattr(request, "session_site", None)
        if site is not None and len(request.steps) != 1:
            raise AccessError("DENIED", "single_session_check_required")
        # Read before the permission check: a removal between the two then ends this task.
        removals = {step.account: count for step in request.steps
                    if (count := self.store.get("website-removed:" + step.account))}
        steps = []
        for step in request.steps:
            config = self.permit(principal, step.account, step.operation)
            if site is None:
                steps.append(step.model_dump())
            else:
                fingerprint = self._check_session(principal, config, step.account, step.operation, site)
                # Old workers must refuse the step on rollback. The sentinel
                # cannot name a real operation, so it can never become a read.
                steps.append({"account": step.account, "operation": "@session",
                              "session": {"site": site, "operation": step.operation, "fingerprint": fingerprint}})
        with self.store.lock("submit:" + principal):
            with self.store.db() as db:
                existing = db.execute("SELECT id FROM jobs WHERE principal=? AND request_key=?",
                                      (principal, request.key)).fetchone()
                if existing:
                    job = self.store.get("job:" + existing[0])
                    if job["steps"] != steps:
                        raise AccessError("DENIED", "idempotency_key_conflict")
                    return self.task(principal, existing[0])
                count = db.execute("SELECT COUNT(*) FROM jobs WHERE principal=? AND status!='COMPLETED'",
                                   (principal,)).fetchone()[0]
                if count >= 1000:
                    raise AccessError("DENIED", "task_queue_limit")
                job_id = secrets.token_hex(16)
                job = {"id": job_id, "principal": principal, "steps": steps,
                       "completed": [], "status": "QUEUED", "created": time.time(), "attempts": 0,
                       "removals": removals}
                self.store.put("job:" + job_id, job, db=db)
                db.execute("INSERT INTO jobs(id,principal,request_key,status) VALUES (?,?,?,?)",
                           (job_id, principal, request.key, "QUEUED"))
        return self.task(principal, job_id)

    def task(self, principal, job_id):
        job = self.store.get("job:" + job_id)
        if not job or job["principal"] != principal:
            raise AccessError("DENIED", "unknown_task")
        for step in job["steps"]:
            if step["operation"] == "@session":
                session = step["session"]
                config = self.permit(principal, step["account"], session["operation"])
                self._unchanged(step["account"], session, config.fingerprint(step["account"]))
            else:
                self.permit(principal, step["account"], step["operation"])
        blocked = job.get("blocked")
        status = job["status"]
        if status in {"NEEDS_USER", "RUNNING"} and blocked and blocked.get("challenge"):
            # Project current owner action even between repair and the next tick.
            # Only the worker advances the saved task and checks the site again.
            pending = self.store.pending(blocked["account"])
            if pending:
                status = "NEEDS_USER"
                current = next((item for item in pending if item["id"] == blocked["challenge"]["id"]), pending[0])
                blocked = {**blocked, "challenge": self.challenge_view(current)}
                if "reason" in blocked:
                    blocked["reason"] = current["reason"]
            else:
                if status == "NEEDS_USER":
                    status = "QUEUED"
                blocked = None
        result = {"status": status, "task_id": job_id, "progress": len(job["completed"]),
                "total": len(job["steps"]), "results": [result_view(row) for row in job["completed"]],
                "blocked": blocked, "untrusted_data": True}
        health = self.worker_health.view()
        if status in {"QUEUED", "RUNNING", "RETRYABLE"} and health["status"] in {"RETRYING", "STOPPED"}:
            result["background_recovery"] = health
        return result

    def save_job(self, job, next_at=0):
        with self.store.db() as db:
            self.store.put("job:" + job["id"], job, db=db)
            db.execute("UPDATE jobs SET status=?,next_at=? WHERE id=?", (job["status"], next_at, job["id"]))

    def advance(self, job_id, *, scheduled=False):
        with self.store.lock("job:" + job_id, timeout=0):
            if scheduled:
                # Another worker may have deferred the retry since our batch scan.
                with self.store.db() as db:
                    due = db.execute("SELECT 1 FROM jobs WHERE id=? AND next_at<=?",
                                     (job_id, time.time())).fetchone()
                if not due:
                    return
            job = self.store.get("job:" + job_id)
            if not job or job["status"] in {"COMPLETED", "DENIED", "FAILED"}:
                return
            blocked = job.get("blocked")
            if scheduled and blocked and blocked.get("status") == "NEEDS_USER" and self.store.pending(blocked["account"]):
                self._resting.add(job_id)
                return
            job["status"] = "RUNNING"
            job.pop("blocked", None)
            self.save_job(job)
            while len(job["completed"]) < len(job["steps"]):
                step = job["steps"][len(job["completed"])]
                if job.get("removals", {}).get(step["account"], 0) != (self.store.get("website-removed:" + step["account"]) or 0):
                    # The owner removed this website later. Adding it again does not approve this task.
                    result = {"status": "DENIED", "reason": "unknown_account_or_operation", "account": step["account"]}
                elif step["operation"] == "@session":
                    session = step["session"]
                    result = self.run(job["principal"], step["account"], session["operation"], session=session)
                else:
                    result = self.run(job["principal"], step["account"], step["operation"])
                if result["status"] != "COMPLETED":
                    job["status"] = result["status"]
                    job["blocked"] = result
                    job["attempts"] += 1
                    delay = min(300, 2 ** min(job["attempts"], 8)) if result["status"] == "RETRYABLE" else 1
                    self.save_job(job, time.time() + delay)
                    return
                job["completed"].append(result)
                job["attempts"] = 0
                self.save_job(job)
            job["status"] = "COMPLETED"
            self.save_job(job)

    def tick(self):
        from .password_sync import due
        due(self.store)
        from .verification_recovery import recover
        recover(self.store)
        from .website import methods_ready
        methods_ready(self.store)
        if not 0 <= time.monotonic() - self._staged_checked < 30:
            from .password_import import discard_expired
            discard_expired(self.store)
            from .website import connect_waiting, finish_move, repeat_unclear
            finish_move(self.store)
            connect_waiting(self.store)
            repeat_unclear(self.store)
            self._staged_checked = time.monotonic()
        self.tick_schedules()
        with self.store.db() as db:
            settled = tuple(db.execute("SELECT COUNT(*), COUNT(resolved), MAX(resolved) FROM challenges").fetchone())
            # Rotate the bounded batch so paused sign-ins cannot monopolize it.
            jobs = db.execute("""
                SELECT rowid, id FROM jobs
                WHERE status IN ('QUEUED','RUNNING','NEEDS_USER','RETRYABLE') AND next_at<=?
                ORDER BY rowid<=?, rowid
            """, (time.time(), self._last_job_row)).fetchall()
        # A stopped task rests until something is settled. Opening each one every second costs power all day.
        if settled != self._settled or not 0 <= time.monotonic() - self._looked < 60:
            self._resting, self._settled, self._looked = set(), settled, time.monotonic()
        for row, job_id in [job for job in jobs if job[1] not in self._resting][:20]:
            self._last_job_row = row
            try:
                self.advance(job_id, scheduled=True)
            except AccessError:
                continue

    def tick_schedules(self):
        with self.store.lock("schedules", timeout=0):
            with self.store.db() as db:
                due = [dict(r) for r in db.execute("SELECT * FROM schedules WHERE enabled=1 AND next_at<=?", (time.time(),))]
            for schedule in due:
                details = self.store.get("schedule:" + schedule["id"])
                try:
                    self.submit(schedule["principal"], TaskRequest.model_validate({
                        "key": "schedule:" + schedule["id"] + ":" + str(int(schedule["next_at"])),
                        "steps": details["steps"],
                    }))
                    next_at = time.time() + schedule["interval"]
                    with self.store.db() as db:
                        db.execute("UPDATE schedules SET next_at=? WHERE id=?", (next_at, schedule["id"]))
                except AccessError:
                    with self.store.db() as db:
                        db.execute("UPDATE schedules SET enabled=0 WHERE id=?", (schedule["id"],))

    def audit(self, principal, limit=100):
        with self.store.db() as db:
            return {"status": "OK", "events": [dict(r) for r in db.execute(
                "SELECT * FROM audit WHERE principal=? ORDER BY id DESC LIMIT ?", (principal, min(limit, 100)))]}

    def metrics(self):
        with self.store.db() as db:
            challenges = db.execute("SELECT account,COUNT(*) count FROM challenges GROUP BY account").fetchall()
            counts = {r[0]: r[1] for r in db.execute("SELECT event,COUNT(*) FROM audit GROUP BY event")}
            jobs = {r[0]: r[1] for r in db.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status")}
        return {"unique_challenges_per_account": {r[0]: r[1] for r in challenges},
                "events": counts, "tasks": jobs}

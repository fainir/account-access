"""Websites an owner adds from a password export or by address.

Each one is a single exact HTTPS address with one login. An agent can ask only
whether it is signed in. Codes come from sources that belong to this website.
"""

import hashlib
import json
import random
import re
import time
from contextlib import ExitStack, suppress
from urllib.parse import urlsplit

from .errors import AccessError
from .factors import replace_source, source_mutation
from .models import BrowserAccount, BrowserOperation, CodeSource, Configuration, LoginFactor, LoginForm, origin
from .website_network import family, mail_domain, public, shared

POLICY = "website-v1"
PURPOSE = "website-login-code"
METHODS = ("email", "sms", "totp")
MAILBOX = "website-mailbox"
MOVED = "website-mailbox-moved"  # The choice that every earlier website already follows.
PHONE = "website-phone"  # One pairing that serves every website.
EARLIER = ("personal-namecheap",)  # Fixed connections from before. The website sign-in also handles their codes.
HANDLE = re.compile(r"website-[a-f0-9]{24}")
# Harel and Phoenix keep their own reviewed decisions.
EXCLUDED = ("harel-group.co.il", "fnx.co.il", "phoenix.co.il")
_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
_NOT_LOGIN = re.compile(r"sign.?up|regist|join|creat|reset|recover|forgot|change|settings|profile|checkout", re.IGNORECASE)
# Anyone can send mail from these, so they cannot stand for one website.
_MAIL_PROVIDERS = frozenset({"aol.com", "gmail.com", "gmx.com", "googlemail.com", "hotmail.com", "icloud.com", "live.com",
                             "mail.com", "me.com", "msn.com", "outlook.com", "proton.me", "protonmail.com", "yahoo.com"})
_CODE_MESSAGE = re.compile(r"\b(?:sign[- ]?in|log[- ]?in|code|passcode|otp|one[- ]time|verification)\b|קוד|כניסה", re.IGNORECASE)
_OTHER = re.compile(r"reset|recover|transfer|payment|purchase|withdraw|approve|authori[sz]|transaction|"
                    r"sign[- ]?up|register|תשלום|העברה|איפוס|שחזור|הרשמה", re.IGNORECASE)


def refuse(reason):
    raise AccessError("DENIED", reason)


def login_address(url, test_mode=False):
    """Keep only a public address and path. Queries in exports can hold private values."""
    if not isinstance(url, str) or not 0 < len(url) <= 4096 or not url.isascii() or not url.isprintable():
        raise ValueError("Expected a website address")
    parts = urlsplit(url)
    if not public(url, test_mode):
        raise ValueError("Expected a public HTTPS website")
    host = parts.hostname
    if (any(host == name or host.endswith("." + name) for name in EXCLUDED)
            or any(label.startswith("xn--") for label in host.split("."))):
        raise ValueError("This website needs its own support")
    path = parts.path or "/"
    if len(path) > 300 or _NOT_LOGIN.search(path) or re.search(r"[0-9a-fA-F]{16}|[^A-Za-z0-9/._~%:+-]", path):
        path = "/"  # The website's own sign-in link leads to its form.
    return origin(url) + path


def handle_for(login_url):
    return "website-" + hashlib.sha256(origin(login_url).encode()).hexdigest()[:24]


def profile(login_url, methods=(), hosts=(), test_mode=False):
    if login_address(login_url, test_mode) != login_url:
        raise ValueError("Expected a reviewed login address")
    site, handle = origin(login_url), handle_for(login_url)
    hosts = sorted(set(hosts) - {site})
    if any(not public(host, test_mode) or origin(host) != host for host in hosts) or not set(methods) <= set(METHODS):
        raise ValueError("Expected exact public addresses and known methods")
    # The form is found on the live page. These names are not page selectors.
    return handle, BrowserAccount(
        kind="browser", label=urlsplit(site).netloc, login_url=login_url, login_challenge=POLICY,
        login_hosts=hosts, javascript=True, ready_selector="website-signed-in",
        login=LoginForm(username_selector="", password_selector="", submit_selector="website-login-form",
                        factors={method: LoginFactor(code_selector="website-code", code_submit_selector="website-code-form",
                                                     code_source=handle + "-" + method) for method in sorted(set(methods))}),
        operations={"session": BrowserOperation(url=login_url, description="Confirm signed-in status only",
                                                session_only=True)})


def mail_source(source):
    """One mailbox and one sender domain. The message check is in email_codes."""
    return (source.kind in {"gmail", "imap"} and source.message_purpose == PURPOSE
            and isinstance(source.sender, str) and len(source.sender) <= 200 and bool(_DOMAIN.fullmatch(source.sender))
            and not shared(source.sender) and source.sender not in _MAIL_PROVIDERS
            and isinstance(source.recipient, str) and bool(re.fullmatch(r"[^\s<>@]+@[^\s<>@]+", source.recipient))
            and source.subject is None and source.template is None
            and (bool(source.account) and source.host is None if source.kind == "gmail"
                 else bool(source.host) and source.account is None))


def phone_source(source):
    """The paired phone and one website's address. The message check is in email_codes."""
    return (source.kind == "phone_relay" and source.message_purpose == PURPOSE and source.recipient == "paired-android-phone"
            and isinstance(source.sender, str) and bool(_DOMAIN.fullmatch(source.sender)) and not shared(source.sender)
            and all(getattr(source, name) is None for name in ("account", "subject", "template", "host")))


def message_source(sender, template):
    if (not isinstance(sender, str) or not 1 <= len(sender) <= 100 or not sender.isprintable()
            or sender.strip() != sender or not isinstance(template, str) or not 10 <= len(template) <= 500
            or not template.isprintable() or template.strip() != template or template.count("{code}") != 1
            or re.search(r"[{}]|\d{4}", template.replace("{code}", ""))
            or not _CODE_MESSAGE.search(template.replace("{code}", "")) or _OTHER.search(template)):
        raise ValueError("Expected a fixed login message")
    return CodeSource(kind="phone_relay", sender=sender, recipient="paired-android-phone", template=template)


def validate_configuration(config, account, spec):
    """Refuse edits that add scripts to other connectors, routes or shared codes."""
    factors = spec.login.factors if spec.login else {}
    if (account, spec) != profile(spec.login_url, factors, spec.login_hosts, config.test_mode):
        raise ValueError("An added website requires its fixed profile")
    for method, factor in factors.items():
        source = config.code_sources.get(factor.code_source)
        valid = source is not None and (
            source == CodeSource(kind="totp") if method == "totp"
            else mail_source(source) if method == "email"
            else phone_source(source) or source == message_source(source.sender, source.template))
        shared = any(other != account and isinstance(item, BrowserAccount) and item.login
                     and factor.code_source in item.login.sources() for other, item in config.accounts.items())
        if not valid or shared:
            raise ValueError("An added website requires its own verification source")


def spec_origins(spec):
    urls = [operation.url for operation in spec.operations.values()]
    if isinstance(spec, BrowserAccount):
        urls += [spec.login_url, *spec.password_import_origins, *spec.login_post_urls]
    else:
        urls += [spec.authorization_url, spec.token_url, *spec.api_origins]
    return {origin(url) for url in urls}


def used_origins(config):
    """Existing connectors keep their own reviewed rules."""
    from .catalog import entries
    return set().union(*map(spec_origins, [*entries().values(), *config.accounts.values()]))


def offer(url, config, used):
    """An export row's own login page, for the owner to approve. Nothing is saved."""
    try:
        login_url = login_address(url, config.test_mode)
    except ValueError:
        return None
    return None if origin(login_url) in used else login_url


def register(store, data):
    """Save one address. This visits nothing. Only an earlier connection the owner names brings its login."""
    from .standard_site import _occupied
    if (not isinstance(data, dict) or set(data) - {"earlier"} != {"login_url", "consent"} or data["consent"] is not True
            or "earlier" in data and data["earlier"] not in EARLIER):
        refuse("unsupported_website")
    config = store.config()
    try:
        login_url = login_address(data["login_url"], config.test_mode)
        handle, spec = profile(login_url, test_mode=config.test_mode)
    except ValueError:
        refuse("unsupported_website")
    if "earlier" in data:
        return _take_over(store, data["earlier"], login_url)
    with store.lock("catalog"):
        config = store.config()
        if origin(login_url) in used_origins(config):
            refuse("standard_site_in_use")
        with store.db() as db:
            if handle in config.accounts or _occupied(db, handle, [handle + "-" + method for method in METHODS]):
                refuse("standard_site_in_use")
        config.accounts[handle] = spec
        store.configure(Configuration.model_validate(config.model_dump()))
    return {"status": "ADDED", "account": handle, "login_url": login_url}


def movable(store, config, account):
    """The login page of an earlier fixed connection whose saved login can move to the website sign-in."""
    spec = config.accounts.get(account) if account in EARLIER else None
    if (isinstance(spec, BrowserAccount) and spec.login and not spec.login.sources()
            and spec.login.credential_ready(store.get("credential:" + account) or {})
            and not store.get("password-link:" + account)):  # A password manager that keeps it current needs a new link.
        return spec.login_url
    return None


def _take_over(store, account, login_url):
    """Move the login of an earlier fixed connection to the website sign-in the owner just approved.

    An AI that could use the earlier connection may ask this website for one thing: whether it is signed in.
    The website sees nothing now, and no older request can continue on the new entry.
    """
    from .standard_site import _occupied
    with ExitStack() as held:
        for key in ["account:" + account, "browser-session:" + account, "catalog", "schedules"]:
            held.enter_context(store.lock(key))
        config = store.config()
        current = movable(store, config, account)
        if current is None or origin(login_url) != origin(current):
            refuse("standard_site_in_use")
        fingerprint, saved = config.fingerprint(account), store.get("credential:" + account)
        del config.accounts[account]
        handle, spec = profile(login_url, test_mode=config.test_mode)
        with store.db() as db:
            if origin(login_url) in used_origins(config) or _occupied(db, handle, [handle + "-" + method for method in METHODS]):
                refuse("standard_site_in_use")
        config.accounts[handle] = spec
        updated = Configuration.model_validate(config.model_dump())
        with store.configuring(updated) as db:
            db.execute("BEGIN IMMEDIATE")  # A permission the owner removes at this moment never comes back.
            allowed = db.execute("SELECT principal, MIN(expires) FROM grants "
                                 "WHERE account=? AND fingerprint=? AND (expires IS NULL OR expires>?) GROUP BY principal",
                                 (account, fingerprint, time.time())).fetchall()
            _erase(store, account, [], db)
            store.put("credential:" + handle, {key: saved[key] for key in ("username", "password")}, db=db)
            db.executemany("INSERT INTO grants VALUES (?,?,?,?,?)",
                           [(principal, handle, "session", updated.fingerprint(handle), expires) for principal, expires in allowed])
    store.audit("owner", handle, "", "website_took_over")
    return {"status": "ADDED", "account": handle, "login_url": login_url}


def finish_move(store):
    """A power cut in the middle of a move leaves the login behind, without its entry. Give it to the website the owner chose.

    Its permission does not follow, so the owner reviews that again.
    """
    from .catalog import NAMECHEAP_LOGIN
    account, handle = EARLIER[0], handle_for(NAMECHEAP_LOGIN)

    def interrupted():
        accounts = store.config().accounts
        return store.get("credential:" + account) if account not in accounts and handle in accounts else None

    if interrupted():
        with ExitStack() as held:
            for key in ["account:" + account, "catalog", "schedules"]:  # The order a move uses.
                held.enter_context(store.lock(key))
            if saved := interrupted():
                with store.db() as db:
                    _erase(store, account, [], db)
                    if not store.get("credential:" + handle):
                        store.put("credential:" + handle, {key: saved[key] for key in ("username", "password")}, db=db)


def _account(config, data, fields):
    if (not isinstance(data, dict) or set(data) != {"account", "consent"} | fields or data["consent"] is not True
            or not isinstance(data["account"], str) or not HANDLE.fullmatch(data["account"])):
        refuse("unsupported_website")
    spec = config.accounts.get(data["account"])
    if not isinstance(spec, BrowserAccount) or spec.login_challenge != POLICY:
        refuse("unsupported_website")
    return data["account"], spec


def _publish(store, previous, updated, account, db):
    """Carry the owner's existing permissions to the change they just approved."""
    before, after = previous.fingerprint(account), updated.fingerprint(account)
    db.execute("UPDATE grants SET fingerprint=? WHERE account=? AND fingerprint=?", (after, account, before))
    for prefix in ("connection:", "password-link:", "password-sync-hint:"):
        row = db.execute("SELECT value FROM records WHERE id=?", (prefix + account,)).fetchone()
        value = store.unseal(prefix + account, row[0]) if row else None
        if isinstance(value, dict) and value.get("fingerprint") == before:
            store.put(prefix + account, {**value, "fingerprint": after}, db=db)
    # A request that waits for this change continues, so the agent does not have to ask again.
    earlier = store.get("website-carried:" + account) or {}
    known = earlier.get("before", []) if earlier.get("after") == before else []
    store.put("website-carried:" + account, {"before": [*known, before][-20:], "after": after}, db=db)


def carried(store, account, fingerprint, current):
    """Whether only owner-approved changes separate a waiting request from the current website."""
    record = store.get("website-carried:" + account) or {}
    return record.get("after") == current and fingerprint in record.get("before", [])


def connect_method(store, data, *, choice=None):
    """Add one code source to one website after the owner reviews it, or through their one choice for every website."""
    method = data.get("method") if isinstance(data, dict) else None
    fields = {"totp": set(), "sms": set() if choice == PHONE else {"sender", "template"},
              "email": {"mailbox", "sender"}}.get(method)
    if fields is None:
        refuse("unsupported_website")
    account, _ = _account(store.config(), data, fields | {"method"})
    source_id = account + "-" + method
    with ExitStack() as held:
        for key in ["account:" + account, "catalog", "mailbox-profiles"]:
            held.enter_context(store.lock(key, timeout=2))
        held.enter_context(source_mutation(store, source_id))
        previous = store.config()
        _, spec = _account(previous, data, fields | {"method"})
        if choice == PHONE:
            from .phone import connected
            if not connected(store) or method in spec.login.factors:
                refuse("website_phone_changed")
        elif choice is not None and (store.get(MAILBOX) != choice or not _follows_choice(store, account, spec, choice)):
            refuse("website_mailbox_changed")
        credential = None
        if method == "email":
            from .device_email_setup import _profile
            mailbox = _profile(store, data["mailbox"])
            common = {"recipient": mailbox["username"], "sender": data["sender"], "message_purpose": PURPOSE}
            gmail = mailbox.get("kind") == "gmail"
            definition = ({"kind": "gmail", "account": mailbox["account"], **common} if gmail
                          else {"kind": "imap", "host": mailbox["host"], "port": mailbox["port"], **common})
            credential = ({"enabled": True, "gmail_mailbox": data["mailbox"], "gmail_generation": mailbox["generation"],
                           "gmail_authorization": mailbox["authorization_id"]} if gmail
                          else {"enabled": True, "mailbox": data["mailbox"]})
            if choice is not None:
                credential["website_choice"] = choice["exact"]
        elif choice == PHONE:
            credential = {"enabled": True}
        try:
            source = (CodeSource(kind="totp") if method == "totp"
                      else CodeSource(kind="phone_relay", message_purpose=PURPOSE, sender=mail_domain(spec.login_url),
                                      recipient="paired-android-phone") if choice == PHONE
                      else message_source(data["sender"], data["template"]) if method == "sms"
                      else CodeSource(**definition))
        except ValueError:
            refuse("invalid_login_message" if method == "sms" else "invalid_login_sender")
        if method == "sms" and choice != PHONE:
            from .email_codes import leaves_phone
            if not leaves_phone(source.template.replace("{code}", "482913")):
                refuse("invalid_login_message")
        if method == "sms" and choice != PHONE and any(
                key != source_id and item.kind == "phone_relay" and item.sender == source.sender
                and item.template == source.template for key, item in previous.code_sources.items()):
            refuse("standard_source_in_use")
        updated = previous.model_copy(deep=True)
        changed = updated.code_sources.get(source_id) != source
        updated.code_sources[source_id] = source
        _, updated.accounts[account] = profile(spec.login_url, {*spec.login.factors, method}, spec.login_hosts,
                                               previous.test_mode)
        updated = Configuration.model_validate(updated.model_dump())
        with store.configuring(updated) as db:
            _publish(store, previous, updated, account, db)
            if credential:
                replace_source(store, source_id, credential, db=db)
            elif (changed and source_id in previous.code_sources
                    or method == "sms" and (store.get("source:" + source_id) or {}).get("enabled") is False):
                # A changed SMS filter needs a phone again. Saving it is also the owner's yes after an earlier no.
                replace_source(store, source_id, None if method == "sms" else {"enabled": False}, db=db)
                store.put("phone-pair:" + source_id, None, db=db)
    if method == "sms" and choice is None:
        from .phone import serve_approved
        serve_approved(store)
        methods_ready(store, phone=True, only=account)
    store.audit("service" if choice else "owner", account, "", "website_method_connected", method)
    return {"status": "CONNECTED" if credential else "SAVED", "account": account, "source": source_id}


def with_authenticator(config, accounts):
    """The configuration in which these websites also use an authenticator key. Nothing is saved here."""
    updated = config.model_copy(deep=True)
    for account in accounts:
        spec = config.accounts[account]
        updated.code_sources[account + "-totp"] = CodeSource(kind="totp")
        _, updated.accounts[account] = profile(spec.login_url, {*spec.login.factors, "totp"}, spec.login_hosts, config.test_mode)
    return Configuration.model_validate(updated.model_dump())


def authenticator_ready(store, accounts):
    """Continue the websites that asked for a code, now that a key is connected.

    Such a website has already accepted the password. A later "unconfirmed" stop only says that the
    password was not typed again, so it ends too.
    """
    with store.db() as db:
        for account in accounts:
            asked = db.execute("SELECT MIN(created) FROM challenges WHERE account=? AND resolved IS NULL "
                               "AND reason IN ('website_code_method_unknown','browser_totp_required')", (account,)).fetchone()[0]
            if asked is not None:
                db.execute("UPDATE challenges SET resolved=? WHERE account=? AND resolved IS NULL AND created>=? "
                           "AND reason IN ('website_code_method_unknown','browser_totp_required','website_sign_in_unconfirmed')",
                           (time.time(), account, asked))
    methods_ready(store)


def _exact(store, ident):
    """One mailbox as the owner chose it. Another address, server or authorization needs a new choice."""
    from .device_email_setup import _profile
    mailbox = _profile(store, ident)
    parts = [ident, mailbox["username"].lower(), *(mailbox.get(key) for key in ("host", "port", "authorization_id"))]
    if mailbox.get("kind") == "gmail":
        parts.append(mailbox["generation"])
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def choice_ended(store, credential):
    """Whether a code source came from the owner's one choice, and that choice no longer stands."""
    choice = credential.get("website_choice")
    return choice is not None and (store.get(MAILBOX) or {}).get("exact") != choice


def _follows_choice(store, account, spec, choice):
    """Only a website without its own email method, or with an earlier shared one, follows the choice."""
    factor = spec.login.factors.get("email")
    earlier = (store.get("source:" + factor.code_source) or {}).get("website_choice") if factor else None
    return factor is None or earlier not in (None, choice["exact"])


def _choice_works(store, spec):
    """Whether this website's codes come from the owner's one choice, and its mailbox can be read now."""
    from .mailboxes import enrollment
    source_id = spec.login.factors["email"].code_source
    try:
        return "website_choice" in (store.get("source:" + source_id) or {}) and enrollment(store, source_id).get("enabled") is True
    except AccessError:
        return False


def choose_mailbox(store, data):
    """One approval for the emailed codes of every added website. Each still accepts only its own sender.

    Every website connected this way checks the choice whenever it reads mail, so ending it ends all of them at once.
    """
    if not isinstance(data, dict) or set(data) != {"mailbox", "consent"} or data["consent"] is not True:
        refuse("unsupported_website")
    chosen = data["mailbox"]
    with store.lock("mailbox-profiles", timeout=2):
        if chosen is not None and all(item["id"] != chosen for item in mailboxes(store)):
            refuse("mailbox_not_connected")
        store.put(MAILBOX, {"id": chosen, "exact": _exact(store, chosen)} if chosen else None)
        store.put(MOVED, None)
    store.audit("owner", "", "", "website_mailbox_chosen" if chosen else "website_mailbox_cleared")
    connect_waiting(store)
    methods_ready(store)  # A website that used this mailbox before is ready again.
    return {"status": "CONNECTED" if chosen else "DISCONNECTED"}


def _choice(store):
    choice = store.get(MAILBOX)
    try:
        return choice if choice and _exact(store, choice["id"]) == choice["exact"] else None
    except AccessError:
        return None


def chosen_mailbox(store):
    return (_choice(store) or {}).get("id")


def connect_chosen_mailbox(store, account):
    """Give a website its email codes when its sign-in asks for one. True when the sign-in can continue."""
    spec, choice = store.config().accounts.get(account), _choice(store)
    if (choice is None or not isinstance(spec, BrowserAccount) or spec.login_challenge != POLICY
            or not _follows_choice(store, account, spec, choice)):
        return False
    try:
        connect_method(store, {"account": account, "method": "email", "mailbox": choice["id"],
                               "sender": mail_domain(spec.login_url), "consent": True}, choice=choice)
    except AccessError:
        return False  # The owner can still choose another sender for this website.
    methods_ready(store)
    return not store.pending(account)


def connect_phone(store, account):
    """Give a website its text message codes when its sign-in asks for one. True when the sign-in can continue."""
    try:
        connect_method(store, {"account": account, "method": "sms", "consent": True}, choice=PHONE)
    except AccessError:
        return False  # The owner can still review this website's exact message.
    methods_ready(store)
    return not store.pending(account)


def _stopped(store, kind):
    with store.db() as db:
        return {row[0] for row in db.execute(
            "SELECT DISTINCT account FROM challenges WHERE resolved IS NULL AND kind=? AND reason=? AND account LIKE 'website-%'",
            (kind, "browser_" + kind + "_required"))}


def connect_waiting(store, seconds=5):
    """Connect websites that stopped for a code or used an earlier mailbox. The worker continues with the rest."""
    from .phone import connected
    until = time.monotonic() + seconds
    if connected(store):
        stopped = sorted(_stopped(store, "sms"))
        for account in random.sample(stopped, len(stopped)):
            if time.monotonic() > until:
                break
            connect_phone(store, account)
    choice = _choice(store)
    if choice is None:
        return
    waiting = _stopped(store, "email")
    moving = set()
    if store.get(MOVED) != choice["exact"]:
        with store.reading():
            moving = {account for account, spec in store.config().accounts.items()
                      if isinstance(spec, BrowserAccount) and spec.login_challenge == POLICY and "email" in spec.login.factors
                      and _follows_choice(store, account, spec, choice)}
        if not moving:
            with suppress(AccessError), store.lock("mailbox-profiles", timeout=0):  # If it is busy, look again next time.
                if store.get(MAILBOX) == choice:
                    store.put(MOVED, choice["exact"])
    waiting |= moving
    waiting = random.sample(sorted(waiting), len(waiting))  # One that cannot be connected must not hold up the others.
    for account in waiting:
        if time.monotonic() > until:
            break
        connect_chosen_mailbox(store, account)


def approve_address(store, data):
    """Let one more exact address receive this website's login."""
    account, _ = _account(store.config(), data, {"address"})
    with store.lock("account:" + account, timeout=2), store.lock("catalog", timeout=2):
        previous = store.config()
        _, spec = _account(previous, data, {"address"})
        review = store.get("website-review:" + account) or {}
        address = data["address"]
        # The app can approve only the address a stopped sign-in reported.
        if not isinstance(address, str) or review.get("address") != address:
            refuse("website_address_changed")
        updated = previous.model_copy(deep=True)
        try:
            _, updated.accounts[account] = profile(spec.login_url, spec.login.factors, {*spec.login_hosts, address},
                                                   previous.test_mode)
            updated = Configuration.model_validate(updated.model_dump())
        except ValueError:
            refuse("unsupported_website")
        with store.configuring(updated) as db:
            _publish(store, previous, updated, account, db)
            store.put("website-review:" + account, None, db=db)
            store.resolve_login(account, db=db)
    store.audit("owner", account, "", "website_address_approved")
    return {"status": "APPROVED", "account": account, "address": address}


def remove(store, data):
    """Delete a website the owner added: its login, session, codes, AI permission and entry.

    Two records stay. The time of the last sign-in, so adding the website again cannot skip the wait between
    attempts, and the number of removals, so an older task can never sign in to a website that was added again.
    """
    with ExitStack() as held:
        account, _ = _account(store.config(), data, set())
        for key in ["account:" + account, "browser-session:" + account, "catalog", "schedules"]:
            held.enter_context(store.lock(key))
        updated = store.config().model_copy(deep=True)
        _, spec = _account(updated, data, set())
        sources = sorted(spec.login.sources())
        for source in sources:
            held.enter_context(source_mutation(store, source))
            del updated.code_sources[source]
        del updated.accounts[account]
        updated = Configuration.model_validate(updated.model_dump())
        # Secrets and permission go first. The entry remains if this stops, so the owner can repeat it.
        with store.db() as db:
            _erase(store, account, sources, db)
        store.configure(updated)
    store.audit("owner", account, "", "website_removed")
    return {"status": "REMOVED", "account": account}


def _erase(store, account, sources, db):
    """Delete what is saved for one account. Its entry, last sign-in time and number of removals stay."""
    records = [prefix + account for prefix in ("credential:", "connection:", "password-link:", "password-sync-hint:",
                                               "browser-session-request:", "browser-diagnostics:", "website-review:",
                                               "website-attempt:", "website-unresponsive:", "website-carried:")]
    records += [prefix + source for source in sources for prefix in (
        "source:", "source-generation:", "code-window:", "mailbox-health:", "phone-pair:", "phone-delivery:")]
    db.execute("PRAGMA secure_delete=ON")
    db.executemany("DELETE FROM records WHERE id=?", ((key,) for key in records))
    db.execute("DELETE FROM records WHERE id IN (SELECT 'source-recovery:' || id FROM challenges WHERE account=?)", (account,))
    # An export the owner opened but has not imported can hold this login too.
    db.execute("DELETE FROM records WHERE id LIKE 'password-import:%' OR id LIKE 'authenticator-import:%'")
    db.execute("DELETE FROM grants WHERE account=?", (account,))
    for (ident,) in db.execute("SELECT id FROM schedules WHERE enabled=1").fetchall():
        steps = (store.get("schedule:" + ident) or {}).get("steps", [])
        if any(step["account"] == account for step in steps):
            db.execute("UPDATE schedules SET enabled=0 WHERE id=?", (ident,))
    count_removal(store, account, db)
    db.execute("UPDATE challenges SET resolved=? WHERE account=? AND resolved IS NULL", (time.time(), account))


def count_removal(store, account, db):
    """No request made before a removal may ever sign in to the same website added again."""
    db.execute("DELETE FROM records WHERE id=?", ("website-carried:" + account,))
    store.put("website-removed:" + account, (store.get("website-removed:" + account) or 0) + 1, db=db)


def password_changed(account, db, now):
    """A different saved login repairs only a refused username or password."""
    db.execute("UPDATE challenges SET resolved=? WHERE account=? AND resolved IS NULL "
               "AND kind='login' AND reason IN ('website_sign_in_rejected','website_username_not_accepted')", (now, account))


def reviewed(store, account, stops):
    """The owner saw these stops and wants one more sign-in. A newer stop stays, with its own reason."""
    with store.db() as db:
        db.executemany("UPDATE challenges SET resolved=? WHERE id=? AND account=? AND resolved IS NULL",
                       [(time.time(), stop, account) for stop in stops])
    for stop in store.pending(account):
        raise AccessError("NEEDS_USER", stop["reason"], stop["kind"])


def methods_ready(store, *, phone=False, only=None):
    """Continue a stopped sign-in once the code source it asked for is connected.

    The website still decides. This only ends the setup stop for that method.
    A stop for the phone itself ends once, when a phone answers or the owner
    saves a message. Checking it all the time could repeat a sign-in without end.
    """
    from .standard_site import missing_factor
    with store.db() as db:
        waiting = db.execute("SELECT id,account,kind,reason FROM challenges WHERE resolved IS NULL AND kind IN ('email','sms','totp') "
                             "AND (reason='browser_' || kind || '_required' OR reason='mailbox_not_connected' "
                             "OR (? AND kind='sms' AND reason IN ('phone_not_paired','login_code_not_received'))) "
                             "AND account LIKE 'website-%'", (phone,)).fetchall()
    config = store.config() if waiting else None
    for challenge in waiting:
        if only not in (None, challenge["account"]):
            continue
        spec = config.accounts.get(challenge["account"])
        if (not isinstance(spec, BrowserAccount) or spec.login_challenge != POLICY
                or challenge["kind"] not in spec.login.factors or missing_factor(store, spec)
                or challenge["reason"] == "mailbox_not_connected" and not _choice_works(store, spec)):
            continue
        with store.db() as db:
            db.execute("UPDATE challenges SET resolved=? WHERE id=? AND resolved IS NULL", (time.time(), challenge["id"]))
        store.audit("service", challenge["account"], "", "website_method_ready", challenge["kind"])


def repeat_unclear(store):
    """Give the unclear stops of an earlier version their one repeat. Later stops have already used it, or may not."""
    from .website_login import IN_DOUBT
    with store.db() as db:
        waiting = db.execute("SELECT id, account FROM challenges WHERE resolved IS NULL AND account LIKE 'website-%' "
                             "AND reason='website_sign_in_unconfirmed'").fetchall()
    for ident, account in waiting:
        doubt = store.get(IN_DOUBT + account)
        if not doubt or "repeated" in doubt:
            continue
        try:
            with store.lock("account:" + account, timeout=0), store.db() as db:
                if store.get(IN_DOUBT + account) == doubt:
                    store.put(IN_DOUBT + account, {**doubt, "repeated": True}, db=db)
                    db.execute("UPDATE challenges SET resolved=? WHERE id=? AND resolved IS NULL", (time.time(), ident))
        except AccessError:
            continue  # This website is in use. Look again later.


def mailboxes(store):
    """Mailboxes the owner already connected and checked, for one website's codes."""
    from .harel_setup import available
    from .mailbox_oauth import profiles
    return [*available(store), *({key: item[key] for key in ("id", "label", "recipient")} for item in profiles(store))]


def owner_view(store, account, spec):
    """What the setup screen may offer next. No page content or saved value."""
    if spec.login_challenge != POLICY:
        return {}
    review = store.get("website-review:" + account) or {}
    address = review.get("address")
    from .phone import paired
    ended = [kind for kind, factor in spec.login.factors.items()
             if kind == "email" and choice_ended(store, store.get("source:" + factor.code_source) or {})
             or kind == "sms" and (store.get("source:" + factor.code_source) or {}).get("enabled") is True
             and not paired(store, factor.code_source)]
    return {"website": True, "login_url": spec.login_url, "methods": sorted(set(spec.login.factors) - set(ended)),
            "approved_addresses": [origin(spec.login_url), *spec.login_hosts],
            "suggested_sender": family(spec.login_url),
            # The page chose this address. Say plainly when it is not the same website.
            **({"address_to_review": address, "address_is_related": family(address) == family(spec.login_url)}
               if isinstance(address, str) else {})}

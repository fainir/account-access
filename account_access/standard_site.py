"""Owner-approved, script-free sign-in with fixed routes and no account data reads."""

from hashlib import sha256
from contextlib import ExitStack
import re

from .email_codes import leaves_phone
from .errors import AccessError
from .models import BrowserAccount, BrowserOperation, CodeSource, Configuration, LoginFactor, LoginForm, origin

POLICY = "standard-v1"
ADDED = frozenset({POLICY, "website-v1"})  # Every kind of website the owner can add.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"(?:{_LABEL}\.)+[a-z]{{2,63}}")
_RESERVED = ("localhost", "local", "localdomain", "internal", "intranet", "corp", "test",
             "invalid", "onion", "alt", "arpa", "example", "lan", "home", "harel-group.co.il",
             "fnx.co.il", "phoenix.co.il")
_BUTTON = "button[type=submit]:not([form],[formaction],[formmethod],[formtarget],[formenctype])"
_FORM = "form[method=post i]:not([target],[enctype])"
_SIGN_IN = re.compile(r"\b(?:sign[- ]?in|log[- ]?in)\b|כניסה", re.IGNORECASE)
_OTHER = re.compile(r"reset|recover|transfer|payment|purchase|withdraw|approve|authori[sz]|transaction|"
                    r"sign[- ]?up|register|change|verify your (?:phone|email)|תשלום|העברה|איפוס|שחזור", re.IGNORECASE)


def _host(website, test_mode):
    if isinstance(website, str) and len(website) <= 108:
        host = website.removeprefix("https://")
        if (website.startswith("https://") and _HOST.fullmatch(host)
                and not any(label.startswith("xn--") for label in host.split("."))
                and not any(host == name or host.endswith("." + name) for name in _RESERVED)):
            return host
        port = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})", website)
        if test_mode and port and int(port[1]) <= 65535:
            return website.removeprefix("http://")
    raise ValueError("Expected a single HTTPS website")


def _message(sender, template):
    if (not isinstance(sender, str) or not 1 <= len(sender) <= 100
            or not sender.isprintable() or sender.strip() != sender
            or not isinstance(template, str) or not 10 <= len(template) <= 500
            or not template.isprintable() or template.strip() != template
            or template.count("{code}") != 1 or re.search(r"[{}]|\d{4}", template.replace("{code}", ""))
            or not _SIGN_IN.search(template) or _OTHER.search(template)):
        raise ValueError("Expected a fixed sign-in message")
    return CodeSource(kind="phone_relay", sender=sender, recipient="paired-android-phone", template=template)


def _profile(website, method, test_mode):
    host = _host(website, test_mode)
    handle = "standard-" + sha256(website.encode()).hexdigest()[:24]
    login, status = website + "/login", website + "/account"
    start = _FORM + "[action='/login'] "
    password = start + "input[type=password][autocomplete=current-password][name]:not([form])"
    challenges, factors = {"login": password}, {}
    extra = []
    if method != "password":
        form = _FORM + f"[action='/login/{method}'] "
        code = form + "input:is([type=text],[type=tel],[type=number],:not([type]))[autocomplete=one-time-code][name]:not([form])"
        factors[method] = LoginFactor(code_selector=code, code_submit_selector=form + _BUTTON,
                                      code_source=handle + "-" + method)
        challenges[method] = code
        extra.append(login + "/" + method)
    return handle, BrowserAccount(
        kind="browser", label=host, login_url=login, login_challenge=POLICY,
        login=LoginForm(username_selector=start + "input:is([type=email],[type=text],:not([type]))[autocomplete=username][name]:not([form])",
                        password_selector=password, submit_selector=start + _BUTTON, factors=factors),
        challenge_selectors=challenges, read_resources=[login], login_resources=[status, *extra],
        login_post_urls=[login, *extra],
        ready_selector="nav:has(a[href='/account']) " + _FORM + "[action='/logout'] " + _BUTTON,
        operations={"session": BrowserOperation(url=status, description="Confirm signed-in status only", session_only=True)})


def validate_configuration(config, account, spec):
    """Reject later edits to the routes, use of scripts or reuse of another site's source."""
    factors = spec.login.factors if spec.login else {}
    method = next(iter(factors), "password")
    if method not in ("password", "totp", "sms") or (account, spec) != _profile(
            origin(spec.login_url), method, config.test_mode):
        raise ValueError("Standard sign-in requires the fixed form and status page")
    if factors:
        source_id = factors[method].code_source
        source = config.code_sources.get(source_id)
        if (not source or source != (CodeSource(kind="totp") if method == "totp" else
                                     _message(source.sender, source.template))
                or any(other != account and isinstance(item, BrowserAccount) and item.login
                       and source_id in item.login.sources() for other, item in config.accounts.items())):
            raise ValueError("Standard sign-in requires a dedicated verification source")


def missing_factor(store, spec):
    """An unfinished setup has no website challenge or resumable submission."""
    if isinstance(spec, BrowserAccount) and spec.login_challenge in ADDED:
        for kind, factor in spec.login.factors.items():
            key = factor.code_source
            credential = store.get("source:" + key) or {}
            if kind == "email":
                # Its mailbox is checked when a sign-in starts.
                from .website import choice_ended
                if credential.get("enabled") is not True or choice_ended(store, credential):
                    return "mailbox_not_connected"
            elif kind == "sms":
                from .phone import paired
                if credential.get("enabled") is not True or not paired(store, key):
                    return "phone_not_paired"
            elif not credential.get("seed") or credential.get("enabled") is False:
                return "authenticator_not_enrolled"
    return None


def _occupied(db, handle, sources):
    keys = ["credential:" + handle, "connection:" + handle, "password-link:" + handle]
    keys.extend(prefix + key for key in sources for prefix in ("source:", "phone-pair:", "source-generation:"))
    return bool(db.execute("SELECT 1 FROM grants WHERE account=?", (handle,)).fetchone()
                or db.execute("SELECT 1 FROM challenges WHERE account=? AND resolved IS NULL", (handle,)).fetchone()
                or any(db.execute("SELECT 1 FROM records WHERE id=?", (key,)).fetchone() for key in keys))


def removable(store, handle, spec):
    with store.db() as db:
        return not _occupied(db, handle, spec.login.sources())


def remove(store, data):
    """Correct an unused profile. Never detach saved credentials, grants or factors."""
    from .factors import source_mutation
    if (not isinstance(data, dict) or set(data) != {"account", "consent"} or data["consent"] is not True
            or not isinstance(data["account"], str) or not re.fullmatch("(?:standard|website)-[a-f0-9]{24}", data["account"])):
        raise AccessError("DENIED", "unsupported_standard_site")
    handle = data["account"]
    with store.lock("account:" + handle), store.lock("catalog"), ExitStack() as held:
        config = store.config()
        profile = config.accounts.get(handle)
        if not isinstance(profile, BrowserAccount) or profile.login_challenge not in ADDED:
            raise AccessError("DENIED", "unsupported_standard_site")
        for key in profile.login.sources():
            held.enter_context(source_mutation(store, key))
        with store.db() as db:
            db.execute("BEGIN IMMEDIATE")
            if _occupied(db, handle, profile.login.sources()):
                raise AccessError("DENIED", "standard_site_in_use")
            del config.accounts[handle]
            for key in profile.login.sources():
                del config.code_sources[key]
            if handle.startswith("website-"):
                from .website import count_removal
                count_removal(store, handle, db)
            store.configure(Configuration.model_validate(config.model_dump()))
    return {"status": "REMOVED"}


def register(store, data):
    """No requests, credentials, grants or agent-controlled destinations during setup."""
    from .catalog import entries

    if (not isinstance(data, dict) or data.get("consent") is not True
            or data.get("method") not in ("password", "sms", "totp")):
        raise AccessError("DENIED", "unsupported_standard_site")
    method = data["method"]
    if set(data) != {"website", "method", "consent"} | ({"sender", "template"} if method == "sms" else set()):
        raise AccessError("DENIED", "unsupported_standard_site")
    with store.lock("catalog"):
        config = store.config()
        try:
            handle, profile = _profile(data["website"], method, config.test_mode)
        except ValueError:
            raise AccessError("DENIED", "unsupported_standard_site") from None
        for spec in [*entries().values(), *config.accounts.values()]:
            urls = [op.url for op in spec.operations.values()]
            if isinstance(spec, BrowserAccount):
                urls.extend([spec.login_url, *spec.password_import_origins, *spec.login_post_urls])
            else:
                urls.extend([spec.authorization_url, spec.token_url, *spec.api_origins])
            if any(origin(url) == data["website"] for url in urls):
                raise AccessError("DENIED", "standard_site_in_use")
        with store.db() as db:
            if handle in config.accounts or _occupied(db, handle, ()):
                raise AccessError("DENIED", "standard_site_in_use")
            if method != "password":
                key = handle + "-" + method
                if (key in config.code_sources or db.execute("SELECT 1 FROM records WHERE id IN (?,?,?)",
                        ("source:" + key, "phone-pair:" + key, "source-generation:" + key)).fetchone()):
                    raise AccessError("DENIED", "standard_source_in_use")
                try:
                    source = _message(data["sender"], data["template"]) if method == "sms" else CodeSource(kind="totp")
                except ValueError:
                    raise AccessError("DENIED", "invalid_login_message") from None
                if method == "sms" and not leaves_phone(source.template.replace("{code}", "482913")):
                    raise AccessError("DENIED", "invalid_login_message")
                if method == "sms" and any(item.kind == "phone_relay" and item.sender == source.sender
                                           and item.template == source.template for item in config.code_sources.values()):
                    raise AccessError("DENIED", "standard_source_in_use")
                config.code_sources[key] = source
        config.accounts[handle] = profile
        store.configure(Configuration.model_validate(config.model_dump()))
    if method == "sms":
        from .phone import serve_approved
        serve_approved(store)
    return {"status": "ADDED", "account": handle}

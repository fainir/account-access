"""Sign in to a website its owner added, and prove it with a side-by-side check.

The page chooses only which visible fields to use. This module checks the
address before each value is typed and stops on anything it does not know.
"""

import os
import signal
import threading
import time
from contextlib import ExitStack, contextmanager
from urllib.parse import urlsplit, urlunsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

from .errors import AccessError
from .models import origin
from .website_form import LOADING, SIGN_IN, Form, find
from .website_network import NO, UNANSWERED, WebsiteNetwork, public

LOAD_SECONDS = 15
RESULT_SECONDS = 20
STEP_MS = 10_000  # For one click or field. Only a covered or missing one waits this long.
LIMIT_SECONDS = 300  # Above every ordinary wait, including two minutes for a code.
IN_DOUBT = "website-attempt:"  # The tries since the last confirmed sign-in or step of the owner.
UNCLEAR = "website_sign_in_unclear"
SLOW = "website-unresponsive:"
# Every connection must pass the gate, also from parts of the browser that page rules do not see.
LAUNCH = ["--disable-shared-workers", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
STOPS = frozenset({"captcha", "passkey", "device", "recovery"})
OTHER_WAYS = frozenset({"passkey", "device", "choice"})  # Pages that can offer a code instead.
METHODS = ("totp", "sms", "email")  # An authenticator code needs no message, so it comes first.
SMS_KINDS = frozenset({"phone_relay"})
MAIL_KINDS = frozenset({"gmail", "imap"})


def stop(reason, kind="unknown"):
    raise AccessError("NEEDS_USER", reason, kind)


class Patience:
    """A time limit that also needs enough looks at the page. A busy Mac gets up to four times as long, others no more."""

    def __init__(self, seconds):
        self.started, self.seconds, self.looks = time.monotonic(), seconds, 0

    def waited(self):
        return time.monotonic() - self.started

    def over(self):
        self.looks += 1
        return self.waited() >= self.seconds and (self.looks >= 3 * self.seconds or self.waited() >= 4 * self.seconds)


def plain(url):
    """An address without its query, which can hold a private or one-time value."""
    parts = urlsplit(url)
    route = parts.fragment if parts.fragment.startswith("/") and not set("=?&") & set(parts.fragment) else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", route))


class WebsiteLogin:
    def __init__(self, browser, chromium, account, spec, authorization, secret_values):
        self.browser, self.store, self.codes = browser, browser.store, browser.codes
        self.chromium, self.account, self.spec = chromium, account, spec
        self.authorization, self.secret_values = authorization, secret_values
        self.test_mode = self.store.config().test_mode
        self.approved = frozenset({origin(spec.login_url), *spec.login_hosts})
        self.network = self.page = None
        self.details = {}
        self.form_url = None
        self.before = 0, 0
        self.refusal = None      # Whether the browser kept the last form because of its username.
        self.asked = 0           # Requests before the last form was sent.
        self.checks = self.answered = 0  # Checks for humans and the website's own answers before the last value.
        self.replies = self.refusals = 0  # The same for answers that count, and those that say no.
        self.said_no = False     # A page that was opened to confirm the sign-in said no.
        self.tries = 0           # Earlier tries without a confirmed sign-in or a step of the owner.
        self.next = None         # Where the website continues after sign-in, if not approved yet.
        self.submitted = False   # The last typed value was sent.
        self.typed = False       # A password or code was typed, so the outcome matters.
        self.completed, self.errors = [], {}
        self.picked = None       # The way to confirm this sign-in that was chosen on the page.
        self.pressed = []        # What was chosen: a kind of code, "send", or "more" with its page.
        self.linked = False      # That choice was a link. A button can already have sent a message.
        self.places = {}         # One click per page. The time shows if it may still be answering.

    def open(self, state=None, *, files=None, sealed=False):
        network = WebsiteNetwork(self.chromium, self.approved, state=state, files=files, sealed=sealed,
                                 test_mode=self.test_mode, authorization=self.authorization)
        try:
            return network, network.open()
        except Exception:
            network.close()
            raise

    # Reading the page

    def gate(self, network, form):
        if network.verification or form.captcha:
            stop("browser_captcha_required", "captcha")
        if form.kind == "choice":
            stop("website_code_method_unknown", "method")
        if form.kind in STOPS:
            stop("browser_" + form.kind + "_required", form.kind)

    def visit(self, network, page, url, *, settle=4, seconds=LOAD_SECONDS):
        """Wait for a sign-in form, or for a page that finished without one. Also say if it finished."""
        page.goto(url, timeout=LOAD_SECONDS * 1000, wait_until="domcontentloaded")
        patience = Patience(seconds)
        seen = None
        while True:
            self.authorization.check()
            form = find(page)
            waited = patience.waited()
            if network.verification or form.captcha or patience.over():
                return form, waited, False
            if form.kind == "none":
                # A page that offers a sign-in link has drawn enough to follow it.
                quiet = min(settle, 1.5) if form.link is not None else settle
                if network.idle(quiet) and waited >= quiet:
                    return form, waited, True
            elif form.kind != "loading":
                # Pages can draw a password before its name. Look twice, longer without a name.
                look = form.kind, form.signature, form.username is None
                if seen is None or seen[0] != look:
                    seen = look, time.monotonic()
                elif time.monotonic() - seen[1] >= (2 if form.kind == "password" and form.username is None else 0.2):
                    return form, waited, True
            page.wait_for_timeout(100)

    def confirm(self, state, address):
        """The same address must ask a stranger to sign in, and must not ask this session."""
        network, page = self.open()
        try:
            anonymous, waited, settled = self.visit(network, page, address)
            self.gate(network, anonymous)
            self.said_no |= (anonymous.error or anonymous.refuses or network.checks > 0 or network.checking
                             or network.status in NO)
            if not anonymous.asks and (anonymous.link is None or anonymous.member) or (network.status or 0) >= 500:
                return None
            asked_at, files = plain(page.url), network.files
        finally:
            network.close()
        # Website storage can hold a copy of a typed password, so this browser starts sealed.
        network, page = self.open(state, files=files, sealed=True)
        try:
            # Give a script-drawn form more time than it needed for a stranger, on top of the time to load.
            settle = max(1.5, min(12, 2 * waited))
            form, _, finished = self.visit(network, page, address, settle=settle,
                                           seconds=LOAD_SECONDS + (settle if settled else 0))
            self.gate(network, form)
            self.said_no |= (form.error or form.refuses or form.waits or network.checks > 0 or network.checking
                             or network.status in NO)
            if (not finished or form.kind != "none" or form.asks or form.link is not None or network.checking
                    or (network.status or 0) >= 400 or origin(page.url) not in self.approved):
                return None
            # No form is not enough. The website must also answer in its own way.
            if not form.member and (not anonymous.asks or plain(page.url) == asked_at):
                form = self.opened(page, form)
                if not form.member:
                    self.said_no = True  # An answer in words nobody here knows. A repeat would only end the same way.
                    return None
            # A page without its scripts can be empty at any address.
            if not form.member and form.size < (200 if network.missing else 10):
                return None
            return network.context.storage_state(indexed_db=True)
        except (PlaywrightError, ValueError):
            if network.left is None:
                raise
            return None
        finally:
            # One more address of this website may be all that is missing. Its owner decides.
            self.next = network.left or network.suggestion() or self.next
            network.close()

    def opened(self, page, form):
        """Open the page's own account menu, as its member would, to see whether it offers to sign out."""
        if form.error or form.menu is None:
            return form
        address = plain(page.url)
        try:
            form.menu.click(trial=True, timeout=STEP_MS // 2)
            with self.authorization.authorize():
                form.menu.click(timeout=STEP_MS, no_wait_after=True)
        except PlaywrightError:
            return form  # Covered or already gone, so it proves nothing.
        patience = Patience(4)
        while not form.member and not patience.over():
            page.wait_for_timeout(150)
            form = find(page)
            if plain(page.url) != address or form.kind not in {"none", "loading"} or form.asks or form.link is not None:
                return LOADING  # That was not a menu, or this visitor is asked to sign in after all.
        return form

    # Saved sessions

    def saved(self, connection):
        state = connection.get("state")
        address = connection.get("signed_in_url") or self.spec.login_url
        if not state or not (state.get("cookies") or state.get("origins")):
            return None
        return self.confirm(state, address)

    def save(self, state, address):
        """Keep only the address that passed the side-by-side check."""
        self.browser.save(self.account, state, authorization=self.authorization, signed_in_url=address)

    # Typing

    def approved_page(self, form):
        site = origin(self.page.url)
        if site not in self.approved:
            self.review(site)
        return form

    def review(self, address):
        """Remember one public address for the owner. The agent sees only the reason."""
        if address and public(address, self.test_mode) and origin(address) == address:
            self.store.put("website-review:" + self.account, {"address": address, "created": time.time()})
        stop("website_address_not_approved", "login")

    def type(self, field, value, *, secret=True):
        if field is None:
            stop("website_form_not_recognized")
        # The last check and the first keystroke happen on the same page.
        if origin(self.page.url) not in self.approved or field.owner_frame() != self.page.main_frame:
            stop("website_form_changed")
        if secret:
            self.seal(value)
        with self.authorization.authorize():
            field.fill(value, timeout=STEP_MS)
        kept = field.input_value(timeout=STEP_MS)
        if kept and kept != value and value.startswith(kept) and not secret:
            stop("website_username_not_accepted", "login")  # The field is shorter than the saved username.
        if kept != value:
            stop("website_form_changed")

    def seal(self, *values):
        self.before = self.network.started, self.network.sent
        self.count()
        self.submitted, self.typed, self.network.left = False, True, None
        self.network.seal(*values)

    def count(self):
        network = self.network
        self.checks, self.answered, self.replies, self.refusals = network.checks, network.answered, network.replies, network.refusals
        self.said_no = False

    def submitted_itself(self, form):
        """Many pages send a code as soon as its last digit is typed."""
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            self.page.wait_for_timeout(100)
            current = find(self.page)
            if self.network.started > self.before[0] or (current.kind, current.signature) != (form.kind, form.signature):
                self.submitted = True
                return True
        return False

    def submit(self, form, field):
        self.authorization.check()
        self.sent_wrongly()  # A page that already tried to share the value gets no submission.
        self.submitted = True
        if origin(self.page.url) not in self.approved:
            stop("website_form_changed")
        # Listen, never predict: a page that sends its form itself skips the browser's own check.
        self.refusal = form.username and form.username.evaluate_handle("""field => {
            const refusal = {seen: false};
            field.addEventListener('invalid', () => { refusal.seen = !field.validity.valueMissing; });
            return refusal;
        }""")
        self.asked = self.network.asked
        if field is form.username:  # A page can send a password or code while it is typed, so those counted earlier.
            self.count()
        try:
            if form.submit is None:
                raise PlaywrightError("no button")
            form.submit.click(trial=True, timeout=STEP_MS // 2)
            ready = True
        except PlaywrightError:
            ready = False
        if self.sent_itself(form):
            return
        if ready:
            form.submit.click(timeout=STEP_MS, no_wait_after=True)
        else:
            field.press("Enter", timeout=STEP_MS, no_wait_after=True)

    def answers(self):
        """The last status for each request with the last value. None is open, 0 is no answer of the website itself."""
        return list(self.network.judged.values())[self.before[0]:]

    def sent_itself(self, form):
        """Whether the page sent this value while it was typed, and was not simply told that it is fine so far.

        Its button would send the same password again, which a website can count as one more wrong try.
        """
        if not self.answers():
            return False
        patience = Patience(5)
        while not patience.over():
            if None not in self.answers():
                self.page.wait_for_timeout(300)  # Let the page show the answer, or ask again.
                if None not in self.answers():
                    break
            self.page.wait_for_timeout(100)
        if any(status is None or status >= 300 for status in self.answers()):
            return True
        now = find(self.page)
        return (now.error and not form.error or now.refuses and not form.refuses
                or (now.kind, now.signature) != (form.kind, form.signature))

    def refused(self):
        """The browser kept the form, because its own field does not take the saved username."""
        if self.refusal is None or self.network.asked > self.asked:
            return False  # A page can ask for this check and still send the form its own way.
        try:
            return self.refusal.evaluate("refusal => refusal.seen")
        except PlaywrightError:
            return False  # The page moved on.

    def sent_wrongly(self):
        if self.network.unsafe:
            stop("website_form_unsafe")
        if self.network.unapproved or self.network.left and not self.submitted:
            self.review(self.network.unapproved or self.network.left)

    def unconfirmed(self):
        if self.network.checks > self.checks:  # Since the last value was sent.
            stop("website_refused_automatic_login")
        self.unclear()

    def unclear(self):
        """Nobody can tell how this ended. Its owner allowed one more try, unless the website may have said no."""
        if self.tries or self.may_refuse():
            stop("website_sign_in_unconfirmed")
        self.attempt(1)
        raise AccessError("RETRYABLE", UNCLEAR)

    def attempt(self, tries):
        self.store.put(IN_DOUBT + self.account, {"started": time.time(), "tries": tries})

    def may_refuse(self):
        """Whether the website may have refused this password.

        It has not when it never answered, or when it already let this session past the password. Words alone cannot
        tell, so every other page counts as a possible no.
        """
        network = self.network
        if self.said_no or network.checks > self.checks or network.refusals > self.refusals:
            return True
        replied = network.replies > self.replies
        form = LOADING
        try:
            for _ in range(10):
                form = find(self.page)
                if form is not LOADING:
                    break
                self.page.wait_for_timeout(200)
            if not replied and (network.status in UNANSWERED or self.page.url.startswith("chrome-error:")):
                return False  # This page is not the website's own.
        except PlaywrightError:
            form = LOADING  # The page is gone.
        if form is LOADING:
            return replied  # It cannot be read, so only silence is known to be harmless.
        if form.error or form.captcha or form.refuses:
            return True
        if form.kind == "code":
            return bool(self.completed)  # It waits for the first code.
        if form.kind in SIGN_IN:
            return replied
        return form.kind != "none" or form.waits or not form.member

    def blame(self, reason, kind):
        """Name a saved value only when the website itself, and not a check for humans, can have answered it."""
        if self.network.sent == self.before[1] and self.network.checks > self.checks:
            if self.network.answered > self.answered:
                stop("website_sign_in_unconfirmed")  # Nobody can tell which answer was for this value.
            stop("website_refused_automatic_login")
        stop(reason, kind)

    def rejected(self, form):
        """Blame the password only when the website received it or said so."""
        if self.refused():
            stop("website_username_not_accepted", "login")
        if not self.network.sent:
            address = self.network.suggestion()
            if address:
                self.review(address)
            if not form.error:
                # A page can wait for an answer that only a person's browser receives.
                waits = self.network.checks and self.network.answered == self.answered
                if waits:
                    stop("website_refused_automatic_login")
                self.unclear()
        elif not form.error and self.answers() and all(status and status >= 500 for status in self.answers()):
            self.unclear()  # The website or its gateway failed, so this says nothing about the password.
        self.blame("website_sign_in_rejected", "login")

    def after(self, previous, expected):
        """Follow one submission until the page asks for something else or finishes."""
        patience = Patience(RESULT_SECONDS)
        sent = self.before[1]
        form = previous
        while not patience.over():
            self.page.wait_for_timeout(150)
            self.authorization.check()
            self.sent_wrongly()
            if self.network.left:
                return Form("none")  # Sign-in continues at another address. The check below decides.
            form = find(self.page)
            waited = patience.waited()
            if form.kind == "loading":
                continue
            same = form.signature == previous.signature and form.kind == previous.kind
            if self.network.verification or form.captcha and not same:
                stop("browser_captcha_required", "captcha")
            if form.kind in STOPS | {"choice"} and self.network.idle(1):
                if self.choose(form):
                    patience = Patience(RESULT_SECONDS)
                    continue
                self.gate(self.network, form)
            if form.kind in expected and not same:
                return form
            if same and waited >= 1 and self.network.idle(1) and (
                    form.error or self.network.sent > sent and waited >= 4 or self.refused()):
                return form
            if form.kind == "none" and waited >= 1 and self.network.idle(1.5):
                return form
        return form

    # The sign-in

    def first_form(self):
        form, _, _ = self.visit(self.network, self.page, self.spec.login_url)
        for _ in range(3):  # A click before the page is ready does nothing, so one may repeat.
            # Follow the website's own "Log in", then "Log in with email". Nothing is typed yet.
            if form.kind != "none" or form.link is None or self.network.verification:
                break
            try:
                form.link.click(timeout=STEP_MS, no_wait_after=True)
            except PlaywrightError:
                stop("website_form_not_recognized")
            seen, patience = form, Patience(LOAD_SECONDS)
            while not patience.over():
                self.page.wait_for_timeout(150)
                form = find(self.page)
                if form.captcha or self.network.verification or form.kind not in {"none", "loading"}:
                    self.page.wait_for_timeout(300)  # Let the rest of the form appear.
                    form = find(self.page)
                    break
                if form.kind == "none" and (form.asks and not seen.asks
                                            or self.network.idle(3) and patience.waited() > 4):
                    break
        self.gate(self.network, form)
        status = self.network.status or 0
        if status >= 500:
            raise AccessError("RETRYABLE", "website_unavailable")
        if form.kind not in SIGN_IN and (status in {401, 403, 429} or self.network.checking or self.network.checks):
            stop("website_refused_automatic_login")
        if form.kind not in SIGN_IN:
            stop("website_form_not_recognized")
        self.approved_page(form)
        self.form_url = self.page.url
        return form

    def begin_sources(self, started):
        """Prepare codes before a password can trigger their delivery."""
        errors = {}
        for method, factor in self.spec.login.factors.items():
            try:
                self.codes.begin(factor.code_source, self.account, started)
            except AccessError as error:
                error.source_id = factor.code_source
                errors[method] = error
        if errors and len(errors) == len(self.spec.login.factors):
            raise next(iter(errors.values()))
        return errors

    def method(self, form, completed, errors):
        """Use the one code this page names. Never guess between two."""
        configured = set(self.spec.login.factors)
        named = set(form.methods)
        picked, self.picked = self.picked, None  # A choice counts only for the next code page.
        if picked in configured and (not named or picked in named):
            method = picked
        elif len(named) == 1:
            method = next(iter(named))
            if method not in configured:
                if not self.connectable(method) and self.choose(form):
                    return None
                stop("browser_" + method + "_required", method)
        elif len(named & configured) == 1:
            method = next(iter(named & configured))
        elif not named and len(configured) == 1:
            method = next(iter(configured))
        else:
            stop("website_code_method_unknown", "method")
        if method in completed:
            self.blame("verification_code_rejected", method)
        if method in errors:
            raise errors[method]
        return method

    def choose(self, form):
        """Ask the website for a code its owner connected, when it first asks for something else. True after a click.

        Only the page's own control is used. Nothing is typed, and a passkey is never answered.
        """
        if (not self.typed or form.kind not in OTHER_WAYS | {"code"} or form.captcha or self.network.verification
                or origin(self.page.url) not in self.approved):
            return False
        ways = [kind for kind in METHODS if kind in form.offers and kind not in {*self.completed, *form.methods, *self.pressed}]
        if {"sms", "email"} & {*self.pressed}:  # One message per sign-in. Only the chosen kind may still need its button.
            ways = [kind for kind in ways if kind == "totp"]
        ready = [kind for kind in ways if kind in self.spec.login.factors and kind not in self.errors]
        more = "more " + urlsplit(self.page.url).path  # Pressing it again could hide the list.
        if form.place in self.places:
            if time.monotonic() - self.places[form.place] < 4:
                return True  # The page can need a moment to answer.
            self.connect(form, ways)
            return False
        if form.kind != "code" and self.picked in form.sends and "send" not in self.pressed and (self.linked or form.promises):
            chosen, control, picked = "send", form.sends[self.picked], self.picked
        elif ready:
            chosen, control, picked = ready[0], form.offers[ready[0]], ready[0]
        elif form.more is not None and more not in self.pressed and len(self.pressed) < 6:
            chosen, control, picked = more, form.more, self.picked
        else:
            self.connect(form, ways)
            return False
        try:
            control.click(trial=True, timeout=STEP_MS // 2)
        except PlaywrightError:
            return False  # Covered or not ready. The page keeps its own reason to stop.
        self.authorization.check()
        self.sent_wrongly()
        if origin(self.page.url) not in self.approved or control.owner_frame() != self.page.main_frame:
            stop("website_form_changed")
        self.pressed.append(chosen)
        if chosen in METHODS:
            self.linked = control.evaluate("element => element.tagName === 'A'")
        if chosen in form.sends and control.evaluate("(one, other) => one === other", form.sends[chosen]):
            self.pressed.append("send")  # Choosing this way already asks for the message.
        self.places[form.place], self.picked = time.monotonic(), picked
        with self.authorization.authorize():
            control.click(timeout=STEP_MS, no_wait_after=True)
        self.places[form.place] = time.monotonic()  # A slow click must not use up the page's time to answer.
        return True

    def connectable(self, kind):
        """Whether the owner's one connection for every website can serve this kind of code now."""
        from .phone import connected
        from .website import chosen_mailbox
        return kind == "sms" and connected(self.store) or kind == "email" and bool(chosen_mailbox(self.store))

    def connect(self, form, ways):
        """Name the offered way that the owner can use, so the sign-in can continue with it."""
        missing = [kind for kind in ways if kind not in self.spec.login.factors]
        for kind in missing:
            if self.connectable(kind):
                stop("browser_" + kind + "_required", kind)
        for kind in ways:
            if kind in self.errors:
                raise self.errors[kind]
        if missing and form.kind != "code":
            stop("browser_" + missing[0] + "_required", missing[0])

    def code(self, method, started, used):
        source_id = self.spec.login.factors[method].code_source
        kind = self.store.config().code_sources[source_id].kind
        if kind not in {"totp": {"totp"}, "sms": SMS_KINDS, "email": MAIL_KINDS}[method]:
            stop("factor_type_changed", method)
        deadline = time.monotonic() + min(self.spec.login.code_wait_ms / 1000, max(0, started + 120 - time.time()))
        while time.monotonic() < deadline:
            self.authorization.check()
            try:
                value = self.codes.resolve(source_id, started, used.setdefault(source_id, set()))
            except AccessError as error:
                error.source_id = source_id
                raise
            if value:
                if self.secret_values is not None:
                    self.secret_values.add(value)
                return source_id, value
            self.page.wait_for_timeout(1000)
        stop("login_code_not_received", method)

    def enter_code(self, form, value):
        fields = form.code
        if len(fields) > 1:
            if len(fields) != len(value):
                stop("website_code_length_changed")
            # Some pages submit by themselves after the last box.
            for index, (field, digit) in enumerate(zip(fields, value)):
                if origin(self.page.url) not in self.approved:
                    stop("website_form_changed")
                if not index:
                    self.seal(value)
                try:
                    field.fill(digit, timeout=STEP_MS)
                except PlaywrightError:
                    if index + 1 < len(fields):
                        raise
            return fields[-1]
        self.type(fields[0], value)
        return fields[0]

    def run(self, state):
        from .password_sync import refresh
        refresh(self.store, self.account, force=True)
        self.authorization.check()
        credential = self.store.get("credential:" + self.account) or {}
        if not self.spec.login.credential_ready(credential):
            stop("password_not_connected")
        if self.secret_values is not None:
            self.secret_values.add(credential["password"])
        if time.time() - self.store.get("login-attempt:" + self.account, 0) < 60:
            raise AccessError("RETRYABLE", "login_retry_cooldown")
        self.settled()
        self.network, self.page = self.open(remembered(state))
        started = None
        try:
            form = self.first_form()
            started = time.time()
            errors = self.errors = self.begin_sources(started)
            named = form.kind == "identity"
            if named:
                # A failed first step also counts, so a page cannot be hammered.
                self.store.put("login-attempt:" + self.account, time.time())
                self.type(form.username, credential["username"], secret=False)
                self.submit(form, form.username)
                previous, form = form, None
                form = self.after(previous, {"password", "code"})
                if form.kind == "identity":
                    self.rejected(form)
                self.approved_page(form)
            if form.kind == "password":
                self.password(form, credential, named=named)
                form = self.after(form, {"code", "password", "identity"})
                if form.kind in SIGN_IN:
                    if origin(self.page.url) not in self.approved:
                        self.review(origin(self.page.url))
                    self.rejected(form)
            completed, used = self.completed, {}
            while form.kind == "code":
                self.approved_page(form)
                method = self.method(form, completed, errors)
                if method is None:  # The page was asked for another way.
                    form = self.after(form, {"code", "password", "identity"})
                    if form.kind in SIGN_IN:
                        self.unconfirmed()
                    continue
                source_id, value = self.code(method, started, used)
                current = find(self.page)  # A page can change while a message is on its way.
                if current.kind != "code" or current.signature != form.signature:
                    stop("verification_page_changed")
                self.codes.check_window(source_id, started)
                field = self.enter_code(current, value)
                if not self.submitted_itself(current):
                    self.submit(current, field)
                completed.append(method)
                form = self.after(current, {"code", "password", "identity"})
                if form.kind in SIGN_IN or form.kind == "code" and form.signature == current.signature:
                    self.blame("verification_code_rejected", method)
            self.sent_wrongly()
            self.gate(self.network, form)
            if form.kind != "none":
                self.unconfirmed()
            self.finish(completed)
            self.store.put(IN_DOUBT + self.account, None)
        except PlaywrightError:
            self.authorization.check()
            self.sent_wrongly()
            if self.typed:
                self.unclear()  # Trying again without end could lock the account.
            raise
        except AccessError as error:
            if self.typed and error.status == "RETRYABLE" and error.reason != UNCLEAR:
                self.unclear()
            if error.status == "NEEDS_USER" and not self.page.is_closed():
                self.details = self.look()
            raise
        finally:
            if started is not None:
                for source_id in self.spec.login.sources():
                    self.codes.finish(source_id, started)
            self.network.close()

    def look(self):
        """What kind of page stopped the sign-in, without its text. It never replaces the original stop."""
        from .browser_diagnostics import MARKERS, capture
        try:
            form, details = find(self.page), capture(self.page, self.spec)
        except Exception:
            return {}
        for kind in {form.kind, *form.methods, *form.offers} & MARKERS:
            details["markers"][kind] = True
        details["markers"]["method"] = bool(form.offers or form.more) or form.kind == "choice"
        network = self.network
        seen = {"answer": network.verification, "automatic": network.checking, "background": network.checks > 0,
                "widget": form.captcha, "words": form.kind == "captcha"}
        details["checks"] = sorted(name for name, value in seen.items() if value)
        return details

    def settled(self):
        """Never more than two passwords without a confirmed sign-in or a step of the owner.

        A code page is no proof. A website can ask for a code first and refuse the password after it.
        """
        self.tries = (self.store.get(IN_DOUBT + self.account) or {"tries": 0}).get("tries", 1)
        if self.tries > 1:
            stop("website_sign_in_unconfirmed")

    def password(self, form, credential, *, named):
        if form.username is None and not named:
            stop("website_form_not_recognized")  # Never send a password without its name.
        if form.username is not None and form.username.input_value(timeout=STEP_MS) != credential["username"]:
            if form.username.is_editable():
                self.type(form.username, credential["username"], secret=False)
        current = find(self.page)  # Typing a name can redraw the form.
        if current.kind != "password" or current.signature != form.signature:
            stop("website_form_changed")
        if current.captcha:
            stop("browser_captcha_required", "captcha")
        self.store.put("login-attempt:" + self.account, time.time())
        self.attempt(self.tries + 1)
        self.type(current.password, credential["password"])
        self.submit(current, current.password)

    def finish(self, completed):
        state = self.network.context.storage_state(indexed_db=True)
        self.next = self.network.left
        # A saved home page may show no form, so also try the page that did.
        addresses = [self.spec.login_url]
        for url in [self.form_url, self.page.url]:
            address = plain(url or "")
            if public(address, self.test_mode) and address not in addresses:
                addresses.append(address)
        if not (state.get("cookies") or state.get("origins")):
            self.unconfirmed()
        for address in addresses:
            confirmed = self.confirm(state, address)
            if confirmed:
                self.save(confirmed, address)
                self.store.resolve_login(self.account)
                self.store.audit("service", self.account, "", "login_recovered")
                for method in completed:
                    self.store.audit("service", self.account, "", "login_factor_completed", method)
                return
        if self.next:
            self.review(self.next)
        self.unconfirmed()


def remembered(state):
    """Cookies only the server could set, such as a trusted device. Scripts never reach these."""
    cookies = [cookie for cookie in (state or {}).get("cookies", []) if cookie.get("httpOnly")]
    return {"cookies": cookies, "origins": []} if cookies else None


@contextmanager
def deadline(chromium, seconds):
    """A page can keep its own scripts running forever. End the browser, never this service."""
    session = chromium.new_browser_cdp_session()
    ident, = [item["id"] for item in session.send("SystemInfo.getProcessInfo")["processInfo"] if item["type"] == "browser"]
    ended = threading.Event()

    def end():
        ended.set()
        os.kill(ident, signal.SIGKILL)
    timer = threading.Timer(seconds, end)
    timer.daemon = True
    timer.start()
    try:
        yield ended
    finally:
        timer.cancel()


def read(browser, account, operation, spec, *, connection, authorization, secret_values=None, on_attention=None):
    from .website import POLICY
    if spec.login_challenge != POLICY or operation.url != spec.login_url or not operation.session_only:
        raise AccessError("DENIED", "unsupported_website")
    store = browser.store
    stage = "playwright_start"
    try:
        with sync_playwright() as driver, ExitStack() as held:
            stage = "browser_launch"
            chromium = driver.chromium.launch(headless=True, chromium_sandbox=True, args=LAUNCH)
            ended = held.enter_context(deadline(chromium, LIMIT_SECONDS))
            login = WebsiteLogin(browser, chromium, account, spec, authorization, secret_values)
            try:
                stage = "authentication_check"
                state = login.saved(connection or {})
                if state:
                    login.save(state, connection.get("signed_in_url") or spec.login_url)
                    return {"authenticated": True}
                from .standard_site import missing_factor
                reason = missing_factor(store, spec)
                if reason:
                    # Finish setup before a password can request a code.
                    raise AccessError("DENIED", reason)
                for key in browser.code_locks(spec):
                    held.enter_context(store.lock(key, timeout=0))
                stage = "login_flow"
                login.run((connection or {}).get("state"))
                return {"authenticated": True}
            except (AccessError, PlaywrightError) as error:
                if ended.is_set() and isinstance(error, PlaywrightError):
                    # A slow Mac may need one more try. A page that never answers needs its owner.
                    previous = store.get(SLOW + account) or 0
                    store.put(SLOW + account, time.time())
                    if time.time() - previous < 3600:
                        error = AccessError("NEEDS_USER", "website_page_unresponsive")
                if isinstance(error, AccessError) and on_attention:
                    on_attention(error.status, error.reason, error.kind, login.details)
                raise error
            finally:
                chromium.close()
    except PlaywrightError:
        authorization.check()
        store.audit("service", account, "", "browser_execution_failed", stage)
        raise AccessError("RETRYABLE", "browser_execution_failed") from None
    except AccessError:
        raise
    except Exception:
        if stage != "playwright_start":
            raise
        store.audit("service", account, "", "browser_execution_failed", stage)
        raise AccessError("RETRYABLE", "browser_driver_unavailable") from None

"""Owner-added websites: ordinary sign-ins work, and a password stays where it was approved."""

import json
import threading
import time
from types import SimpleNamespace

import httpx2 as httpx
import pytest

from account_access import authenticator_import, browser_diagnostics, password_import, phone, website as sites, website_login
from account_access.broker import Broker
from account_access.demo import DEMO_PASSWORD
from account_access.errors import AccessError
from account_access.models import Configuration, TaskRequest
from account_access.owner import make_owner_server
from account_access.storage import Store, load_key
from test_authenticator_import import uri
from websites import EAGER, USER, form, website


@pytest.fixture
def broker(tmp_path):
    store = Store(tmp_path, load_key(tmp_path, tmp_path / "test.key", create=True))
    store.configure(Configuration(test_mode=True, accounts={}))
    store.new_client("test")
    return Broker(store)


USED = {"started": 1.0, "tries": 2, "repeated": True}  # Only a step of the owner ends this.


def add(broker, site, path="/users/sign_in", *, password=DEMO_PASSWORD, username=USER):
    """The owner selects one row of a password export. There is no connector code."""
    export = f"name,url,username,password\nExample,{site.origin}{path}?next=private-value,{username},{password}\n"
    preview = password_import.preview(broker.store, export)
    row, = preview["rows"]
    match, = row["matches"]
    assert match["new_website"] and "private-value" not in json.dumps(preview) and password not in json.dumps(preview)
    assert not broker.store.config().accounts
    selected = [{"row": row["id"], "account": match["id"], "operations": ["session"]}]
    assert password_import.apply(broker, preview["id"], selected, ["test"])["accounts"] == [match["id"]]
    return match["id"]


def sign_in(broker, account, *, again=False):
    if again:
        broker.store.put("login-attempt:" + account, 0)
    return broker.run("test", account, "session")


def stopped(broker, account, reason):
    result = sign_in(broker, account)
    assert (result["status"], result["reason"]) == ("NEEDS_USER", reason), result
    assert not broker.store.get("connection:" + account)
    return result


def repeated_once(broker, account, task=None):
    """An unclear end is tried once more by itself. The second one waits for its owner, whatever else asks."""
    first = sign_in(broker, account)
    assert (first["status"], first["reason"]) == ("RETRYABLE", "website_sign_in_unclear") and "challenge" not in first, first
    assert not broker.store.pending(account)
    soon = sign_in(broker, account)
    assert (soon["status"], soon["reason"]) == ("RETRYABLE", "login_retry_cooldown"), soon
    second = sign_in(broker, account, again=True)
    assert (second["status"], second["reason"]) == ("NEEDS_USER", "website_sign_in_unconfirmed"), second
    broker.tick()
    assert sign_in(broker, account, again=True)["challenge"]["id"] == second["challenge"]["id"]
    assert not broker.store.get("connection:" + account)
    return second


def carried(site):
    return [item for item in site.elsewhere if DEMO_PASSWORD in "".join(item)]


@pytest.mark.parametrize("kind,path", [("native", "/users/sign_in"), ("native", "/"), ("script", "/login"),
                                       ("form-stays", "/users/sign_in")])
def test_an_export_row_signs_in_reuses_its_session_and_recovers(broker, kind, path):
    with website(kind) as site:
        account = add(broker, site, path)
        assert site.logins == 0
        first = sign_in(broker, account)
        assert first["status"] == "COMPLETED" and first["data"] == {"authenticated": True}, first
        assert site.logins == 1 and sign_in(broker, account)["status"] == "COMPLETED" and site.logins == 1
        site.sessions.clear()
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.logins == 2
        assert DEMO_PASSWORD not in json.dumps(first) and not any("private" in query for *_, query in site.paths)


def menus(site):
    return {path for _, path, _ in site.paths if path.startswith("/menu/")}


def test_a_way_out_inside_the_closed_account_menu_proves_the_sign_in(broker):
    with website("one-address") as site:
        account = add(broker, site, "/")
        first = sign_in(broker, account)
        assert first["status"] == "COMPLETED" and first["data"] == {"authenticated": True}, first
        assert sign_in(broker, account)["status"] == "COMPLETED" and site.logins == 1
        site.sessions.clear()  # The page now says that the session expired, in its own words.
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.logins == 2
        assert menus(site) == {"/menu/Account"}


# A menu without buttons, a page that needs seconds to load, and one that hangs for seconds under each click.
@pytest.mark.parametrize("kind", ["items", "slow", "busy"])
def test_the_account_menu_is_read_on_other_pages_too(broker, kind):
    with website("one-address-" + kind) as site:
        result = sign_in(broker, add(broker, site, "/"))
        assert result["status"] == "COMPLETED" and site.logins == 1, result


NO, MAYBE, UNKNOWN = "website_sign_in_rejected", "website_sign_in_unclear", "website_sign_in_unconfirmed"


@pytest.mark.parametrize("steps,answers,reason", [
    ("await held()", [401], NO), ("await held()", [500], UNKNOWN), ("await held()", [504], MAYBE),
    ("other('/seen'); await held()", [504], UNKNOWN),  # Something of the website did answer.
    ("await held(); say.innerText = 'Wrong email or password.'", [200], NO),
    ("await post()", [308, 401], NO),                  # The answer comes from a second address, after seconds.
    # These pages only asked whether the password is fine so far, so they still wait for their button.
    ("await held()", [200], None), ("await post()", [200], None), ("other('/missing'); await post()", [200], None),
    ("if ((await post()).status === 202) await post()", [202, 200], None),  # A protection service answers first.
    ("post({signal: AbortSignal.timeout(300)}).catch(() => {})", ["late"], None),
])
def test_a_page_that_sends_the_password_itself_gets_no_second_one(broker, monkeypatch, steps, answers, reason):
    monkeypatch.setattr(website_login, "RESULT_SECONDS", 7)
    sent = []

    def answer(request, path, body):
        if path == "/eager":
            assert DEMO_PASSWORD in body
            status = answers[len(sent)]
            sent.append(status)
            time.sleep(1.5 if status in {401, "late"} else 0.5)
            headers = [("x-amzn-waf-action", "challenge")] if status == 202 else []
            request.reply("{}", 200 if status == "late" else status, kind="application/json", headers=headers,
                          redirect="/eager" if status == 308 else None)
        elif path in {"/seen", "/missing"}:
            request.reply("{}", 404 if path == "/missing" else 200, kind="application/json")
        elif request.command == "GET" and path == "/users/sign_in" and not request.headers.get("Cookie"):
            above = "" if "held" in steps else '<p role="alert">Your session has expired.</p>'
            request.reply(EAGER.replace("ABOVE", above).replace("STEPS", steps))
        else:
            return False
        return True
    with website() as site:
        site.answer = answer
        result = sign_in(broker, add(broker, site))
        assert (result.get("reason"), sent, site.logins) == (reason, answers, int(reason is None)), result


def test_a_busy_mac_gets_more_time_and_others_no_more(monkeypatch):
    now = [0]
    monkeypatch.setattr(website_login, "time", SimpleNamespace(monotonic=lambda: now[0]))

    def limit(look):
        now[0] = 0
        patience = website_login.Patience(20)
        while not patience.over():
            now[0] += look
        return now[0]
    assert (limit(0.25), limit(1), limit(10)) == (20, 59, 80)


@pytest.mark.parametrize("kind,opened", [("locked", set()), ("failed", set()), ("mailed", set()),
                                         ("twice", set()), ("other", {"/menu/Account"}), ("guest", {"/menu/Account"})])
def test_a_page_that_only_stops_asking_for_a_login_is_not_a_sign_in(broker, kind, opened):
    """It can say no in words that nobody here knows, so it gets no second password by itself."""
    with website("one-address-" + kind) as site:
        account = add(broker, site, "/")
        stopped(broker, account, "website_sign_in_unconfirmed")
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER"
        assert site.logins == 1 and menus(site) == opened


@pytest.mark.parametrize("kind,path", [("native", "/users/sign_in"), ("script", "/login")])
def test_authenticator_code_completes_the_sign_in(broker, kind, path):
    with website(kind, method="totp") as site:
        account = add(broker, site, path)
        asked = stopped(broker, account, "browser_totp_required")
        assert asked["challenge"]["kind"] == "totp" and site.logins == 1 and not site.codes
        broker.store.put(website_login.IN_DOUBT + account, USED)
        saved = sites.connect_method(broker.store, {"account": account, "method": "totp", "consent": True})
        assert not broker.store.get(website_login.IN_DOUBT + account)
        broker.tick()
        assert broker.store.pending(account)  # A method without its key cannot continue the sign-in.
        review = authenticator_import.batch_preview(broker.store, [uri()])
        authenticator_import.batch_apply(broker.store, review["id"], [{"source": saved["source"], "index": 0}])
        broker.tick()
        assert not broker.store.pending(account)
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED"
        assert (site.logins, site.codes) == (2, 1)


@pytest.mark.parametrize("method,reason", [("totp", "browser_totp_required"), ("unnamed", "website_code_method_unknown")])
def test_one_authenticator_import_finishes_a_request_that_waits_for_a_code(broker, method, reason):
    """The owner imports their authenticator once. No website is opened, prepared or checked by hand."""
    with website("native", method=method) as site:
        account = add(broker, site)
        task = broker.submit("test", TaskRequest.model_validate(
            {"key": "one", "steps": [{"account": account, "operation": "session"}]}))["task_id"]
        broker.advance(task)
        waiting = broker.task("test", task)
        assert (waiting["status"], waiting["blocked"]["reason"]) == ("NEEDS_USER", reason), waiting
        assert (site.logins, site.codes) == (1, 0)
        review = authenticator_import.batch_preview(broker.store, [uri()])
        assert [source["accounts"] for source in review["sources"]] == [[account]]
        broker.store.put(website_login.IN_DOUBT + account, USED)
        authenticator_import.batch_apply(broker.store, review["id"], [{"source": review["sources"][0]["id"], "index": 0}])
        assert not broker.store.get(website_login.IN_DOUBT + account)
        broker.store.put("login-attempt:" + account, 0)
        for _ in range(3):
            broker.tick()
            broker.advance(task)
        assert broker.task("test", task)["status"] == "COMPLETED", broker.task("test", task)
        assert (site.logins, site.codes) == (2, 1)


def test_a_third_party_script_cannot_send_the_password_away(broker):
    with website("widget") as site:
        account = add(broker, site)
        result = sign_in(broker, account)
        assert not carried(site) and all(not body for _, _, body in site.elsewhere), site.elsewhere
        assert not any("v=" in path or "/c/" in path for _, path, _ in site.elsewhere)
        assert result["reason"] == "website_form_unsafe" and site.logins == 0


def test_an_unknown_encoding_cannot_leave_while_the_password_is_on_the_page(broker):
    with website("quiet") as site:
        account = add(broker, site)
        assert sign_in(broker, account)["status"] == "COMPLETED"
        assert site.logins == 1 and not site.elsewhere


def test_a_copy_kept_by_a_script_cannot_leave_later(broker):
    """From the login, the check after it, or any later visit with the saved session."""
    with website("keeps") as site:
        account = add(broker, site)
        for _ in range(2):
            result = sign_in(broker, account, again=True)
            assert result["status"] == "COMPLETED" and not site.elsewhere, (result, site.elsewhere)
        assert site.logins == 1
        assert set(site.asked) == {"/keeps.js"}  # Even its own host receives no new address.
        for listener in (lambda: site.datagrams.recv(1), site.streams.accept):
            with pytest.raises(BlockingIOError):
                listener()


@pytest.mark.parametrize("kind,status,reason", [("stuck", "RETRYABLE", "browser_execution_failed"),
                                                ("stuck-later", "RETRYABLE", "website_sign_in_unclear")])
def test_a_page_that_never_stops_cannot_hold_the_shared_worker(broker, monkeypatch, kind, status, reason):
    monkeypatch.setattr(website_login, "LIMIT_SECONDS", 12)
    with website(kind) as site:
        account = add(broker, site)
        started = time.monotonic()
        result = sign_in(broker, account)
        assert (result["status"], result["reason"]) == (status, reason), result
        assert time.monotonic() - started < 40 and site.logins == 0
        # One more try for a slow Mac, then its owner decides.
        again = sign_in(broker, account, again=True)
        assert again["status"] == "NEEDS_USER" and again["reason"] in {
            "website_page_unresponsive", "website_sign_in_unconfirmed"}, again
        assert broker.store.pending(account)


@pytest.mark.parametrize("left,allowed", [
    ({"tries": 1, "repeated": False}, True), ({}, True),  # The second record is from an earlier version.
    ({"tries": 2, "repeated": True}, False), ({"tries": 2, "repeated": False}, False)])
def test_a_sign_in_cut_off_after_typing_is_repeated_once(broker, left, allowed):
    with website() as site:
        account = add(broker, site)
        # The service ended before it could record why this attempt stopped.
        broker.store.put(website_login.IN_DOUBT + account, {"started": time.time(), **left})
        if not allowed:
            stop = stopped(broker, account, "website_sign_in_unconfirmed")["challenge"]
            broker.tick()
            assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER" and site.logins == 0
            sites.reviewed(broker.store, account, [stop["id"]])  # The owner allows another try.
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.logins == 1
        assert not broker.store.get(website_login.IN_DOUBT + account)


def later(broker, account):
    """The worker's next turn, a minute later. Nobody did anything."""
    broker.store.put("login-attempt:" + account, 0)
    with broker.store.db() as db:
        db.execute("UPDATE jobs SET next_at=0")
    broker._staged_checked = broker._looked = 0
    broker.tick()


def ask(broker, account, key="one"):
    return broker.submit("test", TaskRequest.model_validate(
        {"key": key, "steps": [{"account": account, "operation": "session"}]}))["task_id"]


def lose(monkeypatch, times):
    """The website lets the session in, and the check after it cannot tell. A slow page does the same."""
    finish, lost = website_login.WebsiteLogin.finish, []

    def unclear(login, completed):
        if len(lost) < times:
            lost.append(1)
            login.unconfirmed()
        finish(login, completed)
    monkeypatch.setattr(website_login.WebsiteLogin, "finish", unclear)
    return lost


def test_a_waiting_request_finishes_after_one_unclear_answer(broker, monkeypatch):
    """Nobody clicks anything. The same request goes on, and a confirmed sign-in allows one repeat again."""
    with website() as site:
        account = add(broker, site)
        lost = lose(monkeypatch, 1)
        for turn in (1, 2):
            lost.clear()
            site.sessions.clear()
            broker.store.put("login-attempt:" + account, 0)
            task = ask(broker, account, f"turn-{turn}")
            broker.advance(task)
            waiting = broker.task("test", task)
            assert (waiting["status"], waiting["blocked"]["reason"]) == ("RETRYABLE", "website_sign_in_unclear"), waiting
            assert not broker.store.pending(account) and site.logins == 2 * turn - 1
            broker.advance(task)
            assert broker.task("test", task)["blocked"]["reason"] == "login_retry_cooldown" and site.logins == 2 * turn - 1
            later(broker, account)
            assert broker.task("test", task)["status"] == "COMPLETED", broker.task("test", task)
            assert site.logins == 2 * turn and not broker.store.get(website_login.IN_DOUBT + account)


def test_many_requests_share_the_one_repeat(broker, monkeypatch):
    with website() as site:
        account = add(broker, site)
        lose(monkeypatch, 9)
        tasks = [ask(broker, account, key) for key in ("one", "two", "three")]
        for _ in range(4):
            later(broker, account)
        assert site.logins == 2 and {broker.task("test", task)["status"] for task in tasks} == {"NEEDS_USER"}
        # One press of the owner is a new start with one repeat of its own. The app asks again while it waits.
        stop, = broker.store.pending(account)
        for _ in range(4):
            job, _ = owner_check(broker, account, reviewed=[stop["id"]])
        assert (job["status"], job["reason"]) == ("NEEDS_USER", "website_sign_in_unconfirmed") and site.logins == 4, job


@pytest.mark.parametrize("unclear_first", [False, True])
def test_a_phone_that_connects_by_itself_allows_no_third_password(broker, monkeypatch, unclear_first):
    """A code page is no proof of the password, so a code that can arrive now gives no try beyond the second."""
    with website(method=None if unclear_first else "sms") as site:
        account = add(broker, site)
        lose(monkeypatch, 1 if unclear_first else 9)
        with_phone(broker, account, site, monkeypatch)
        task = ask(broker, account)
        later(broker, account)
        assert site.logins == 1 and broker.task("test", task)["status"] == "RETRYABLE"
        site.method = "sms"
        for _ in range(5):
            later(broker, account)
        assert (site.logins, broker.task("test", task)["status"]) == (2, "NEEDS_USER"), broker.task("test", task)


def test_a_login_sent_in_a_header_and_refused_gets_no_second_password(broker, monkeypatch):
    monkeypatch.setattr(website_login, "RESULT_SECONDS", 6)
    page = form() + """<script>document.querySelector('[type=submit]').onclick = async event => { event.preventDefault();
        const secret = event.target.form.querySelector('[type=password]').value;
        await fetch('/send', {headers: {Authorization: 'Basic ' + btoa('owner:' + secret)}});
        event.target.form.insertAdjacentHTML('beforeend', '<p>Usuario o clave no v&aacute;lidos</p>'); };</script>"""

    def answer(request, path, body):
        if path == "/send":
            site.logins += 1
            request.reply("{}", 401, kind="application/json")
        elif path == "/users/sign_in":
            request.reply(page)
        else:
            return False
        return True
    with website() as site:
        site.answer = answer
        account = add(broker, site)
        assert sign_in(broker, account)["status"] == "NEEDS_USER" and site.logins == 1


MEMBER = '<h1>Your workspace</h1><p>Everything your team needs.</p><a href="/logout">Sign out</a>'


def late(page):
    return "<h1>One moment</h1><script>setTimeout(() => { document.body.innerHTML = " + json.dumps(page) + "; }, 3000);</script>"


@pytest.mark.parametrize("after,visit,tries", [
    ({"page": MEMBER}, {"page": form()}, 2),  # It let this session in, and only the check after it is unclear.
    ({"page": MEMBER, "status": 503}, {"page": form()}, 2),
    ({"page": MEMBER}, {"page": "<h1>Cuenta bloqueada</h1>"}, 1),
    ({"page": "<h1>Usuario o clave no v&aacute;lidos</h1>", "status": 500}, None, 1),
    ({"page": "<h1>Bad gateway</h1>", "status": 502}, None, 1),  # The login itself was answered.
    ({"page": MEMBER}, {"page": "<h1>Your account has been locked</h1>"}, 1),
    ({"page": MEMBER}, {"page": "<h1>Bienvenido</h1>", "status": 429}, 1),
    ({"page": MEMBER + "<p>We emailed you a link to finish signing in.</p>"}, None, 1),
    ({"page": MEMBER + "<script>fetch('/checked')</script>"}, None, 1),
    ({"page": "<script>setTimeout(() => location.replace('/member'), 500)</script>", "status": 202,
      "headers": [("x-amzn-waf-action", "challenge")]}, None, 1),
    ({"page": late("<h1>Approve the sign-in on your phone</h1><p>Open the app and tap Yes.</p>")}, None, 1),
    ({"page": late("<h1>Verify you are human</h1>")}, None, 1),
    ({"page": "<h1>Cuenta bloqueada</h1><p>Llame a su banco.</p>"}, None, 1),  # No in words that nobody here knows.
    ({"page": "<my-page></my-page><script>document.querySelector('my-page').attachShadow({mode: 'open'}).innerHTML "
              "= '<h1>Your account has been locked</h1>'</script>"}, None, 1),
], ids=["member", "failed", "visit-spanish", "error-spanish", "gateway", "visit-locked", "visit-limited", "mailed", "checked", "guarded", "device", "human", "spanish", "shadow"])
def test_a_page_after_the_password_that_may_say_no_gets_no_second_one(broker, after, visit, tries):
    def page(request, path, body):
        known = request.cookie("step")
        if request.command == "POST" and path == "/users/sign_in":
            site.logins += 1
            request.reply(status=303, redirect="/after", cookie="step=1; Path=/")
        elif path == "/after":
            request.reply(after["page"], after.get("status", 200), headers=after.get("headers", ()))
        elif path == "/member":
            request.reply(MEMBER)
        elif known and path in {"/", "/users/sign_in"}:
            request.reply(**{"body": "<h1>Welcome</h1>", **({"body": visit["page"], "status": visit.get("status", 200)} if visit else {})})
        else:
            return False
        return True
    with website() as site:
        site.answer = page
        account = add(broker, site)
        task = ask(broker, account)
        for _ in range(3):
            later(broker, account)
        assert site.logins == tries and broker.task("test", task)["status"] == "NEEDS_USER", broker.task("test", task)


@pytest.mark.parametrize("answer,tries", [("dropped", 2), ("gateway", 2), ("hangs", 1)])
def test_a_login_without_an_answer_is_repeated_and_a_missed_answer_is_not(broker, monkeypatch, answer, tries):
    monkeypatch.setattr(website_login, "LIMIT_SECONDS", 12)

    def login(request, path, body):
        if request.command != "POST" or path != "/users/sign_in":
            return False
        site.logins += 1
        if answer == "gateway":
            request.reply("<h1>502 Bad gateway</h1><p>Please try again in a few minutes.</p>", 502)
        elif answer == "hangs":  # The website answered, and its page stopped before anyone could read it.
            request.reply("<h1>Your account has been locked</h1><script>for (;;);</script>")
        request.close_connection = True
        return True
    with website() as site:
        site.answer = login
        account = add(broker, site)
        if tries == 1:
            stopped(broker, account, "website_sign_in_unconfirmed")
        else:
            repeated_once(broker, account)
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER" and site.logins == tries


CLEAR = {"kind": "none", "member": True}


@pytest.mark.parametrize("page,network,login,refuses", [
    (CLEAR, {"replies": 1}, {}, False),
    (CLEAR, {}, {"said_no": True}, True),
    (CLEAR, {"checks": 1}, {}, True),
    (CLEAR, {"refusals": 1}, {}, True),
    ({**CLEAR, "error": True}, {}, {}, True),
    ({**CLEAR, "captcha": True}, {}, {}, True),
    ({**CLEAR, "refuses": True}, {}, {}, True),
    ({**CLEAR, "waits": True}, {}, {}, True),
    ({"kind": "none"}, {}, {}, True),
    ({"kind": "device", "member": True}, {}, {}, True),
    ({"kind": "code", "waits": True}, {"replies": 1}, {}, False),  # "We sent you a code" is what such a page says.
    ({"kind": "code", "refuses": True}, {"replies": 1}, {}, True),
    ({"kind": "code"}, {"replies": 1}, {"completed": ["sms"]}, True),
    ({"kind": "password"}, {}, {}, False),
    ({"kind": "password"}, {"replies": 1}, {}, True),
    (None, {}, {}, False),
    (None, {"replies": 1}, {}, True),
    ({"kind": "none", "refuses": True}, {"status": 502}, {}, False),
    ({"kind": "none"}, {"status": 502, "replies": 1}, {}, True),
    ({"kind": "none"}, {"status": 500}, {}, True),
    ({"kind": "none", "url": "chrome-error://chromewebdata/"}, {}, {}, False),
    ({"kind": "none", "url": "chrome-error://chromewebdata/"}, {"replies": 1}, {}, True),
])
def test_only_a_page_known_to_be_harmless_allows_a_repeat(monkeypatch, page, network, login, refuses):
    attempt = object.__new__(website_login.WebsiteLogin)
    values = dict(page or {})
    attempt.page = SimpleNamespace(url=values.pop("url", "https://example.com/"), wait_for_timeout=lambda _: None)
    attempt.network = SimpleNamespace(**{"checks": 0, "refusals": 0, "replies": 0, "status": 200, **network})
    for name, value in {"said_no": False, "checks": 0, "refusals": 0, "replies": 0, "completed": [], **login}.items():
        setattr(attempt, name, value)
    monkeypatch.setattr(website_login, "find", lambda _: website_login.LOADING if page is None else website_login.Form(**values))
    assert attempt.may_refuse() is refuses


def test_a_code_that_could_not_be_fetched_is_no_refusal(broker, monkeypatch):
    """The website accepted the password and waits for a code. Only the owner's phone was busy."""
    with website(method="sms") as site:
        account = add(broker, site)
        with_phone(broker, account, site, monkeypatch)()
        fetch, busy = website_login.WebsiteLogin.code, []

        def code(login, *args):
            if not busy:
                busy.append(1)
                raise AccessError("RETRYABLE", "account_busy")
            return fetch(login, *args)
        monkeypatch.setattr(website_login.WebsiteLogin, "code", code)
        assert sign_in(broker, account)["reason"] == "website_sign_in_unclear"
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and (site.logins, site.codes) == (2, 1)


def test_an_unclear_stop_from_an_earlier_version_waits_for_its_owner(broker):
    """Its record cannot say whether the website said no."""
    with website() as site:
        account = add(broker, site)
        broker.store.put(website_login.IN_DOUBT + account, {"started": time.time()})
        stop = broker.store.challenge(account, "unknown", "website_sign_in_unconfirmed")
        task = ask(broker, account)
        for _ in range(3):
            later(broker, account)
        assert site.logins == 0 and broker.task("test", task)["status"] == "NEEDS_USER"
        job, _ = owner_check(broker, account, reviewed=[stop["id"]])
        assert job["status"] == "CONNECTED" and site.logins == 1


@pytest.mark.parametrize("status,tries", [(200, 1), (400, 1), (401, 1), (403, 1), (422, 1), (429, 1), (500, 1), (503, 1), (502, 2), (504, 2)])
def test_only_a_website_that_did_not_answer_gets_a_second_password(broker, monkeypatch, status, tries):
    """The page shows nothing and changed the password first, so only the status tells."""
    monkeypatch.setattr(website_login, "RESULT_SECONDS", 6)
    with website("silent-" + str(status)) as site:
        account = add(broker, site)
        if tries == 1:
            stopped(broker, account, "website_sign_in_unconfirmed")
        else:
            repeated_once(broker, account)
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER"
        assert [path for method, path, _ in site.paths if method == "POST"] == ["/silent"] * tries


def owner_check(broker, account, **body):
    """The owner checks a website in the app. Also says what the app shows for it afterwards."""
    broker.store.put("login-attempt:" + account, 0)
    server, token = make_owner_server(broker, guided=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with httpx.Client(base_url=base, trust_env=False, timeout=30,
                          headers={"Authorization": "Bearer " + token, "Origin": base}) as client:
            ident = client.post("/owner/verify", json={"account": account, **body}).json()["id"]
            for bad in (True, "", ["x"], [1], ["0" * 32] * 21):
                assert client.post("/owner/verify", json={"account": account, "reviewed": bad}).status_code == 400
            deadline = time.monotonic() + 60
            while (job := client.get("/owner/state").json()["connection_jobs"][ident])["status"] == "RUNNING":
                assert time.monotonic() < deadline
                time.sleep(0.1)
            shown, = [item for item in client.get("/owner/state").json()["accounts"] if item["account"] == account]
            return job, shown
    finally:
        server.shutdown()
        server.server_close()


def test_the_owner_can_try_a_stopped_website_again(broker):
    with website(method="totp") as site:
        account = add(broker, site)
        first = stopped(broker, account, "browser_totp_required")["challenge"]
        assert site.logins == 1
        # A check without the stop that its owner saw types nothing and keeps the reason.
        job, shown = owner_check(broker, account)
        assert job["reason"] == "browser_totp_required" and site.logins == 1, job
        assert [item["id"] for item in shown["challenges"]] == [first["id"]]
        # One press is one more try. Its own result replaces the stop the owner reviewed.
        job, shown = owner_check(broker, account, reviewed=[first["id"]])
        assert (job["status"], job["reason"]) == ("NEEDS_USER", "browser_totp_required") and site.logins == 2, job
        second, = shown["challenges"]
        assert second["id"] != first["id"] and second["diagnostics"]["markers"]["totp"]
        # An old screen approves nothing newer, and no other request gets a try of its own.
        job, shown = owner_check(broker, account, reviewed=[first["id"]])
        assert job["reason"] == "browser_totp_required" and site.logins == 2, job
        assert [item["id"] for item in shown["challenges"]] == [second["id"]]
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER" and site.logins == 2


def test_live_connections_do_not_delay_or_freeze_a_sign_in(broker):
    with website("busy") as site:
        account = add(broker, site)
        started = time.monotonic()
        assert sign_in(broker, account)["status"] == "COMPLETED"
        # Loose on purpose: a frozen worker never returns, a waiting one takes over 40 seconds.
        assert time.monotonic() - started < 40
        assert not any(path == "/live" for _, path, _ in site.paths)


def test_a_separate_login_server_needs_the_owners_approval(broker):
    with website("api") as site:
        account = add(broker, site, "/login")
        stopped(broker, account, "website_address_not_approved")
        assert site.logins == 0
        spec = broker.store.config().accounts[account]
        assert sites.owner_view(broker.store, account, spec)["address_to_review"] == site.separate
        for address in (site.outside, site.separate + "/", "https://example.org"):
            with pytest.raises(Exception, match="website_address_changed"):
                sites.approve_address(broker.store, {"account": account, "address": address, "consent": True})
        broker.store.put(website_login.IN_DOUBT + account, USED)
        sites.approve_address(broker.store, {"account": account, "address": site.separate, "consent": True})
        assert not broker.store.pending(account) and not broker.store.get(website_login.IN_DOUBT + account)
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.logins == 1


@pytest.mark.parametrize("kind,reason,attempts", [
    ("query-form", "website_form_unsafe", 0),
    ("elsewhere-form", "website_address_not_approved", 0),
    ("leaves", "website_address_not_approved", 0),
    ("passed-on", "website_address_not_approved", 1),
    ("captcha", "browser_captcha_required", 0),
    ("framed", "website_form_not_recognized", 0),
    ("sign-up", "website_form_not_recognized", 0),
    ("newsletter", "website_form_not_recognized", 0),
    ("passkey", "browser_passkey_required", 1),
    ("device", "browser_device_required", 1),
    ("new-password", "browser_recovery_required", 1),
    ("locked", "website_sign_in_unconfirmed", 1),
    ("halfway", "website_sign_in_unconfirmed", 1),
    ("choice", "browser_sms_required", 1),  # It offers "Text me", and no phone is connected.
    ("empty", "website_address_not_approved", 1),  # Its scripts come from an address the owner may review.
])
def test_unsafe_or_unknown_pages_stop_without_sharing_the_password(broker, kind, reason, attempts):
    with website(kind) as site:
        account = add(broker, site)
        stopped(broker, account, reason)
        assert site.logins == attempts and not carried(site)
        assert not any(DEMO_PASSWORD[::-1] in "".join(item) for item in site.elsewhere)
        assert not any(DEMO_PASSWORD in query for *_, query in site.paths)
        # A stopped sign-in is never tried again by itself.
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER" and site.logins == attempts


@pytest.mark.parametrize("kind,reason,checks", [("captcha", "browser_captcha_required", ["widget"]),
    ("guarded", "browser_captcha_required", ["answer"]), ("checked-login", "website_refused_automatic_login", ["background"]),
    ("passkey", "browser_passkey_required", [])])
def test_the_saved_details_say_where_a_check_for_humans_was_seen(broker, kind, reason, checks):
    with website(kind) as site:
        account = add(broker, site)
        stopped(broker, account, reason)
        assert broker.store.get(browser_diagnostics.PREFIX + account)["diagnostics"]["checks"] == checks


def test_a_login_page_that_moved_to_another_website_receives_nothing(broker):
    with website("moved") as site:
        account = add(broker, site, "/login")
        stopped(broker, account, "website_address_not_approved")
        assert not carried(site) and not any(USER in "".join(item) for item in site.elsewhere)


def test_a_wrong_password_is_tried_once_until_the_owner_changes_it(broker):
    with website() as site:
        account = add(broker, site, password="fictional-old-password")
        stopped(broker, account, "website_sign_in_rejected")
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER" and site.logins == 1
        export = f"url,username,password\n{site.origin}/users/sign_in,{USER},{DEMO_PASSWORD}\n"
        preview = password_import.preview(broker.store, export)
        row, = preview["rows"]
        broker.store.put(website_login.IN_DOUBT + account, USED)
        password_import.apply(broker, preview["id"], [{"row": row["id"], "account": account, "operations": ["session"]}], ["test"])
        assert not broker.store.pending(account) and not broker.store.get(website_login.IN_DOUBT + account)
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.logins == 2


@pytest.mark.parametrize("kind", ["native", "name-first"])
def test_a_username_the_browser_refuses_is_named_and_nothing_is_sent(broker, monkeypatch, kind):
    monkeypatch.setattr(website_login, "RESULT_SECONDS", 60)  # The answer comes from the browser, not from waiting.
    with website(kind) as site:
        account = add(broker, site, username="owner")
        started = time.monotonic()
        result = stopped(broker, account, "website_username_not_accepted")
        assert time.monotonic() - started < 45 and result["challenge"]["kind"] == "login"
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER"
        assert not any(method == "POST" for method, *_ in site.paths)
        # The login the owner uses there now ends this stop, even with the same password.
        site.kind = "native"
        export = f"url,username,password\n{site.origin}/users/sign_in,{USER},{DEMO_PASSWORD}\n"
        preview = password_import.preview(broker.store, export)
        row, = preview["rows"]
        password_import.apply(broker, preview["id"], [{"row": row["id"], "account": account, "operations": ["session"]}], ["test"])
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.logins == 1


@pytest.mark.parametrize("kind", ["own-button", "own-handler", "slow-name"])
def test_a_page_that_sends_its_own_form_still_takes_a_plain_username(broker, kind):
    with website(kind) as site:
        site.user = "owner"
        account = add(broker, site, username="owner")
        assert sign_in(broker, account)["status"] == "COMPLETED" and site.logins == 1


def test_a_page_that_sent_the_login_its_own_way_is_not_blamed_on_the_username(broker):
    with website("encoded") as site:
        stopped(broker, add(broker, site, username="owner"), "website_sign_in_rejected")
        assert ("POST", "/encoded", "") in site.paths


CHECK, REJECTED, UNSURE = "website_refused_automatic_login", "website_sign_in_rejected", "website_sign_in_unconfirmed"


@pytest.mark.parametrize("kind,reason,turned", [
    ("checked-button", CHECK, 0),  # The button waits for it.
    ("checked-form", CHECK, 0),    # The whole form waits for it.
    ("checked-login", CHECK, 1),   # It answered the login itself.
    ("checked-mixed", CHECK, 1),   # The same, with a password the page changed first.
    ("checked-name", CHECK, 1),    # It answered the name. No password was typed.
    ("checked-next", CHECK, 0),    # The password form after the name waits for it.
    ("checked-silent", UNSURE, 0),   # The website refused the login without a word.
    ("checked-both", UNSURE, 1),     # Nobody can tell which answer was for the login.
    ("checked-spoken", REJECTED, 0),  # The website said so, and the check was about something else.
])
def test_a_check_for_humans_is_named_and_the_password_is_not_blamed(broker, monkeypatch, kind, reason, turned):
    monkeypatch.setattr(website_login, "RESULT_SECONDS", 8)
    with website(kind) as site:
        account = add(broker, site)
        stopped(broker, account, reason)
        posts = [path for method, path, _ in site.paths if method == "POST"]
        assert posts.count("/checked") == turned and not site.logins
        assert sign_in(broker, account, again=True)["status"] == "NEEDS_USER"
        assert [path for method, path, _ in site.paths if method == "POST"] == posts  # Never sent again.


@pytest.mark.parametrize("kind,password,status,reason", [
    ("checked-extra", DEMO_PASSWORD, "COMPLETED", None), ("checked-extra", "fictional-old-password", "NEEDS_USER", REJECTED),
    ("checked-retry", DEMO_PASSWORD, "COMPLETED", None), ("checked-retry", "fictional-old-password", "NEEDS_USER", REJECTED)])
def test_the_websites_own_answer_counts_more_than_a_check(broker, kind, password, status, reason):
    with website(kind) as site:
        result = sign_in(broker, add(broker, site, password=password))
        assert (result["status"], result.get("reason")) == (status, reason) and site.logins == 1
        assert any(path == "/checked" for _, path, _ in site.paths)


@pytest.mark.parametrize("kind", ["checked-code", "checked-changedcode", "checked-autocode"])
def test_a_check_that_answers_a_code_does_not_blame_the_code(broker, monkeypatch, kind):
    monkeypatch.setattr(website_login, "RESULT_SECONDS", 8)
    with website(kind, method="totp") as site:
        account = add(broker, site)
        stopped(broker, account, "browser_totp_required")
        saved = sites.connect_method(broker.store, {"account": account, "method": "totp", "consent": True})
        review = authenticator_import.batch_preview(broker.store, [uri()])
        authenticator_import.batch_apply(broker.store, review["id"], [{"source": saved["source"], "index": 0}])
        broker.tick()
        result = sign_in(broker, account, again=True)
        assert (result["status"], result["reason"]) == ("NEEDS_USER", CHECK)
        assert ("POST", "/checked", "") in site.paths and not site.codes


def test_a_username_too_long_for_its_field_is_named_and_nothing_is_sent(broker):
    with website("short-name") as site:
        account = add(broker, site)
        assert stopped(broker, account, "website_username_not_accepted")["challenge"]["kind"] == "login"
        assert not any(method == "POST" for method, *_ in site.paths)


def test_a_maintenance_page_is_never_reported_as_signed_in(broker):
    with website() as site:
        account = add(broker, site)
        assert sign_in(broker, account)["status"] == "COMPLETED"
        site.down = True
        result = sign_in(broker, account, again=True)
        assert result["status"] == "NEEDS_USER" and site.logins == 1


def test_waiting_codes_belong_to_one_website(broker, monkeypatch):
    # Delivery itself is covered by the phone and mailbox tests.
    with website(method="sms") as site:
        account = add(broker, site)
        stopped(broker, account, "browser_sms_required")
        source = sites.connect_method(broker.store, {"account": account, "method": "sms", "consent": True, "sender": "Example",
                                                     "template": "Your Example verification code is {code}"})["source"]
        with broker.store.db() as db:
            broker.store.put("source:" + source, {"enabled": True}, db=db)
            broker.store.put("phone-pair:" + source, {"token": "fictional"}, db=db)
        monkeypatch.setattr(broker.codes, "phone_ready", None)
        broker.tick()
        site.deliver = lambda code: broker.store.put("code-window:" + source, {
            **broker.store.get("code-window:" + source), "incoming": [{"code": code}]})
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED" and site.codes == 1
        assert time.time() - broker.store.get("login-attempt:" + account) < 60


def with_authenticator(broker, account):
    saved = sites.connect_method(broker.store, {"account": account, "method": "totp", "consent": True})
    review = authenticator_import.batch_preview(broker.store, [uri()])
    authenticator_import.batch_apply(broker.store, review["id"], [{"source": saved["source"], "index": 0}])


def with_phone(broker, account, site, monkeypatch):
    """The owner's connected phone. Its pairing and its texts are covered by the phone tests."""
    source = account + "-sms"

    def connect(store, account):
        sites.connect_method(store, {"account": account, "method": "sms", "consent": True, "sender": "Example",
                                     "template": "Your Example verification code is {code}"})
        with store.db() as db:
            store.put("source:" + source, {"enabled": True}, db=db)
            store.put("phone-pair:" + source, {"token": "fictional"}, db=db)
        sites.methods_ready(store)
        return not store.pending(account)
    monkeypatch.setattr(broker.codes, "phone_ready", None)
    monkeypatch.setattr(phone, "connected", lambda store: True)

    def by_itself(store, account):
        with monkeypatch.context() as service:  # The service is not the owner, so earlier tries still count.
            service.setattr(sites, "new_start", lambda *_: None)
            return connect(store, account)
    monkeypatch.setattr(sites, "connect_phone", by_itself)
    site.deliver = lambda code: broker.store.put("code-window:" + source, {
        **(broker.store.get("code-window:" + source) or {}), "incoming": [{"code": code}]})
    return lambda: connect(broker.store, account)


@pytest.mark.parametrize("kind", ["passkey-first", "key-first", "phone-first"])
def test_a_connected_authenticator_is_used_when_the_page_first_asks_for_something_else(broker, kind):
    with website(kind, method="totp") as site:
        account = add(broker, site)
        with_authenticator(broker, account)
        assert sign_in(broker, account)["status"] == "COMPLETED"
        assert (site.logins, site.codes, site.asked) == (1, 1, [])
        visited = [path for _, path, _ in site.paths if path.startswith("/second")]
        assert visited == ["/second", "/second/app", "/second/app"]


@pytest.mark.parametrize("kind", ["passkey-first", "key-first", "phone-first", "app-first", "plain-send", "chooses"])
def test_the_connected_phone_is_used_and_one_text_is_requested(broker, kind, monkeypatch):
    with website(kind, method="sms") as site:
        account = add(broker, site)
        with_phone(broker, account, site, monkeypatch)()
        result = sign_in(broker, account)
        assert result["status"] == "COMPLETED", (result, site.paths)
        assert (site.logins, site.codes, site.asked) == (1, 1, ["sms"])


@pytest.mark.parametrize("kind", ["passkey-first", "app-first"])
def test_the_phone_connects_itself_when_the_page_offers_a_text(broker, kind, monkeypatch):
    with website(kind, method="sms") as site:
        account = add(broker, site)
        with_phone(broker, account, site, monkeypatch)
        first = sign_in(broker, account)
        assert (first["status"], first["reason"]) == ("RETRYABLE", "website_phone_connected"), first
        assert not site.asked  # No text is requested before the phone can read it.
        assert sign_in(broker, account, again=True)["status"] == "COMPLETED"
        assert (site.logins, site.asked) == (2, ["sms"])


@pytest.mark.parametrize("kind,reason", [
    ("passkey-first", "browser_totp_required"), ("app-first", "browser_totp_required"), ("plain-send", "browser_sms_required"),
    ("two-phones", "website_code_method_unknown"), ("other-host", "website_address_not_approved"),
    ("passkey-only", "website_code_method_unknown"), ("robot", "browser_captcha_required")])
def test_an_offered_way_that_is_not_connected_is_named_and_not_used(broker, kind, reason):
    with website(kind, method="totp") as site:
        account = add(broker, site)
        stopped(broker, account, reason)
        assert (site.logins, site.codes, site.asked) == (1, 0, []) and not carried(site)
        assert [path for _, path, _ in site.paths if path.startswith("/second")] == ["/second"]
        assert not any(path.startswith("/second") for _, path, _ in site.elsewhere)


@pytest.mark.parametrize("kind", ["two-phones", "same-page", "robot"])
def test_an_unclear_choice_is_left_to_the_owner(broker, kind, monkeypatch):
    with website(kind, method="sms") as site:
        account = add(broker, site)
        with_phone(broker, account, site, monkeypatch)()
        with_authenticator(broker, account)
        assert sign_in(broker, account)["status"] == "NEEDS_USER"
        assert (site.logins, site.codes, site.asked) == (1, 0, [])
        assert len([path for _, path, _ in site.paths if path.startswith("/second")]) <= 3


def test_the_owner_can_see_what_kind_of_page_stopped_the_sign_in(broker):
    with website("key-first", method="totp") as site:
        account = add(broker, site)
        stopped(broker, account, "browser_totp_required")
        seen = broker.store.get(browser_diagnostics.PREFIX + account)["diagnostics"]["markers"]
        assert {name for name, value in seen.items() if value} == {"method", "passkey", "totp", "sms"}


@pytest.mark.parametrize("kind,requested,visited", [("redraws", 1, 3), ("sent-already", 1, 2), ("code-sent", 1, 2), ("unsaid", 1, 2), ("app-sends", 0, 2), ("covered", 0, 1), ("settings", 0, 1)])
def test_one_message_at_most_and_nothing_but_a_clear_choice_is_pressed(broker, kind, requested, visited, monkeypatch):
    with website(kind, method="sms") as site:
        account = add(broker, site)
        with_phone(broker, account, site, monkeypatch)()
        with_authenticator(broker, account)
        result = sign_in(broker, account)
        assert result["status"] == "NEEDS_USER" and (site.logins, site.codes) == (1, 0), result
        assert len(site.asked) == requested, site.paths
        assert len([path for method, path, _ in site.paths if method == "GET" and path.startswith("/second")]) == visited, site.paths
        assert result["reason"] in {"website_code_method_unknown", "browser_sms_required", "website_sign_in_unconfirmed"}, result

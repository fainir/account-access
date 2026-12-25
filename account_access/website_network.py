"""Keep a typed password or code on the addresses its owner approved.

Ordinary websites need scripts and files from other hosts, so a page with no
private value on it can read broadly. Once a password or code is typed, the
whole browser is sealed for good: only approved addresses can be reached, and
files from other hosts come from memory. A script may keep a copy of what was
typed in the website's own storage, so every browser that opens a saved session
is sealed from the start. A typed value may never be part of any address.

An approved website can still misuse its own login, exactly as it could in the
owner's browser.
"""

import base64
import json
import re
import time
from urllib.parse import quote, quote_plus, unquote_plus, urljoin, urlsplit

from playwright.sync_api import Error as PlaywrightError

from .errors import AccessError
from .models import origin
from .website_gate import Gate

POLL_SECONDS = 4
READS = frozenset({"GET", "HEAD", "OPTIONS"})
NO = frozenset({401, 403, 423, 429})  # A page with this status says no, or not now.
UNANSWERED = frozenset({502, 504, *range(520, 525)})  # A gateway says that the website itself did not answer.
FILES = frozenset({"script", "stylesheet"})
KINDS = frozenset({"document", "script", "stylesheet", "xhr", "fetch"})
MAX_FILES, MAX_FILE_BYTES = 400, 48_000_000
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
HOST = re.compile(rf"(?:{LABEL}\.)+[a-z]{{2,63}}")
LOCAL = ("localhost", "local", "localdomain", "internal", "intranet", "corp", "test", "invalid",
         "onion", "alt", "arpa", "example", "lan", "home")


# Names under which unrelated owners can each register their own host.
SECOND_LEVEL = frozenset({"ac", "biz", "co", "com", "edu", "gen", "go", "gob", "gov", "gouv", "gv", "idf", "info", "k12",
                          "ltd", "me", "mil", "muni", "ne", "net", "nhs", "nom", "or", "org", "plc", "sch"})
SHARED = frozenset({"amazonaws.com", "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net",
                    "firebaseapp.com", "fly.dev", "github.io", "gitlab.io", "glitch.me", "herokuapp.com",
                    "myshopify.com", "netlify.app", "ngrok.app", "ngrok.io", "onrender.com", "pages.dev",
                    "replit.app", "surge.sh", "trycloudflare.com", "vercel.app", "web.app", "webflow.io",
                    "wixsite.com", "wordpress.com", "workers.dev",
                    # Services that give each customer a host of their own.
                    "amazoncognito.com", "atlassian.net", "auth0.com", "azurefd.net", "azurestaticapps.net", "b2clogin.com",
                    "bamboohr.com", "deno.dev", "force.com", "freshdesk.com", "helpscoutdocs.com", "hubspotpagebuilder.com",
                    "my.salesforce.com", "myfreshworks.com", "notion.site", "okta.com", "oktapreview.com", "onelogin.com",
                    "r2.dev", "railway.app", "run.app", "service-now.com", "sharepoint.com", "squarespace.com", "supabase.co",
                    "gitbook.io", "readme.io", "statuspage.io", "teachable.com", "thinkific.com", "weebly.com", "windows.net", "zendesk.com", "zohodesk.com",
                    # Names sold to unrelated owners below an ordinary ending.
                    "ae.org", "africa.com", "eu.org", "ghost.io", "br.com", "cn.com", "co.com", "co.nl", "com.de", "com.se", "de.com", "eu.com",
                    "gb.net", "gr.com", "hu.net", "in.net", "jp.net", "jpn.com", "kr.com", "mex.com", "no.com", "qc.com",
                    "ru.com", "sa.com", "se.net", "uk.com", "uk.net", "us.com", "us.org", "za.com"})
# Names a website gives its own pages. Any other first name may belong to someone else's customer.
OWN_PAGES = frozenset({"www", "m", "web", "app", "apps", "my", "login", "signin", "sign-in", "account", "accounts", "auth",
                       "id", "identity", "sso", "secure", "portal", "member", "members", "dashboard", "console", "admin",
                       "cloud", "dash", "panel", "manage", "platform", "profile", "myaccount", "my-account", "user", "users",
                       "client", "clients", "customer", "customers", "passport", "signup", "register", "checkout",
                       "developer", "developers", "idp", "iam"})


def public(url, test_mode=False):
    """A public HTTPS address, never this Mac, its network or a literal address."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return False
    if parts.username or parts.password:
        return False
    if test_mode and parts.scheme == "http" and host == "127.0.0.1" and port:
        return True
    return bool(parts.scheme == "https" and port in (None, 443) and len(host) <= 253 and HOST.fullmatch(host)
                and not any(host == name or host.endswith("." + name) for name in LOCAL))


def shared(domain):
    """Whether unrelated owners can register names directly under this domain."""
    first, _, last = domain.partition(".")
    return not last or domain in SHARED or "." not in last and len(last) == 2 and first in SECOND_LEVEL


def family(url):
    """The part of a host name its owner is known to control, judged narrowly."""
    host = urlsplit(url).hostname or ""
    parent = host.partition(".")[2]
    return host if shared(parent) or host.replace(".", "").isdigit() else parent


def mail_domain(url):
    """The domain whose codes a website may use before its owner has reviewed a sender."""
    host = urlsplit(url).hostname or ""
    while host.partition(".")[0] in OWN_PAGES and (parent := family("https://" + host)) != host:
        host = parent
    return host


def encodings(value):
    """The forms in which ordinary login pages send a typed value."""
    raw = value.encode()
    forms = {value, quote(value), quote(value, safe=""), quote_plus(value), json.dumps(value)[1:-1],
             json.dumps(value, ensure_ascii=False)[1:-1], raw.hex()}
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        forms.add(encoder(raw).decode().rstrip("="))
    return {form for form in forms if form}


class WebsiteNetwork:
    """One browser context's requests. Only its single top-level page may load anything."""

    def __init__(self, chromium, approved, *, state=None, files=None, sealed=False, test_mode=False, authorization=None):
        self.approved, self.test_mode = frozenset(approved), test_mode
        self.authorization = authorization
        self.page = self.session = None
        self.secrets = set()
        self.sealed = sealed
        self.files = dict(files or {})  # Other hosts' scripts and styles, read before anything private.
        self.pending = {}
        self.changed = time.monotonic()
        self.missing = 0           # Scripts a sealed page could not have.
        self.left = None            # Another address that the page moved to once sealed.
        self.unsafe = False         # A password or code was about to enter a URL.
        self.unapproved = None      # The address a blocked password or code was meant for.
        self.blocked = {}           # Other addresses the page tried to send to.
        self.asked = 0              # Every request that left.
        self.started = 0            # Requests that left with a password or code.
        self.sent = 0               # Those that the website answered.
        self.judged = {}            # The same requests with their last status: None while open, 0 without the website's own answer.
        self.status = None          # HTTP status of the current top-level page.
        self.verification = False   # The website's documented bot-check response.
        self.checking = False       # A documented automatic check that replaces its own page.
        self.checks = 0             # Times the same check answered a background request instead of the website.
        self.answered = 0           # Data the page sent that the website itself answered.
        self.replies = 0            # Answers to sent data that may have judged it. Counted before the page sees them.
        self.refusals = 0           # Answers and pages whose HTTP status says no, or that check for humans.
        self.gate = Gate(self.allows, test_mode=test_mode)
        try:
            context = self.context = chromium.new_context(
                storage_state=state, service_workers="block", accept_downloads=False, proxy=self.gate.proxy)
        except PlaywrightError:
            self.gate.close()
            raise
        context.route("**/*", self.route)
        # An unanswered socket never reaches its server. Closing it here would
        # wait for the browser from inside its own event and stop this worker.
        context.route_web_socket("**/*", lambda socket: None)

    def allows(self, host, port):
        """Asked by the gate for every connection, from any part of the browser."""
        site = f"http://{host}:{port}" if self.test_mode and host == "127.0.0.1" else f"https://{host}"
        return ((port == 443 or site.startswith("http:")) and public(site, self.test_mode)
                and (site in self.approved or not self.sealed))

    def close(self):
        try:
            self.context.close()
        finally:
            self.gate.close()

    def open(self):
        page = self.page = self.context.new_page()
        self.context.on("page", lambda other: other.close() if other is not page else None)
        page.on("response", self.response)
        page.on("requestfinished", self.loaded)
        page.on("requestfailed", self.failed)
        try:
            session = self.session = self.context.new_cdp_session(page)
            session.on("Fetch.requestPaused", self.redirect)
            session.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Response"}]})
        except PlaywrightError:
            # Redirects cannot be checked without this. Never load a page unguarded.
            page.close()
            raise AccessError("RETRYABLE", "browser_guard_unavailable") from None
        return page

    def seal(self, *values):
        """Call before typing. From here this browser reaches only approved addresses."""
        for value in values:
            self.secrets |= encodings(value)
        self.sealed = True
        self.gate.recheck()

    def idle(self, seconds):
        """Nothing is loading. A page's own long-running read does not count."""
        now = time.monotonic()
        waiting = [request for request, (started, poll) in self.pending.items() if not poll or now - started < POLL_SECONDS]
        return not waiting and now - self.changed >= seconds

    def carries(self, text):
        return bool(text) and any(secret in text for secret in self.secrets)

    def related(self, url):
        host = urlsplit(url).hostname or ""
        return any(host == name or host.endswith("." + name) for name in map(family, self.approved)
                   if not name.replace(".", "").isdigit())

    def refuse(self, url, method, kind, body=None):
        """Return why this request must stop, or None."""
        if kind not in KINDS or not public(url, self.test_mode):
            return "unsupported"
        site = origin(url)
        if self.carries(url) or self.carries(unquote_plus(url)):
            self.unsafe = True
            return "secret_in_url"
        if site in self.approved:
            return None
        if self.carries(body):
            self.unapproved = site
            return "unapproved_address"
        if self.sealed:
            if kind == "document":
                self.left = site
            self.missing += kind == "script"
            self.note(site, kind)
            return "unapproved_address"
        if method in READS:
            return None
        # A page that has not been given anything private may load its own data.
        if self.page is not None and site == origin(self.page.url or "about:blank"):
            return None
        self.note(site, kind)
        return "unapproved_address"

    def note(self, site, kind):
        if (site in self.blocked or len(self.blocked) < 32):
            self.blocked[site] = self.blocked.get(site, 0) + 1

    @staticmethod
    def body(request):
        try:
            return request.post_data
        except UnicodeDecodeError:
            return (request.post_data_buffer or b"").decode("latin-1")

    def route(self, route):
        request = route.request
        try:
            if self.authorization is not None:
                if self.authorization.defer(lambda: self.route(route)):
                    return
                self.authorization.check()
            try:
                frame = request.frame
                allowed = frame.parent_frame is None and frame.page is self.page
            except PlaywrightError:
                allowed = False  # Not a page request, or its page is gone.
            body = self.body(request)
            if allowed and self.sealed and request.method == "GET" and request.url in self.files:
                status, headers, content = self.files[request.url]
                route.fulfill(status=status, headers=headers, body=content)
                return
            if not allowed or self.refuse(request.url, request.method, request.resource_type, body):
                route.abort("blockedbyclient")
                return
            self.asked += 1
            self.started += self.carries(body)
            if self.carries(body):
                self.judged[request] = None
            self.changed = time.monotonic()
            self.pending[request] = (self.changed, request.method in READS and request.resource_type in {"xhr", "fetch"})
            if self.authorization is not None and self.carries(body):
                with self.authorization.authorize():
                    route.continue_()  # The password's source must still be connected as it leaves.
            else:
                route.continue_()
        except AccessError:
            self.stop(route)
        except PlaywrightError:
            pass  # The page closed before this request was sent.

    @staticmethod
    def stop(route):
        try:
            route.abort("blockedbyclient")
        except PlaywrightError:
            pass

    def header(self, request):
        """Whether this request sends the login in a header, as some pages do without a form."""
        return any(self.carries(value) or name.lower() == "authorization" and value.lower().startswith("basic ")
                   for name, value in request.get("headers", {}).items())

    def redirect(self, event):
        """Playwright reports only the first address. Check each redirect as well."""
        request, status = event["request"], event.get("responseStatusCode")
        try:
            if status and status not in UNANSWERED and (self.header(request) or request["method"] not in READS and (
                    origin(request["url"]) in self.approved and not urlsplit(request["url"]).path.startswith("/cdn-cgi/")
                    or self.carries(request.get("postData")))):
                self.replies += 1
            if status in {301, 302, 303, 307, 308}:
                places = [item["value"] for item in event.get("responseHeaders", [])
                          if item["name"].lower() == "location"]
                method = request["method"]
                if status == 303 or (status in {301, 302} and method == "POST"):
                    method = "GET" if method != "HEAD" else method
                body = request.get("postData") if method not in READS else None
                if (len(places) != 1 or self.refuse(urljoin(request["url"], places[0]).partition("#")[0], method,
                                                    event["resourceType"].lower(), body)
                        or (method not in READS and origin(urljoin(request["url"], places[0])) not in self.approved)):
                    self.session.send("Fetch.failRequest",
                                      {"requestId": event["requestId"], "errorReason": "BlockedByClient"})
                    return
            self.session.send("Fetch.continueResponse", {"requestId": event["requestId"]})
        except (PlaywrightError, ValueError):
            pass  # A closed page has no request to continue.

    def response(self, response):
        try:
            request = response.request
            if request.resource_type in {"xhr", "fetch"}:
                # A page that ignores a reply's body never reports it finished.
                self.finished(request)
            check = response.headers.get("x-amzn-waf-action")
            human = response.headers.get("cf-mitigated") == "challenge" or check == "captcha"
            main = request.is_navigation_request() and response.frame == self.page.main_frame
            carries = bool(self.secrets) and request.method not in READS and self.carries(self.body(request))
            checked = not main and (human or check == "challenge") and origin(request.url) in self.approved
            if response.status not in {301, 302, 303, 307, 308}:
                self.judge(request, 0 if checked else response.status)
            if checked:
                self.checks += 1
            else:
                self.sent += carries
                # The protection service's own reports go to the same address, under this reserved path.
                own = (request.method not in READS and origin(request.url) in self.approved
                       and not urlsplit(request.url).path.startswith("/cdn-cgi/"))
                self.answered += own
                self.refusals += own and 400 <= response.status < 500 or main and (response.status in NO or human or bool(check))
            if main and response.status not in {301, 302, 303, 307, 308}:
                self.status = response.status
                self.verification = human
                self.checking = check == "challenge"
        except PlaywrightError:
            pass

    def loaded(self, request):
        """Keep other hosts' files, so a sealed page can still use them without a connection."""
        self.finished(request)
        try:
            if (self.sealed or request.resource_type not in FILES or request.method != "GET" or request.redirected_from
                    or origin(request.url) in self.approved or len(self.files) >= MAX_FILES):
                return
            response = request.response()
            content = response.body()
            if sum(len(item[2]) for item in self.files.values()) + len(content) <= MAX_FILE_BYTES:
                headers = {name: value for name, value in response.headers.items()
                           if name not in {"content-encoding", "content-length", "transfer-encoding", "set-cookie"}}
                self.files[request.url] = response.status, headers, content
        except (PlaywrightError, ValueError):
            pass  # The page moved on. A sealed page simply does without this file.

    def judge(self, request, status):
        while request.redirected_from:
            request = request.redirected_from
        if request in self.judged:
            self.judged[request] = self.judged[request] or status

    def failed(self, request):
        self.judge(request, 0)
        self.finished(request)

    def finished(self, request):
        if self.pending.pop(request, None):
            self.changed = time.monotonic()

    def suggestion(self):
        """One address for the owner to review. It is never approved automatically."""
        if self.unapproved:
            return self.unapproved
        if self.left:
            return self.left
        related = [site for site in self.blocked if self.test_mode or self.related(site)]
        return max(related, key=self.blocked.get) if related else None

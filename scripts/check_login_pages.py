"""Open public login pages and report which form would be used. Types and sends nothing.

uv run python scripts/check_login_pages.py https://example.org/login ...
"""

import json
import re
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

from account_access.errors import AccessError
from account_access.models import Configuration, origin
from account_access.storage import Store, load_key
from account_access.website import login_address, profile
from account_access.website_login import LAUNCH, WebsiteLogin


class Open:
    def check(self):
        pass

    def defer(self, callback):
        return False


def describe(element):
    return element.evaluate("e => [e.tagName, e.type, e.name || e.id || '', (e.innerText || e.value || '').trim().slice(0, 24)]"
                            ".filter(Boolean).join(' ')") if element else None


def check(chromium, store, url):
    login_url = login_address(url)
    _, spec = profile(login_url)

    class Reader:
        codes = None
    Reader.store = store
    login = WebsiteLogin(Reader, chromium, "website-check", spec, Open(), None)
    login.network, login.page = login.open()
    started = time.monotonic()
    try:
        form = login.first_form()
        result = {"result": form.kind, "username": describe(form.username), "password": describe(form.password),
                  "submit": describe(form.submit)}
    except AccessError as error:
        result = {"result": error.reason}
    except PlaywrightError as error:
        result = {"result": "browser_error", "detail": re.sub(r"\s+", " ", str(error))[:90]}
    result.update(url=login_url, seconds=round(time.monotonic() - started, 1), status=login.network.status,
                  page=origin(login.page.url) if login.page.url.startswith("http") else None)
    login.network.close()
    return result


def main(urls):
    with tempfile.TemporaryDirectory() as folder, sync_playwright() as driver:
        folder = Path(folder)
        store = Store(folder, load_key(folder, folder / "check.key", create=True))
        store.configure(Configuration(accounts={}))
        chromium = driver.chromium.launch(headless=True, chromium_sandbox=True, args=LAUNCH)
        for url in urls:
            print(json.dumps(check(chromium, store, url)), flush=True)
        chromium.close()


if __name__ == "__main__":
    main(sys.argv[1:])

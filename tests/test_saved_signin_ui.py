"""An idle, approved test login should not prompt the owner to set it up twice."""

import threading

from playwright.sync_api import expect, sync_playwright

from account_access.owner import make_owner_server


def test_saved_login_on_demand_is_separate_from_access_and_real_challenges(env, monkeypatch):
    provider, broker, _ = env
    broker.store.new_client("generic")
    broker.grant("generic", "demo-web", ["summary"])
    broker.store.challenge("demo-mfa", "passkey", "browser_passkey_required")
    monkeypatch.setattr("account_access.install.install_detected", lambda store: {"status": "INSTALLED"})
    monkeypatch.setattr("account_access.catalog.entries", lambda: {})
    label = broker.store.config().accounts["demo-web"].label
    server, token = make_owner_server(broker, guided=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, chromium_sandbox=True)
            try:
                def visit(route="/", width=1440):
                    page = browser.new_page(viewport={"width": width, "height": 850})
                    page.goto(base + route + "#" + token)
                    card = page.locator(".account").filter(has=page.get_by_text(label, exact=True))
                    expect(card).to_have_count(1)
                    return page, card

                for width in (375, 1440):
                    page, card = visit(width=width)
                    expect(card.locator(".badge")).to_have_text("Sign in on request")
                    expect(card.get_by_role("link", name="Review access", exact=True)).to_have_count(0)
                    expect(page.locator("#account-count")).to_contain_text("1 on request")
                    expect(page.locator("#account-count")).not_to_contain_text("0 ready")
                    if width == 375:
                        title = page.locator("#connected-section h2").bounding_box()
                        count = page.locator("#account-count").bounding_box()
                        assert count["y"] >= title["y"] + title["height"] + 4
                    expect(page.locator("#use")).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.close()
                    page, card = visit("/manage", width)
                    expect(card.locator(".status").first).to_contain_text("Sign in on request")
                    expect(card.get_by_role("button", name="Sign in manually")).to_be_visible()
                    expect(card.get_by_text("Update saved login")).to_be_visible()
                    expect(page.locator(".challenge").first).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert page.locator(".account").evaluate_all(
                        "(cards) => cards.every(c => c.getBoundingClientRect().right <= innerWidth)")
                    page.close()
                broker.store.audit("service", "demo-web", "", "browser_execution_failed", "browser_launch")
                page, card = visit()
                expect(card.locator(".badge")).to_have_text("Sign-in needs attention")
                expect(card.get_by_role("link", name="Review access", exact=True)).to_be_visible()
                page.close()
                broker.store.audit("service", "demo-web", "", "browser_check_started")
                broker.store.challenge("demo-web", "passkey", "browser_passkey_required")
                page, card = visit()
                expect(card.locator(".badge")).to_have_text("Sign-in needs attention")
                expect(card.get_by_role("link", name="Review access", exact=True)).to_be_visible()
                page.close()
                broker.revoke(account="demo-web")
                page, card = visit()
                expect(card.locator(".badge")).to_have_text("Approval needed")
                expect(card.get_by_role("link", name="Review access", exact=True)).to_be_visible()
                assert provider.login_count == 0
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

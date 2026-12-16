"""Agent acceptance with the fictional Harel transport only. No real accounts."""

import tempfile
from pathlib import Path

import pytest

from account_access.harel_login import ACCOUNT, SMS_ACCOUNT, SOURCES
from scripts.build_signin_companion import build
from test_harel_setup import review, setup, wait  # noqa: F401
from test_harel_sms_setup import complete, sends, sms  # noqa: F401
from test_signin_companion import exercise_agents


@pytest.fixture
def tmp_path():
    # The test-only service binds an AF_UNIX socket under the fixture root.
    with tempfile.TemporaryDirectory(prefix="aa-harel-", dir="/tmp") as base:
        yield Path(base)


def fresh_check(home, broker, provider, channel, site, account):
    package = home / "offline.pyz"
    build(package)
    source = SOURCES[channel]
    generation = broker.store.get("source-generation:" + source)
    before = sends(provider)
    assert generation is not None and before > 0
    # Only expire synthetic state and advance the fixture's cooldown. Keep
    # the checked mailbox / paired relay, approved status grant and enrollment.
    broker.store.put("connection:" + account, None)
    broker.store.put("login-attempt:" + account, 0)
    provider.authenticated = False
    exercise_agents(broker, home, package, site, account)
    assert sends(provider) == before + 1
    assert provider.channel == {"email": 1, "sms": 0}[channel]
    assert broker.store.get("source-generation:" + source) == generation
    assert broker.store.get("code-window:" + source) is None


def test_agent_uses_checked_email_after_one_setup(setup, tmp_path):  # noqa: F811
    manager, broker, provider, mailbox, data = setup
    first = review(manager, data)
    manager.approve(data["id"], first["candidate"])
    assert wait(manager, data["id"], {"COMPLETED", "NEEDS_USER"})["status"] == "COMPLETED"
    previous = mailbox.fetches
    fresh_check(tmp_path, broker, provider, "email", "Harel", ACCOUNT)
    assert mailbox.fetches == previous + 1


@pytest.mark.parametrize("sms", [True], indirect=True)
def test_agent_uses_explicit_sms_after_email_then_pairing(sms, tmp_path):  # noqa: F811
    _, broker, provider, _, received = sms
    assert complete(sms)["status"] == "COMPLETED"
    previous = len(received)
    fresh_check(tmp_path, broker, provider, "sms", SMS_ACCOUNT, SMS_ACCOUNT)
    assert len(received) == previous + 1

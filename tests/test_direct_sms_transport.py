"""A direct demonstration sender cannot substitute for a paired device elsewhere."""

import time

import pytest

from account_access.errors import AccessError
from account_access.models import Configuration
from test_identity_contact_login import ACCOUNT, SOURCE, configure, owner


def test_real_mode_does_not_consult_a_demo_sender(env, monkeypatch):
    _, broker, _ = env
    configure(env)
    with owner(broker):
        config = broker.store.config().model_copy(update={"test_mode": False})
        monkeypatch.setattr(broker.store, "config", lambda: config)
        monkeypatch.setattr(broker.codes, "direct_sms", lambda *_: pytest.fail("unexpected demo route"))
        with pytest.raises(AccessError, match="phone_not_paired"):
            broker.codes.begin(SOURCE, ACCOUNT, time.time())
        assert broker.store.get("code-window:" + SOURCE) is None


@pytest.mark.parametrize("change", ["no_sender", "different_endpoint", "different_account"])
def test_an_unrelated_login_still_requires_a_phone(env, change):
    provider, broker, _ = env
    configure(env)
    account = ACCOUNT
    if change == "no_sender":
        provider.delivery = None
    elif change == "different_endpoint":
        config = broker.store.config()
        spec = config.accounts[ACCOUNT]
        spec.login_url = provider.base + "/sms/another-login"
        broker.store.configure(Configuration.model_validate(config.model_dump()))
    else:
        account = "demo-web"
    with owner(broker):
        with pytest.raises(AccessError, match="phone_not_paired"):
            broker.codes.begin(SOURCE, account, time.time())
        assert broker.store.get("code-window:" + SOURCE) is None
        assert provider.sms_count == 0

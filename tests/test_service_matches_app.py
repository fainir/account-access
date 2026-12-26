"""The app and the background service must know the same actions and refusals."""

from pathlib import Path
import re

import pytest

from scripts import build_signin_update_image as publisher

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = re.findall(r'"(owner/[a-z/-]+)"', (ROOT / "macos/OwnerGateway.swift").read_text())


def program(tmp_path, names):
    path = tmp_path / "AccountAccess-broker"
    path.write_bytes(b"\xcf\xfa\xed\xfe" + b"\0".join(name.encode() for name in names) + b"\0")
    return path


def test_a_service_with_every_action_is_accepted(tmp_path):
    publisher.check_service_actions(program(tmp_path, ACTIONS))


@pytest.mark.parametrize("name", ["owner/website/remove", "owner/website/mailbox", "owner/website/method", "owner/import/apply"])
def test_a_service_older_than_the_app_is_refused(tmp_path, name):
    with pytest.raises(ValueError, match="service_older_than_app:" + name):
        publisher.check_service_actions(program(tmp_path, [action for action in ACTIONS if action != name]))


def test_a_longer_action_does_not_hide_a_missing_one(tmp_path):
    names = [name for name in ACTIONS if name != "owner/standard-site"] + ["owner/standard-site/remove"]
    with pytest.raises(ValueError, match="service_older_than_app:owner/standard-site"):
        publisher.check_service_actions(program(tmp_path, names))


def test_an_unreadable_action_list_is_refused(tmp_path, monkeypatch):
    (tmp_path / "macos").mkdir()
    (tmp_path / "macos/OwnerGateway.swift").write_text("static let writes: Set<String> = []")
    monkeypatch.setattr(publisher, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="service_action_list_unreadable"):
        publisher.check_service_actions(program(tmp_path, ACTIONS))


def test_the_app_explains_every_refusal_of_the_service():
    service = (ROOT / "macos/OwnerGateway.swift").read_text()
    app = (ROOT / "macos/AccountAccess.swift").read_text()
    reasons = set(re.findall(r'failure\("([a-z_]+)"\)', service))
    assert {"trusted_owner_route_required", "owner_request_in_progress"} <= reasons
    # An explanation is written next to its reason, or is a shared text that other steps recognise.
    shared = dict(re.findall(r'^        static let (\w+) = "([^"]{20,})"$', app.partition("enum NothingSaved {")[2].partition("\n    }")[0], re.M))
    named = {reason: shared.get(name) for reason, name in re.findall(r'^            "([a-z_]+)": NothingSaved\.(\w+),$', app, re.M)}
    assert {reason for reason in reasons if f'"{reason}": "' not in app and not named.get(reason)} == set()
    assert "owner_request_in_progress" in named and all(named.values())

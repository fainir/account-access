"""A shell command success is not evidence that Android posted the fixture."""
from types import SimpleNamespace

import pytest

from scripts import android_journey
from scripts.android_journey import fixture_acknowledged, safe_phone_refusal


def test_only_receiver_acknowledgement_confirms_posting():
    assert fixture_acknowledged('Broadcasting: Intent { extras }\nBroadcast completed: result=1, data="fixture_notification_posted"\n')


@pytest.mark.parametrize("output", [None, "", "Broadcast completed: result=0\n",
    'Broadcast completed: result=1, data="fixture_notification_cancelled"\n',
    'Broadcast completed: result=1, data="unrecognized"\n',
    'Broadcast completed: result=1, data="fixture_notification_posted" unexpected',
    'untrusted extras Broadcast completed: result=1, data="fixture_notification_posted"'])
def test_missing_or_different_receiver_result_is_not_delivery(output):
    assert not fixture_acknowledged(output)


def test_phone_refusal_diagnostic_is_closed_and_secret_free():
    assert safe_phone_refusal("no_current_login_window") == "no_current_login_window"
    assert safe_phone_refusal("arbitrary user data 123456") == "delivery_refused"
    assert safe_phone_refusal(None) == "delivery_refused"


PAIRING_CHECK = ("-t 12 shell test ! -e /data/local/tmp/account-access-pairing.json && "
                 "test ! -L /data/local/tmp/account-access-pairing.json && echo vacant")


def fake_adb(monkeypatch, **changes):
    """Allow only the read-only selection calls. Any device change fails the test."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    replies = {
        "devices -l": "List of devices attached\nemulator-5580 device model:sdk transport_id:12\n",
        "-t 12 shell getprop ro.kernel.qemu": "1",
        "-t 12 shell getprop sys.boot_completed": "1",
        "-t 12 shell ip route get 10.0.2.2": "10.0.2.2 dev wlan0",
        "-t 12 shell getprop ro.build.version.sdk": "30",
        "-s emulator-5580 emu avd name": "AccountAccess_QA_30\nOK\n",
        "-t 12 shell pm list packages -3 -u": "",
        PAIRING_CHECK: "vacant",
    }
    replies.update(changes)

    def run(argv, **kwargs):
        assert argv[0] == "adb"
        request = " ".join(argv[1:])
        assert request in replies
        return SimpleNamespace(stdout=replies[request], returncode=0)

    monkeypatch.setattr(android_journey.subprocess, "run", run)


@pytest.mark.parametrize("api", [30, 35])
@pytest.mark.parametrize("hosted", [False, True])
def test_all_device_commands_use_the_same_transport_even_if_the_serial_is_reused(monkeypatch, api, hosted):
    name = "test" if hosted else f"AccountAccess_QA_{api}"
    fake_adb(monkeypatch, **{"-t 12 shell getprop ro.build.version.sdk": str(api),
                             "-s emulator-5580 emu avd name": name + "\nOK\n"})
    if hosted:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("RUNNER_ENVIRONMENT", "github-hosted")
    assert android_journey.emulator_target("adb") == (["adb", "-t", "12"], api)


@pytest.mark.parametrize("changed", [
    {"devices -l": "List of devices attached\nphysical device transport_id:12\n"},
    {"devices -l": "List of devices attached\nemulator-5580 offline transport_id:12\n"},
    {"devices -l": "List of devices attached\nemulator-5580 device transport_id:12\nsecond device transport_id:15\n"},
    {"devices -l": "List of devices attached\nemulator-5580 device\n"},
    {"-t 12 shell getprop ro.kernel.qemu": "0"},
    {"-t 12 shell getprop sys.boot_completed": ""},
    {"-t 12 shell getprop ro.build.version.sdk": "34"},
    {"-s emulator-5580 emu avd name": "Personal\nOK\n"},
    {"-s emulator-5580 emu avd name": "AccountAccess_QA_35\nOK\n"},
    {"-s emulator-5580 emu avd name": "test\nOK\n"},
    {"-t 12 shell pm list packages -3 -u": "package:com.fainir.accountaccess.phone"},
    {"-t 12 shell pm list packages -3 -u": "package:com.fainir.accountaccess.phone.tests"},
    {"-t 12 shell pm list packages -3 -u": "package:another.app"},
    {PAIRING_CHECK: ""},
])
def test_android_qa_refuses_the_wrong_or_previously_paired_target_before_install(monkeypatch, changed):
    fake_adb(monkeypatch, **changed)
    with pytest.raises(ValueError, match="android_journey_target_refused"):
        android_journey.emulator_target("adb")


def test_hosted_runner_refuses_a_local_device(monkeypatch):
    fake_adb(monkeypatch)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("RUNNER_ENVIRONMENT", "github-hosted")
    with pytest.raises(ValueError, match="android_journey_target_refused"):
        android_journey.emulator_target("adb")


def test_no_route_stops_before_a_login_or_an_install(monkeypatch):
    fake_adb(monkeypatch, **{"-t 12 shell ip route get 10.0.2.2": "Network is unreachable"})
    with pytest.raises(ValueError, match="android_emulator_network_unavailable"):
        android_journey.emulator_target("adb")


@pytest.mark.parametrize("package, status, ready", [
    ("com.fainir.accountaccess.phone", "Reconnecting to Android", False),
    ("com.fainir.accountaccess.phone", "Allow notifications", False),
    ("com.fainir.accountaccess.phone.tests", "Notifications connected", False),
    ("com.fainir.accountaccess.phone", "Notifications connected", True),
])
def test_wait_for_the_live_listener_in_the_phone_app(package, status, ready):
    screen = f'<hierarchy><node package="{package}" text="{status}"/></hierarchy>dump complete'
    assert android_journey.phone_ready(screen) is ready
    assert not android_journey.phone_ready(screen[4:])
    assert not android_journey.phone_ready("<hierarchy><node></hierarchy>")

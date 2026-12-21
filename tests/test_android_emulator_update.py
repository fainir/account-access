from types import SimpleNamespace

import pytest

from scripts import android_emulator_update as upgrade
from scripts import android_journey as journey


def transcript(label):
    return f"INSTRUMENTATION_RESULT: result={label}: synthetic result\nINSTRUMENTATION_CODE: -1\n"


@pytest.mark.parametrize("label", ["PASS", "PASS_BLOCKED", "PASS_MANUAL"])
def test_requires_the_final_android_result_and_successful_adb_exit(label):
    output = transcript(label)
    assert journey.instrumentation_result(output, 0, False) == label
    phase = "INSTRUMENTATION_STATUS: phase=NOTIFICATION_READY\nINSTRUMENTATION_STATUS_CODE: 1\n"
    assert journey.instrumentation_result(phase + output, 0, False) == label
    assert journey.instrumentation_result(output, 1, False) == "FAILED"
    assert journey.instrumentation_result(output, 0, True) == "FAILED"
    for invalid in (output.replace("-1", "0"), output.splitlines()[0], output * 2,
                    output.replace("result=", "result=unexpected "), transcript("FAIL"),
                    "\n".join(reversed(output.splitlines())), output + "INSTRUMENTATION_FAILED: crash",
                    "INSTRUMENTATION_RESULT: shortMsg=Process crashed.\n" + output):
        assert journey.instrumentation_result(invalid, 0, False) == "FAILED"


def test_disposable_signer_must_be_the_same_for_every_app_and_test():
    first = "e" * 64
    raw = ("Signer #1 certificate DN: CN=Account Access development preview\n"
           f"Signer #1 certificate SHA-256 digest: {first}\n")
    assert upgrade.preview_signer(raw, None) == upgrade.preview_signer(raw, first) == first
    for invalid in (raw.replace(first, "1" * 64), raw.replace("development preview", "publisher"),
                    raw * 2, raw.replace(first, "not-a-certificate"), ""):
        with pytest.raises(ValueError, match="android_emulator_update_refused"):
            upgrade.preview_signer(invalid, first)


@pytest.mark.parametrize("lag", [0, 370, 30000, -20000, None])
def test_notification_waits_for_guest_clock_without_changing_either_device(monkeypatch, lag):
    now = 1800000000000
    elapsed = [0]
    monkeypatch.setattr(journey.time, "time_ns", lambda: (now + elapsed[0]) * 1_000_000)
    monkeypatch.setattr(journey.time, "monotonic", lambda: elapsed[0] / 1000)
    monkeypatch.setattr(journey.time, "sleep", lambda seconds: elapsed.__setitem__(0, elapsed[0] + 100))

    def read(*args, timeout):
        assert args == ("shell", "date", "+%s%3N")
        assert 0 < timeout <= 5 - elapsed[0] / 1000
        return SimpleNamespace(stdout="error" if lag is None else str(now - lag + elapsed[0]))

    if lag in (0, 370):
        journey.wait_for_fixture_time(read)
        assert lag <= elapsed[0] < lag + 100
    else:
        with pytest.raises(ValueError, match="android_emulator_clock_unavailable"):
            journey.wait_for_fixture_time(read)
        assert elapsed[0] <= 5000


@pytest.mark.parametrize("delay", [5, 6, None])
def test_phone_clock_probe_rejects_late_or_timed_out_responses(monkeypatch, delay):
    now = [0]
    monkeypatch.setattr(journey.time, "monotonic", lambda: now[0])

    def late(*args, timeout):
        assert timeout == 5
        if delay is None:
            raise journey.subprocess.TimeoutExpired("adb", timeout)
        now[0] += delay
        return SimpleNamespace(stdout=str(journey.time.time_ns() // 1_000_000))

    with pytest.raises(ValueError, match="android_emulator_clock_unavailable"):
        journey.wait_for_fixture_time(late)


def test_local_rehearsal_refuses_existing_output_or_hosted_runner_before_build(monkeypatch, tmp_path):
    monkeypatch.setattr(upgrade.subprocess, "check_output", lambda *a, **k: pytest.fail("started build"))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(ValueError, match="android_emulator_update_refused"):
        upgrade.build_pair(tmp_path.resolve(), tmp_path)
    monkeypatch.delenv("GITHUB_ACTIONS")
    (tmp_path / "other").touch()
    with pytest.raises(ValueError, match="android_emulator_update_refused"):
        upgrade.build_pair(tmp_path.resolve(), tmp_path)


@pytest.mark.parametrize("problem", ["unrelated_uid", "changed_uid", "stale_bytes", "bad_path", None])
def test_read_back_each_install_and_preserve_identity(tmp_path, problem):
    old, new = tmp_path / "old", tmp_path / "new"
    for folder in (old, new):
        folder.mkdir()
        (folder / upgrade.PHONE).write_text(folder.name)
    installs = []
    path = "/data/app/~~example/example/base.apk"

    def command(*args):
        updated = bool(installs)
        if args[0] == "install":
            assert args[1] == "-r"
            installs.append(args[2])
            value = "Success"
        elif args[1] == "cmd":
            uid = 10001 if updated and problem == "changed_uid" else 10000
            value = f"package:{upgrade.PACKAGE}.tests uid:10002\n"
            if problem != "unrelated_uid":
                value += f"package:{upgrade.PACKAGE} uid:{uid}\n"
        elif args[1] == "pm":
            value = "package:" + ("/data/app/../unrelated/base.apk" if problem == "bad_path" else path)
        else:
            assert args == ("shell", "sha256sum", path)
            source = new if updated and problem != "stale_bytes" else old
            value = upgrade.digest(source / upgrade.PHONE) + "  " + path
        return SimpleNamespace(stdout=value)

    if problem:
        with pytest.raises(ValueError, match="android_emulator_update_refused"):
            upgrade.update(command, old, new)
        assert len(installs) < 3
    else:
        upgrade.update(command, old, new)
        assert installs == [str(new / name) for name in (upgrade.PHONE, upgrade.CHECKS, upgrade.PHONE)]


@pytest.mark.parametrize("second", [(["adb", "-t", "20"], 30), (["adb", "-t", "19"], 35)])
def test_device_must_stay_on_same_transport_and_os_during_build(monkeypatch, second):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    calls = iter([(["adb", "-t", "19"], 30), second])
    monkeypatch.setattr(journey, "emulator_target", lambda adb: next(calls))
    monkeypatch.setattr(upgrade, "build_pair", lambda *args: ("old", "new"))
    monkeypatch.setattr(journey, "journey", lambda *args: pytest.fail("installed after changing device"))
    with pytest.raises(ValueError, match="android_journey_target_refused"):
        journey.main(upgrade=True)

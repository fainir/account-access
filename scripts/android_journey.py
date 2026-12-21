"""Run the real phone companion on an emulator against the real HTTPS login-code ingress."""

import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx2 as httpx
import uvicorn

from account_access.demo import DEMO_PASSWORD
from account_access.errors import AccessError
from account_access.factors import enroll
from account_access.install import install_skill
from account_access.owner import make_owner_server
from account_access.password_import import apply, preview
from account_access.service import create_app
from account_access import phone as phone_module
from account_access.verification_demo import environment, write_password_export

PAIRING_FILE = "/data/local/tmp/account-access-pairing.json"


def fixture_acknowledged(output):
    # A successful `am broadcast` process can still have invoked no receiver.
    # Accept only the test receiver's closed acknowledgement, never its extras.
    return isinstance(output, str) and re.search(
        r'^Broadcast completed: result=1, data="fixture_notification_posted"\s*$',
        output, re.MULTILINE) is not None


PHONE_DELIVERY_REFUSALS = frozenset({
    "unknown_phone_source", "invalid_phone_message", "phone_message_mismatch",
    "phone_pairing_changed", "no_current_login_window", "phone_message_limit",
    "verification_source_enrollment_changed",
})


def safe_phone_refusal(reason):
    """Return only a fixed server refusal category for synthetic Android QA."""
    return reason if isinstance(reason, str) and reason in PHONE_DELIVERY_REFUSALS else "delivery_refused"


def emulator_target(adb):
    """Only run on an empty test emulator. Never fall back to another connected device."""
    def query(*args):
        result = subprocess.run([str(adb), *args], capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, timeout=15, check=True)
        return result.stdout.strip()

    def require(ok):
        if not ok:
            raise ValueError("android_journey_target_refused")

    devices = query("devices", "-l").splitlines()
    require(len(devices) == 2 and devices[0] == "List of devices attached")
    fields = devices[1].split()
    require(len(fields) >= 3 and re.fullmatch(r"emulator-[0-9]{4,5}", fields[0])
            and fields[1] == "device")
    ids = [field.removeprefix("transport_id:") for field in fields if field.startswith("transport_id:")]
    require(len(ids) == 1 and re.fullmatch(r"[1-9][0-9]{0,18}", ids[0]))
    # A disconnected emulator's serial can be reused during a long browser test.
    # Pin every mutation and the instrumentation process to this connection.
    target = ["-t", ids[0]]
    require(query(*target, "shell", "getprop", "ro.kernel.qemu") == "1")
    api = query(*target, "shell", "getprop", "ro.build.version.sdk")
    require(api in {"30", "35"})
    hosted = os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    expected = "test" if hosted else "AccountAccess_QA_" + api
    require(query("-s", fields[0], "emu", "avd", "name").splitlines() == [expected, "OK"])
    require(query(*target, "shell", "getprop", "sys.boot_completed") == "1")
    if api == "30":
        # A fresh emulator can report that Wi-Fi is enabled without having a route.
        try:
            route = query(*target, "shell", "ip", "route", "get", "10.0.2.2")
        except subprocess.CalledProcessError:
            route = ""
        if "dev" not in route.split():
            raise ValueError("android_emulator_network_unavailable")
    require(not query(*target, "shell", "pm", "list", "packages", "-3", "-u"))
    require(query(*target, "shell", f"test ! -e {PAIRING_FILE} && test ! -L {PAIRING_FILE} && echo vacant")
            == "vacant")
    return [str(adb), *target], int(api)


def phone_ready(screen):
    """Require the phone app's live status, not a cached permission or elapsed delay."""
    start = screen.find("<hierarchy")
    end = screen.find("</hierarchy>")
    if start < 0 or end <= start:
        return False
    try:
        nodes = ET.fromstring(screen[start:end + len("</hierarchy>")])
    except ET.ParseError:
        return False
    return any(node.get("package") == "com.fainir.accountaccess.phone"
               and node.get("text") == "Notifications connected" for node in nodes.iter("node"))


def repeat_from_agent(root, broker):
    """Use the installed test launcher and a fresh browser session, without another pairing."""
    if not broker.store.config().test_mode or broker.store.root != root:
        raise ValueError("expected_temporary_demo")
    sock = root / "service.sock"
    api = uvicorn.Server(uvicorn.Config(create_app(broker), uds=str(sock),
                                        log_level="critical", access_log=False))
    thread = threading.Thread(target=api.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 20
        while not api.started:
            assert thread.is_alive() and time.monotonic() < deadline, "test service did not start"
            time.sleep(.05)
        access = root / "skills/account-access/scripts/access"

        def task(*args):
            request = subprocess.run([access, "task", *args], cwd=root, capture_output=True,
                                     timeout=150, stdin=subprocess.DEVNULL)
            result = json.loads(request.stdout)
            assert request.returncode == 0 and DEMO_PASSWORD not in json.dumps(result)
            return result

        submitted = task("submit", "--key", "android-restart", "--steps", "example-sms:summary")
        result = task("wait", submitted["task_id"], "--timeout", "120")
        assert result["task_id"] == submitted["task_id"]
        assert result.get("status") == "COMPLETED", "repeat sign-in failed"
        step, = result["results"]
        assert step["environment"] == "controlled-demo" and step["account"] == "example-sms"
    finally:
        api.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive(), "test service still running"


def main():
    if not __debug__:
        raise ValueError("android_journey_requires_assertions")
    sdk = Path(os.environ.get("ANDROID_SDK_ROOT", os.environ.get("ANDROID_HOME", str(Path.home() / "Library/Android/sdk"))))
    adb, android_api = emulator_target(sdk / "platform-tools/adb")
    build = Path("dist/android")
    def command(*args):
        return subprocess.run([*adb, *args], capture_output=True, text=True, timeout=60, check=True)
    for name in ["Account-Access-Phone-preview.apk", "Account-Access-Phone-tests.apk"]:
        command("install", str(build / name))
    if android_api >= 33:
        command("shell", "pm", "grant", "com.fainir.accountaccess.phone.tests", "android.permission.POST_NOTIFICATIONS")
    listener = "com.fainir.accountaccess.phone/com.fainir.accountaccess.LoginNotifications"
    fixture = "com.fainir.accountaccess.phone.tests/com.fainir.accountaccess.NotificationFixture"
    command("shell", "cmd", "notification", "disallow_listener", listener)
    with tempfile.TemporaryDirectory(prefix="aa-phone-", dir="/tmp") as temporary:
        root = Path(temporary).resolve()
        with environment(root, relay=True) as (provider, broker, mailbox):
            install_skill(broker.store, "generic", root / "skills")
            phone_refusals = []
            original_phone_deliver = phone_module.deliver

            def capture_phone_refusal(*args, **kwargs):
                try:
                    return original_phone_deliver(*args, **kwargs)
                except AccessError as error:
                    phone_refusals.append(safe_phone_refusal(error.reason))
                    raise

            phone_module.deliver = capture_phone_refusal
            server, token = make_owner_server(broker, guided=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                response = httpx.post(base + "/owner/phone/pair", json={"source": "example-sms"},
                     headers={"Authorization": "Bearer " + token, "Origin": base}, trust_env=False)
                assert response.status_code == 200, response.text
                pairing = response.json()
                pairing_path = root / "pairing.json"
                pairing_path.write_text(json.dumps(pairing))
                os.chmod(pairing_path, 0o600)
                command("push", str(pairing_path), PAIRING_FILE)
                staged = preview(broker.store, write_password_export(root, broker.store.config()).read_text())
                apply(broker, staged["id"], [{"row": "3", "account": "example-sms", "operations": ["summary"]}], ["generic"])
                enroll(broker.store, "example-sms", {})
                results = []
                workers = []
                delivery_diagnostics = []
                delivery_mode = {"value": "notification"}
                phone_pids = []

                def post_notification(kind, code):
                    assert kind == "sms"
                    broadcast = command("shell", shlex.join([
                        # Only the emulator's shell-permission-protected test APK.
                        "am", "broadcast", "--include-stopped-packages", "--receiver-foreground", "-n", fixture,
                        "--es", "sender", pairing["sender"],
                        "--es", "body", pairing["template"].replace("{code}", code),
                    ]))
                    acknowledged = fixture_acknowledged(broadcast.stdout)
                    delivery_diagnostics.append({"fixture_notification_posted": acknowledged})
                    assert acknowledged, "Test notification receiver did not acknowledge posting"

                def deliver(kind, code):
                    assert kind == "sms"
                    def instrument():
                        process = subprocess.Popen([*adb, "shell", "am", "instrument", "-w", "-e", "pairing_file", PAIRING_FILE, "-e", "login_code", code,
                               "-e", "delivery_mode", delivery_mode["value"],
                               "com.fainir.accountaccess.phone.tests/com.fainir.accountaccess.LoginChecks"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                        output = []
                        timed_out = threading.Event()
                        def stop_instrumentation():
                            timed_out.set()
                            process.kill()
                        deadline = threading.Timer(90, stop_instrumentation)
                        deadline.start()
                        try:
                            for line in process.stdout:
                                output.append(line)
                                if "phase=PAIRING_AND_FILTER_READY" in line and delivery_mode["value"] == "notification":
                                    command("shell", "cmd", "notification", "allow_listener", listener)
                                if "phase=NOTIFICATION_READY" in line and delivery_mode["value"] == "notification":
                                    phone_pids.append(command("shell", "pidof", "com.fainir.accountaccess.phone").stdout.strip())
                                    post_notification(kind, code)
                                if "phase=UNRELATED_NOTIFICATION_POSTED" in line:
                                    delivery_diagnostics.append({"unrelated_notification_posted": True})
                            assert process.wait(timeout=30) == 0
                            assert not timed_out.is_set(), "Android instrumentation exceeded 90 seconds"
                        finally:
                            deadline.cancel()
                            if process.poll() is None:
                                process.kill()
                            process.wait(timeout=5)
                            results.append("".join(output))
                    worker = threading.Thread(target=instrument)
                    workers.append(worker)
                    worker.start()
                provider.delivery = deliver
                completed = broker.run("generic", "example-sms", "summary")
                for worker in workers:
                    worker.join(timeout=100)
                    assert not worker.is_alive(), "Android instrumentation did not stop"
                diagnostics = [[line for line in output.splitlines() if "INSTRUMENTATION_RESULT: result=" in line] for output in results]
                if android_api >= 35:
                    assert completed["status"] == "NEEDS_USER" and completed["reason"] == "login_code_not_received", {"result": completed, "instrumentation": diagnostics}
                    assert results and "PASS_BLOCKED:" in results[0], results
                else:
                    assert completed["status"] == "COMPLETED", {"result": completed, "instrumentation": diagnostics,
                                                                 "fixture_delivery": delivery_diagnostics,
                                                                 "phone_delivery_refusals": phone_refusals}
                    assert results and "PASS:" in results[0], results
                    # Instrumentation exits after the first login. Relaunch the normal app
                    # without any test arguments, then run the next login in the background.
                    assert provider.sms_count == 1 and len(phone_pids) == 1 and phone_pids[0].isdigit()
                    command("shell", "am", "start", "-W", "-n",
                            "com.fainir.accountaccess.phone/com.fainir.accountaccess.MainActivity")
                    current = command("shell", "pidof", "com.fainir.accountaccess.phone").stdout.strip()
                    assert current.isdigit() and current != phone_pids[0], "phone app did not restart"
                    # After process death the permission survives, but Android binds
                    # the listener asynchronously. Do not send a code during that gap.
                    started = time.monotonic()
                    while not phone_ready(command("shell", "-tt", "uiautomator", "dump", "/dev/tty").stdout):
                        assert time.monotonic() - started < 30, "notification listener did not reconnect"
                        time.sleep(.3)
                    command("shell", "input", "keyevent", "KEYCODE_HOME")
                    provider.sessions.clear()
                    broker.store.put("login-attempt:example-sms", 0)  # Synthetic provider's cooldown.
                    provider.delivery = post_notification
                    repeat_from_agent(root, broker)
                    assert provider.sms_count == 2 and len(workers) == 1
                    provider.delivery = deliver
                    delivery_mode["value"] = "manual"
                    first_manual_worker = len(workers)
                    broker.store.put("connection:example-sms", None)
                    broker.store.put("login-attempt:example-sms", 0)
                    broker.store.resolve_login("example-sms")
                    completed = broker.run("generic", "example-sms", "summary")
                    for worker in workers[first_manual_worker:]:
                        worker.join(timeout=100)
                        assert not worker.is_alive(), "Manual-code instrumentation did not stop"
                    diagnostics = [[line for line in output.splitlines() if "INSTRUMENTATION_RESULT: result=" in line] for output in results]
                    assert completed["status"] == "COMPLETED", {"result": completed, "instrumentation": diagnostics}
                    assert len(results) == 2 and "PASS_MANUAL:" in results[1], results
                    delivery_diagnostics.append({"manual_code_phone_ui_to_browser_login": True})
                assert delivery_diagnostics and any(d.get("fixture_notification_posted") is True for d in delivery_diagnostics)
                assert all(all(v is True for v in d.values()) for d in delivery_diagnostics)
                if android_api >= 35:
                    assert any(d.get("unrelated_notification_posted") is True for d in delivery_diagnostics)
                assert provider.sms_count == (0 if android_api >= 35 else 3)
                assert DEMO_PASSWORD not in json.dumps(completed)
                report = {"status": "BLOCKED_AS_EXPECTED" if android_api >= 35 else "COMPLETED",
                          "browser_sms_verifications": provider.sms_count,
                          "agent_login_after_phone_restart": android_api < 35,
                          "android_api": str(android_api),
                          "notification_forwarding_without_association_refused": android_api >= 35,
                          "manual_code_template_contract_checked": True,
                          "manual_code_phone_ui_to_browser_login": android_api < 35,
                          "manual_code_refused_without_android_association": android_api >= 35,
                          "manual_code_persistence_checked": True,
                          "positive_bluetooth_computer_association_qualified": False,
                          "physical_phone_delivery_qualified": False,
                          "test_notification_posting_acknowledged": True,
                          "blocked_status_preserved_after_unrelated_notification": android_api >= 35,
                          "checks": (["Keystore encrypted pairing", "Legacy QR requests new discovery", "Invalid discovery UUID rejected",
                                      "QR alone cannot grant permission", "Actual Android notification refused without association",
                                      "Owner-entered SMS code uses exact reviewed template", "Owner-entered SMS code refused without computer association",
                                      "Owner-entered SMS code is not persisted", "Unrelated notification preserves blocked login status"]
                                     if android_api >= 35 else
                                     ["Keystore encrypted pairing", "Private destination restriction", "Actual Android notification listener",
                                      "Agent sign-in after phone process restart without another pairing",
                                      "Owner-entered code from phone UI reaches paired computer and completes browser login",
                                      "Certificate-pinned HTTPS ingress",
                                      "Browser code submission", "No demo password in agent result"]),
                          "limits": "Synthetic emulator checks only. Android 15 positive Bluetooth pairing and all physical-phone delivery remain unqualified."}
                output = Path("artifacts/android-journey.json")
                output.parent.mkdir(exist_ok=True)
                output.write_text(json.dumps(report, indent=2) + "\n")
                print(json.dumps(report))
            finally:
                command("shell", "am", "broadcast", "-n", fixture, "--ez", "cancel", "true")
                command("shell", "cmd", "notification", "disallow_listener", listener)
                command("shell", "rm", "-f", PAIRING_FILE)
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                phone_module.deliver = original_phone_deliver


if __name__ == "__main__":
    main()

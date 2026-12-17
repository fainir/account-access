# SMS recovery after one-time setup

December 17, 2026. The [installed build 136](release-136.md#installed-build-136) stays in place until a new update passes the release checks.

## Reproduction and fix

All three original recovery cases failed against the earlier source. A service starting offline or with the saved port busy could request an SMS without a listener. Starting with a different address could replace the endpoint trusted by the phone.

The [listener](../account_access/phone.py) now requires the original address, port and valid certificate pin on automatic recovery. It checks again before a code window opens. A temporary failure can retry on the same task. Only explicit pairing can replace trust. [Harel setup](../account_access/harel_sms_setup.py) waits within its existing deadline, before starting the code clock or making the login request. It never resends to recover a listener.

## Controlled checks

All 162 focused tests passed in 130.72 seconds, including ten phone recovery cases. Lint and the local CI input check passed. The run covered phone pairing and delivery, source changes, Harel setup and agent sign-ins, code handling, browser diagnostics and the [first authenticator transfer](first-install-136.md#authenticator-transfer-with-a-pending-request).

[Regression tests](../tests/test_phone_recovery.py) use temporary account data, a real loopback TLS socket, a simulated Android sender and a simulated Harel provider. They verify the original certificate, HTTP 200 for delivery and HTTP 403 for a replay after consumption. They check that cancellation, an invalid listener or a transient network change cannot silently replace the pairing or send an SMS.

The Harel case completes initial email setup and SMS setup, expires the synthetic session and restarts the service offline. The same request waits without creating a code window and returns authenticated when Wi-Fi comes back. One provider request per sign-in.

## Limits

The Mac can check its own listener. This cannot confirm carrier delivery, the Android notification permission or whether the phone is online. A permanent address change or certificate expiry needs [new phone trust](../android/README.md). Live email, SMS and authenticator runs require approved, enrolled accounts. The [existing personal challenges](../READINESS.md#next-run) were left alone.

Evidence for READINESS.md rows. Layout: qa/<row-id>/<date>-<width>.png and qa/<row-id>/notes.md;
qa/ux/, qa/gates/, qa/perf/, qa/prod/ for reviews, gates, Lighthouse and production smoke tests.
Keep it small: overwrite superseded screenshots. Never store secrets or real user data here.

For [restart and setup](agent-startup-137.md), run `pytest -q tests/test_agent_readiness.py tests/test_agent_upgrade_guidance.py`. Check both installed clients using read-only discovery before any authorized site check. Startup readiness alone cannot confirm a website session.

For the [138 first installer](first-install-138.md), use the same command with `--candidate-138`. It needs about 1.6 GB of free disk while it runs.

For the [137 first installer](first-install-137.md), run `.venv/bin/python -E -B -s -u -m scripts.check_clean_install --candidate-137` on the staged unsigned package. Use `--notarized-137` to compare the signed package with the review copy. Use `--delivery-137 "$delivery"` with the absolute path to the [private delivery folder](first-install-137.md#verification-from-the-delivery-folder) to check the matching source and test repair from a separate extraction. All three modes use an isolated folder. The original 136 exercise remains the default.

For [website sign-in](site-signin-2026-12-16.md), run `pytest -q tests/test_site_signin.py` with the local fixture browser. Only synthetic providers may clear their sessions. Confirm a permitted live read separately through the installed launcher.

For the [offline agent update](agent-update-2026-12-16.md), use `uv run --locked pytest -q tests/test_signin_companion.py tests/test_signin_recovery.py tests/test_harel_agent_signin.py`. These tests inject a lost status reply. Confirm one submission, the original task ID, and no additional request after denial or revocation. The Harel transport, mailbox and phone are test fixtures. Never use personal setup data in this suite.

For [upgrade acceptance](android-upgrade-137.md), run `uv run --locked python -m scripts.android_journey --upgrade-from-2` from the repo with the local October commit available and an empty AccountAccess_QA_30 emulator. It builds from Git, checks disposable signing and preserves one pairing across a normal update. No user APK or publisher access is required.

For the [phone restart test](phone-restart-137.md), build the preview and instrumentation once with `sh android/build.sh` and `sh android/test/build.sh`. Use an empty, booted AOSP emulator named `AccountAccess_QA_30` or `AccountAccess_QA_35` and a dedicated ADB server with only that emulator attached. Android 11 needs a working Wi-Fi route to the isolated test host. From the repository root, run `uv run --locked python -m scripts.android_journey` once per fresh device. Expect three completed browser verifications on API 30 and zero on API 35 without computer approval. The test installs two apps. Discard the test device after each run. Never point this fixture at a personal phone.

Publisher-signed Android emulator QA: follow [the signed-candidate acceptance](gates/android-publisher-acceptance-2026-10-31.md) for the local AVD setup, real UI checks and ATD limits. Do not run the guarded hosted-only update fixture locally or attach development-key instrumentation to the publisher-signed app.

One-time setup QA: [candidate steps and limits](one-time-setup-2026-11-03/notes.md). The `ACCOUNT_ACCESS_UI_CHECKS` binary can render controlled setup, empty-import and authenticator-review screens through `ACCOUNT_ACCESS_SETUP_UI_QA`; it uses only its temporary fixture home and intercepted requests. Never use a real QR, password export or protected owner data in those fixtures. Native CUA menu/window control failures are not product successes.

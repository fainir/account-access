"""An offline execution check in the protected worker's real launch context."""

import os
import signal
import subprocess
import sys
import threading
from time import monotonic


OFFLINE_CHECK = """from playwright.sync_api import sync_playwright
with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True, chromium_sandbox=True)
    try:
        context = browser.new_context(offline=True, service_workers='block')
        context.route('**/*', lambda route: route.abort())
        page = context.new_page()
        page.set_content('<script>window.runtimeAnswer=6*7</script>')
        assert page.evaluate('window.runtimeAnswer') == 42
        context.close()
    finally:
        browser.close()
"""


class BrowserHealth:
    def __init__(self):
        self.status = "NOT_CHECKED"
        self._checking = threading.Lock()
        self._lifecycle = threading.Lock()
        self._closed = threading.Event()
        self._recovery = None
        self._pending = None

    def check(self, *, retry=False):
        if self._closed.is_set() or not self._checking.acquire(blocking=False):
            return
        try:
            if retry and self.status == "READY":
                return
            self._check()
        finally:
            self._checking.release()

    def _stop(self, process, *, timeout=2):
        # Only this check waits/reaps this child. Its PID cannot be reused until
        # wait returns, including when another process already killed the group.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # macOS denies this for a group that is already shutting down. The wait below decides.
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            # Do not launch another browser while an uninterruptible child is
            # still being reaped. Keep its Popen alive for the next bounded retry.
            self._pending = process
            return False
        self._pending = None
        return True

    def _check(self):
        # No account, credential, cookie, network address or exception text is
        # supplied to or returned from this fixed child. Keep the worker's
        # bootstrap/audit context; only create a process group for timeout cleanup.
        self.status = "UNAVAILABLE"
        if self._pending is not None and not self._stop(self._pending):
            return
        if self._closed.is_set():
            return
        environment = {key: os.environ[key] for key in (
            'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'PLAYWRIGHT_BROWSERS_PATH'
        ) if key in os.environ}
        try:
            process = subprocess.Popen([sys.executable, '-I', '-B', '-c', OFFLINE_CHECK],
                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True, process_group=0)
        except OSError:
            return
        deadline = monotonic() + 20
        while not self._closed.is_set():
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            try:
                code = process.wait(timeout=min(0.25, remaining))
            except subprocess.TimeoutExpired:
                continue
            if code == 0 and not self._closed.is_set():
                self.status = "READY"
            return
        self._stop(process)

    def start_recovery(self, *, interval=60):
        """Retry a failed offline startup check without delaying service use."""
        with self._lifecycle:
            if self._closed.is_set() or self.status == "READY" or self._recovery is not None:
                return
            def recover():
                while not self._closed.wait(interval):
                    try:
                        self.check(retry=True)
                    except Exception:
                        # Health retries cannot emit a child/runtime exception
                        # or disable the independent account recovery worker.
                        self.status = "UNAVAILABLE"
                    if self.status == "READY":
                        return
            self._recovery = threading.Thread(target=recover, daemon=True)
            try:
                self._recovery.start()
            except RuntimeError:
                # An optional health retry cannot take the account service down
                # when the OS temporarily cannot allocate another thread.
                self._recovery = None
                self.status = "UNAVAILABLE"

    def close(self):
        self._closed.set()
        deadline = monotonic() + 3
        if self._checking.acquire(timeout=3):
            try:
                if self._pending is not None:
                    self._stop(self._pending, timeout=max(0, min(2, deadline - monotonic())))
            finally:
                self._checking.release()
        with self._lifecycle:
            recovery = self._recovery
        if recovery is not None:
            recovery.join(timeout=max(0, deadline - monotonic()))

    def view(self):
        return {"status": self.status}

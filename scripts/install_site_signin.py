"""Add website sign-in to an earlier Account Access installation."""

import hashlib
import io
import json
import os
import shlex
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from zipfile import BadZipFile, ZipFile

if __name__ == "__main__" and __spec__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from account_access import integration, site_skill
from account_access.errors import AccessError

MAX_GUIDANCE = 65536  # Older native setup checks each file with this bound.
MAC = Path("/Library/Application Support/Account Access")
CLIENTS = {"codex": ".agents", "claude": ".claude"}
COMPANION = ".local/bin/account-access-agent.pyz"
# The public wheels reviewed in build_signin_update_image.candidate. Earlier
# clients require the old paragraph, even with a current website command.
COMBINED_GUIDANCE = {
    "3bd22030725cdc0d90caf68f2dd94b16bae53a99ad9855c31854bb0cfae9489d",
    "27d7fa4c6b17294aad09ed961b441e093759f22c0b596d8fa9542e6302afdde9",
}
# The standalone companion cannot import the publisher. Pin the qualified
# automatic-setup wheel separately from the original 136/137 guidance pair.
AUTOMATIC_SETUP_WHEEL = "df52c2525ca303378631fedb6cafaa0fe5d796df89d2a58d471c8a2f80a4f7e2"
WEBSITE_SIGNIN_WHEEL = "3c540554c1327668ee92905042e1aae787b2b4abc81bcaee3f332b44cc385ae2"
WEBSITE_IMPORT_WHEEL = "24c549c42171d640f65ab4b8b884fa573fefb120244c253794e5922736bc4904"
SERVICE_UPDATE_WHEEL = "eb10571c93dcb135835bacc1e6a254c84c761068607aa49ae3be02cc0b5b18a2"
SERVICE_RESPONSE_WHEEL = "85a6d0fe1a67d17a79dc4644cf9ad524676159eb0d8e33c6100ca190cc02386b"
SECOND_STEP_WHEEL = "6736eed0c36f895fa2ffdfd27a64bf7e9d65ec603d1b101c14f4b0eba8a43cad"
OWNER_CHECK_WHEEL = "fa7e283b38de87e87f431ad1de2b71e2e3d34bd7d5e3f44e2241d62129c0210b"
AUTHENTICATOR_WHEEL = "8b3e1745a2381601c27af7b166a4dffa241fd06286c6ea29c3719ef20cec24c5"


def reviewed_program():
    wheel = MAC / "owner.app/Contents/Resources/account_access.whl"
    if not wheel.exists() or wheel.resolve(strict=True) != wheel:
        return None
    info = wheel.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or info.st_size > 2_000_000):
        return None
    with wheel.open("rb") as stream:
        data = stream.read(2_000_001)
    digest = hashlib.sha256(data).hexdigest()
    wheels = (AUTOMATIC_SETUP_WHEEL, WEBSITE_SIGNIN_WHEEL, WEBSITE_IMPORT_WHEEL, SERVICE_UPDATE_WHEEL, SERVICE_RESPONSE_WHEEL,
              SECOND_STEP_WHEEL, OWNER_CHECK_WHEEL, AUTHENTICATOR_WHEEL)
    return data if digest in COMBINED_GUIDANCE or digest in wheels else None


def current_mac_client(skill):
    """Check both public launch files against the reviewed program, without opening client settings."""
    launcher = skill / "scripts/access"
    python = MAC / "runtime/bin/python"
    command = f"#!/bin/sh\nexec {shlex.quote(str(python))} -B -I {shlex.quote(str(launcher) + '.py')} \"$@\"\n"
    if (not site_skill.owned(launcher) or launcher.stat().st_size != len(command.encode())
            or launcher.read_bytes() != command.encode()):
        return False
    program = reviewed_program()
    if not program:
        return False
    source = skill / "scripts/access.py"
    with ZipFile(io.BytesIO(program)) as package:
        return (site_skill.owned(source) and source.stat().st_size <= MAX_GUIDANCE
                and source.read_bytes() == package.read("account_access/skills/account-access/scripts/access.py"))


def readiness(skill, timeout):
    """Ask only for discovery. Never relay account lists or start a website request."""
    if not site_skill.check(skill.parent) or not current_mac_client(skill):
        return "UNAVAILABLE"
    result = subprocess.run([skill / "scripts/access", "accounts"], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=timeout, cwd=skill)
    if result.returncode not in (0, 2) or len(result.stdout) > 2_000_000:
        return "UNAVAILABLE"
    response = json.loads(result.stdout)
    if not isinstance(response, dict):
        return "UNAVAILABLE"
    status = response.get("status")
    if status in ("DENIED", "NEEDS_USER"):
        return status
    if response == {"status": "RETRYABLE", "reason": "service_unavailable"}:
        return "STARTING"
    if result.returncode or status != "OK" or not isinstance(response.get("accounts"), list):
        return "UNAVAILABLE"
    browser = response.get("browser_runtime")
    worker = response.get("background_recovery")
    if not isinstance(browser, dict) or not isinstance(worker, dict):
        return "UNAVAILABLE"
    if worker.get("status") not in ("RUNNING", "RETRYING"):
        return "UNAVAILABLE"
    if browser.get("status") not in ("READY", "NOT_CHECKED", "UNAVAILABLE"):
        return "UNAVAILABLE"
    if worker["status"] == "RETRYING":
        return "STARTING"
    if browser["status"] != "READY":
        return "BROWSER_STARTING"
    return "READY"


def wait_ready(home, client, *, budget=None):
    """Handle a cold Mac boot without assuming a queued task or asking for a new setup."""
    skill = home / CLIENTS[client] / "skills/account-access"
    # A running worker can answer while its offline browser probe is still
    # recovering. Both limits are fixed at entry. Never extend a caller's limit.
    service_limit = time.monotonic() + (15 * 60 if budget is None else budget)
    browser_limit = service_limit + (10 * 60 if budget is None else 0)
    deadline = service_limit
    delay = 2
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            result = readiness(skill, min(90, remaining))
        except subprocess.TimeoutExpired:
            result = "STARTING"
        except (OSError, ValueError, KeyError, BadZipFile):
            return "UNAVAILABLE"
        if result not in ("READY", "STARTING", "BROWSER_STARTING"):
            return result
        now = time.monotonic()
        if now >= deadline:
            return "RETRYABLE"
        if result == "READY":
            return result
        deadline = browser_limit if result == "BROWSER_STARTING" else service_limit
        time.sleep(min(delay, max(0, deadline - now)))
        delay = min(delay * 2, 30)
    return "RETRYABLE"


def startup_guidance(client):
    return ("After a Mac restart or a temporary service outage, before submitting a website sign-in, wait once with "
            f"`'{MAC}/runtime/bin/python' -I -B -S ~/{COMPANION} --wait-ready {client}`. "
            "Continue only on READY. This confirms service health only. Recheck approved sites with "
            f"`~/{CLIENTS[client]}/skills/account-signin/scripts/signin --available`. "
            "Resume an existing task by ID. Never retry a submission with an unknown outcome, "
            "repeat setup, or automate a required passkey confirmation.")


def guide(file, skill, rollback, *, startup=None):
    """Update only exact product instructions, retaining each app's expected version."""
    if not os.path.lexists(file):
        return
    if not site_skill.owned(file.parent, directory=True) or not site_skill.owned(file):
        raise ValueError("Unsafe session instructions")
    before = file.lstat()
    if before.st_size > MAX_GUIDANCE:
        raise ValueError("Session instructions too large")
    original = file.read_bytes()
    text = original.decode("utf-8")
    if "\x00" in text:
        raise ValueError("Invalid session instructions")
    if (text.count(integration.START) != 1 or text.count(integration.END) != 1
            or text.index(integration.START) > text.index(integration.END)):
        return
    legacy = integration.session_guidance(skill, legacy=True)
    current = integration.session_guidance(skill)
    if legacy not in text and (not startup or current not in text):
        return
    modern = current_mac_client(skill)
    if not modern and legacy not in text:
        return
    extra = integration.legacy_supplement(skill)
    supplemented = integration.SITE_START in text or integration.SITE_END in text
    revised = extra.replace(integration.SITE_END, startup + "\n" + integration.SITE_END) if startup else None
    if supplemented:
        if (text.count(integration.SITE_START) != 1 or text.count(integration.SITE_END) != 1
                or (extra not in text and (not revised or revised not in text))):
            raise ValueError("Existing website instructions left unchanged")
    if modern:
        # Keep any separate site instructions. The Mac checks the main
        # paragraph when reopening, independently of the server permission.
        content = text.replace(legacy, current, 1)
        if revised:
            if supplemented:
                content = content.replace(extra, revised, 1)
            else:
                content = content.replace(integration.END, integration.END + "\n\n" + revised, 1)
        updated = content.encode()
    elif supplemented:
        return
    else:
        updated = text.replace(integration.END, integration.END + "\n\n" + extra, 1).encode()
    if updated == original:
        return
    if len(updated) > MAX_GUIDANCE:
        raise ValueError("Session instructions too large")
    mode = stat.S_IMODE(before.st_mode)
    installed = integration._write_guidance(file, updated, mode, before, original)
    rollback.callback(integration._restore_guidance, file, installed, updated, original, mode)


def install(home):
    roots = [home / host / "skills" for host in (".agents", ".claude")
             if os.path.lexists(home / host / "skills/account-access")]
    # Only reference the durable, owner-only archive. A copy opened from
    # Downloads, a development checkout or a temporary directory is not durable.
    archive = home / COMPANION
    installed = (Path(sys.argv[0]) == archive and archive.resolve(strict=True) == archive
                 and site_skill.owned(archive) and stat.S_IMODE(archive.stat().st_mode) == 0o600
                 and all(site_skill.owned(p, directory=True) for p in (home, home / ".local", archive.parent)))
    with site_skill.publish(roots, standalone=True) as commands, ExitStack() as rollback:
        for root in roots:
            if root.parent.name == ".agents":
                directory = integration.resolve_codex_home(home)
                for name in ("AGENTS.md", "AGENTS.override.md"):
                    guide(directory / name, root / "account-access", rollback,
                          startup=startup_guidance("codex") if installed else None)
            else:
                guide(root.parent / "CLAUDE.md", root / "account-access", rollback,
                      startup=startup_guidance("claude") if installed else None)
        rollback.pop_all()
        return commands


def main():
    if __spec__ is not None and __spec__.name == "__main__":
        # The offline archive carries the same four public assets as the wheel.
        # Read them in place. Do not extract or import from a working directory.
        from importlib.resources import files
        site_skill.SOURCE = files("account_access") / "skills" / "account-signin"
    if len(sys.argv) == 3 and sys.argv[1] == "--wait-ready" and sys.argv[2] in CLIENTS:
        status = wait_ready(Path.home(), sys.argv[2])
        print(json.dumps({"status": status, "verified_now": False}))
        sys.exit(0 if status == "READY" else 2)
    if len(sys.argv) != 1:
        sys.exit("Run the installer without arguments or use --wait-ready codex or --wait-ready claude.")
    try:
        commands = install(Path.home())
    except (AccessError, OSError, ValueError, KeyError, BadZipFile):
        sys.exit("Could not verify the agent update. Check the Account Access connection "
                 "and any customized agent files. Keep your saved logins.")
    for command in commands:
        name = "Codex" if command.parents[3].name == ".agents" else "Claude Code"
        print(f"Verified website sign-in command files for {name}.")
    print("Start a new agent session to use it. Your saved accounts stay in Account Access.")


if __name__ == "__main__":
    main()

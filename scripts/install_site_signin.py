"""Add website sign-in to an earlier Account Access installation."""

import hashlib
import os
import shlex
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

if __name__ == "__main__" and __spec__ is None:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from account_access import integration, site_skill
from account_access.errors import AccessError

MAX_GUIDANCE = 65536  # Older native setup checks each file with this bound.
MAC = Path("/Library/Application Support/Account Access")
# The public wheels reviewed in build_signin_update_image.candidate. Earlier
# clients require the old paragraph, even with a current website command.
COMBINED_GUIDANCE = {
    "3bd22030725cdc0d90caf68f2dd94b16bae53a99ad9855c31854bb0cfae9489d",
    "27d7fa4c6b17294aad09ed961b441e093759f22c0b596d8fa9542e6302afdde9",
}


def current_mac_client(skill):
    """Match the host's launcher and the public Mac program without opening client configuration."""
    launcher = skill / "scripts/access"
    python = MAC / "runtime/bin/python"
    command = f"#!/bin/sh\nexec {shlex.quote(str(python))} -B -I {shlex.quote(str(launcher) + '.py')} \"$@\"\n"
    if (not site_skill.owned(launcher) or launcher.stat().st_size != len(command.encode())
            or launcher.read_bytes() != command.encode()):
        return False
    wheel = MAC / "owner.app/Contents/Resources/account_access.whl"
    if not wheel.exists() or wheel.resolve(strict=True) != wheel:
        return False
    info = wheel.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or info.st_size > 2_000_000):
        return False
    return hashlib.sha256(wheel.read_bytes()).hexdigest() in COMBINED_GUIDANCE


def guide(file, skill, rollback):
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
    if legacy not in text:
        return
    extra = integration.legacy_supplement(skill)
    supplemented = integration.SITE_START in text or integration.SITE_END in text
    if supplemented:
        if (text.count(integration.SITE_START) != 1 or text.count(integration.SITE_END) != 1
                or extra not in text):
            raise ValueError("Existing website instructions left unchanged")
    if current_mac_client(skill):
        # Keep any separate site instructions. The Mac checks the main
        # paragraph when reopening, independently of the server permission.
        updated = text.replace(legacy, integration.session_guidance(skill), 1).encode()
    elif supplemented:
        return
    else:
        updated = text.replace(integration.END, integration.END + "\n\n" + extra, 1).encode()
    if len(updated) > MAX_GUIDANCE:
        raise ValueError("Session instructions too large")
    mode = stat.S_IMODE(before.st_mode)
    installed = integration._write_guidance(file, updated, mode, before, original)
    rollback.callback(integration._restore_guidance, file, installed, updated, original, mode)


def install(home):
    roots = [home / host / "skills" for host in (".agents", ".claude")
             if os.path.lexists(home / host / "skills/account-access")]
    with site_skill.publish(roots, standalone=True) as commands, ExitStack() as rollback:
        for root in roots:
            if root.parent.name == ".agents":
                directory = integration.resolve_codex_home(home)
                for name in ("AGENTS.md", "AGENTS.override.md"):
                    guide(directory / name, root / "account-access", rollback)
            else:
                guide(root.parent / "CLAUDE.md", root / "account-access", rollback)
        rollback.pop_all()
        return commands


def main():
    if len(sys.argv) != 1:
        sys.exit("No arguments are needed. Run the installer in your own Mac account.")
    if __spec__ is not None and __spec__.name == "__main__":
        # The offline archive carries the same four public assets as the wheel.
        # Read them in place. Do not extract or import from a working directory.
        from importlib.resources import files
        site_skill.SOURCE = files("account_access") / "skills" / "account-signin"
    try:
        commands = install(Path.home())
    except (AccessError, OSError, ValueError):
        sys.exit("Could not verify the agent update. Check the Account Access connection "
                 "and any customized agent files. Keep your saved logins.")
    for command in commands:
        name = "Codex" if command.parents[3].name == ".agents" else "Claude Code"
        print(f"Verified website sign-in command files for {name}.")
    print("Start a new agent session to use it. Your saved accounts stay in Account Access.")


if __name__ == "__main__":
    main()

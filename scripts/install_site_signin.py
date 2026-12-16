"""Add website sign-in beside existing local Account Access launchers, without touching enrollment."""

import os
import stat
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "integrations/account-signin"
FILES = {"SKILL.md": 0o600, "agents/openai.yaml": 0o600, "scripts/signin.py": 0o600, "scripts/signin": 0o700}


def owned(path, *, directory=False):
    info = path.lstat()
    allowed = stat.S_ISDIR if directory else stat.S_ISREG
    return (allowed(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1))


def check(base):
    for path in (base.parent, base, base / "account-access", base / "account-access/scripts"):
        if not owned(path, directory=True):
            raise ValueError("Unsafe skill directory")
    launcher = base / "account-access/scripts/access"
    if not owned(launcher) or not os.access(launcher, os.X_OK):
        raise ValueError("Account Access launcher unavailable")
    target = base / SOURCE.name
    if not os.path.lexists(target):
        return False
    if (not all(owned(path, directory=True) for path in (target, target / "agents", target / "scripts"))
            or {str(p.relative_to(target)) for p in target.rglob("*")} != set(FILES) | {"agents", "scripts"}):
        raise ValueError("Existing skill left unchanged")
    for name, mode in FILES.items():
        file = target / name
        if (not owned(file) or stat.S_IMODE(file.stat().st_mode) != mode
                or file.read_bytes() != (SOURCE / name).read_bytes()):
            raise ValueError("Existing skill left unchanged")
    return True


def install(home):
    roots = [home / host / "skills" for host in (".agents", ".claude")
             if os.path.lexists(home / host / "skills/account-access")]
    if not roots:
        raise ValueError("Connect Account Access to an agent first")
    # Check both hosts before changing either. A second run preserves existing skills.
    pending = [base for base in roots if not check(base)]
    for base in pending:
        with tempfile.TemporaryDirectory(dir=base, prefix=".signin-") as stage:
            new = Path(stage) / SOURCE.name
            new.mkdir(mode=0o700)
            for name, mode in FILES.items():
                path = new / name
                path.parent.mkdir(mode=0o700, exist_ok=True)
                path.write_bytes((SOURCE / name).read_bytes())
                path.chmod(mode)
            if not check(base):
                new.rename(base / SOURCE.name)
    if not all(check(base) for base in roots):
        raise ValueError("Sign-in skill could not be verified")
    return [base / SOURCE.name / "scripts/signin" for base in roots]


if __name__ == "__main__":
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run as the owner of the local agent launchers.")
    for installed in install(Path.home()):
        print("Verified", installed)

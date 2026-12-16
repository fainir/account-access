"""Add website sign-in beside existing local Account Access launchers, without touching enrollment."""

import os
import stat
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .errors import AccessError
from .publication import rename_exclusive

PACKAGE = Path(__file__).resolve().parent
SOURCE = PACKAGE / "skills/account-signin"
if not SOURCE.exists() and (PACKAGE.parent / "pyproject.toml").is_file():
    # Editable checkout. The installed wheel carries the same four assets.
    SOURCE = PACKAGE.parent / "integrations/account-signin"
FILES = {"SKILL.md": 0o600, "agents/openai.yaml": 0o600, "scripts/signin.py": 0o600, "scripts/signin": 0o700}


def owned(path, *, directory=False):
    info = path.lstat()
    allowed = stat.S_ISDIR if directory else stat.S_ISREG
    return (allowed(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1))


def check(base, *, require_launcher=True):
    for path in (base.parent, base):
        if not os.path.lexists(path) and not require_launcher:
            return False
        if not owned(path, directory=True):
            raise ValueError("Unsafe skill directory")
    if require_launcher:
        launcher = base / "account-access/scripts/access"
        if (not owned(launcher.parent.parent, directory=True) or not owned(launcher.parent, directory=True)
                or not owned(launcher) or not os.access(launcher, os.X_OK)):
            raise ValueError("Account Access launcher unavailable")
    target = base / SOURCE.name
    if not os.path.lexists(target):
        return False
    for directory, expected in ((target, {"SKILL.md", "agents", "scripts"}),
                                (target / "agents", {"openai.yaml"}),
                                (target / "scripts", {"signin", "signin.py"})):
        if (not os.path.lexists(directory) or not owned(directory, directory=True)
                or not {p.name for p in directory.iterdir()} <= expected):
            raise ValueError("Existing skill left unchanged")
    missing = 0
    for name, mode in FILES.items():
        file = target / name
        if not os.path.lexists(file):
            missing += 1
            continue
        expected = (SOURCE / name).read_bytes()
        if (not owned(file) or stat.S_IMODE(file.stat().st_mode) != mode
                or file.stat().st_size != len(expected) or file.read_bytes() != expected):
            raise ValueError("Existing skill left unchanged")
    if missing > 1:
        raise ValueError("Existing skill left unchanged")
    return missing == 0


def _stage(roots, stack, changes):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Run as the owner of the local agent launchers")
    if not roots:
        raise ValueError("Connect Account Access to an agent first")
    # Check both hosts before changing either. A second run preserves existing skills.
    pending = [base for base in roots if not check(base)]
    for base in pending:
        stage = stack.enter_context(tempfile.TemporaryDirectory(dir=base, prefix=".signin-"))
        new = Path(stage) / SOURCE.name
        new.mkdir(mode=0o700)
        for name, mode in FILES.items():
            path = new / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            path.write_bytes((SOURCE / name).read_bytes())
            path.chmod(mode)
        if check(base):
            continue
        target = base / SOURCE.name
        if os.path.lexists(target):
            # Check accepted exactly one missing file in an otherwise identical skill.
            missing = [name for name in FILES if not os.path.lexists(target / name)]
            if len(missing) != 1:
                raise ValueError("Existing skill left unchanged")
            new, target = new / missing[0], target / missing[0]
        before = new.lstat()
        rename_exclusive(new, target)
        changes.append((base, new, target, before))
    if not all(check(base) for base in roots):
        raise ValueError("Sign-in skill could not be verified")
    return [base / SOURCE.name / "scripts/signin" for base in roots]


@contextmanager
def publish(roots, *, standalone=False):
    """Keep staged paths for rollback until the calling installer has finalized."""
    changes = []
    with ExitStack() as stack:
        try:
            try:
                commands = _stage(roots, stack, changes)
            except (ValueError, OSError):
                if standalone:
                    raise
                raise AccessError("NEEDS_USER", "client_setup_permissions_need_review") from None
            yield commands
        except BaseException:
            incomplete = False
            for base, new, target, before in reversed(changes):
                try:
                    if not check(base, require_launcher=False) or not os.path.samestat(before, target.lstat()):
                        incomplete = True
                        continue
                    rename_exclusive(target, new)
                except (ValueError, OSError):
                    incomplete = True
            if incomplete:
                raise AccessError("NEEDS_USER", "client_upgrade_needs_repair") from None
            raise


def install(home):
    roots = [home / host / "skills" for host in (".agents", ".claude")
             if os.path.lexists(home / host / "skills/account-access")]
    with publish(roots, standalone=True) as commands:
        return commands


def prepare(roots):
    """Fail before enrollment if a host already has an unrelated sign-in skill."""
    try:
        for name in FILES:
            path = SOURCE / name
            if path.is_symlink() or not path.is_file():
                raise ValueError()
        for root in roots:
            check(root, require_launcher=False)
    except (ValueError, OSError):
        raise AccessError("NEEDS_USER", "existing_skill_would_be_overwritten") from None

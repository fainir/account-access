"""Add website sign-in beside existing local Account Access launchers, without touching enrollment."""

import hashlib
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
# The original four public files shipped together. Never upgrade a mixture,
# a locally modified skill, or a file linked from somewhere else.
PREVIOUS = {
    "SKILL.md": "4a0cb65a57d42ba25660278a9205fbd8757f92d91bc58cab811d59ef80cbc38d",
    "scripts/signin.py": "e753ecae3d1029718889d9654fec51fe9bf8fe48fbd1e3e5ed9ae8dbd808ddbc",
    "scripts/signin": "226d1b8730baa53d064ebbeeaf46867ed40353d50114308b07489874fdc7d1cd",
    "agents/openai.yaml": "9bd59e21be7ce586eefbbb4fa869369a03698cc0b81b8305c749cb6b4b375f38",
}
# The initial site discovery command is installed on existing development Macs.
DISCOVERY = {
    **PREVIOUS,
    "SKILL.md": "190a2c316356d7edd60f2ac0b0662faa8392db04a28c9e3b8631f31b09f8c17b",
    "scripts/signin.py": "cdf2c45c38599bc0e7d2bb12a2c853623b75c55bec4ca98b715ef752a0571cdf",
}
POLLING = {**DISCOVERY, "scripts/signin.py": "1b10775fbe83726b660ec954865e3b568b1a7919b8057f4b3be8f2f01d1b724d"}
RESUMABLE = {**DISCOVERY, "scripts/signin.py": "f579d239e1e3b099e5364fde9840f4cf8598b7d0dfcfe7379becc19c2115d924"}
RECOVERY = {**DISCOVERY, "scripts/signin.py": "3948d501e3f347c23cbc69eacd7a64e22cacbb9c9f69a74311120823c3a0ac79"}
SHORT_CALLS = {
    **PREVIOUS,
    "SKILL.md": "b19a8645d9231f8e97921152ea83bd8785dc23c8a6a3b067c99ae4cc9f6e6da6",
    "scripts/signin.py": "9e5650421f3cb615b7c03b48eefc8fc522a8d4e05bb2ce21fc48ffe0c44ba034",
}
ON_REQUEST = {
    **PREVIOUS,
    "SKILL.md": "ba406212dd23f90a7d2dd8a7693f5cde1ec2394d89958679caa374683d966231",
    "scripts/signin.py": "b739927bd21338f9348e5858aa89da64cb10bbac3fc7299394dc304ead8d0417",
}
MANY_WEBSITES = {
    **PREVIOUS,
    "SKILL.md": "3ef122ceb051645f4d7a557b6e4b2fa9ea963493f843e0d83d3ca49a93040927",
    "scripts/signin.py": "20b698fd7caebd01020beffc3ab5fd4d1066e4415f9e9dbacb1e45456037d767",
}
STOP_REASONS = {
    **PREVIOUS,
    "SKILL.md": "1c9eaec990fab04c45f7dfe779b5e17b6b794762d552d1b7317ecc08c70a11ea",
    "scripts/signin.py": "c01873153bf81986b88680f4b4a88789ce4038cbcf184e6b8d9fd4086b45a396",
}


def owned(path, *, directory=False):
    info = path.lstat()
    allowed = stat.S_ISDIR if directory else stat.S_ISREG
    return (allowed(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1))


def check(base, *, require_launcher=True):
    return _version(base, require_launcher=require_launcher) == "current"


def _version(base, *, require_launcher=True):
    for path in (base.parent, base):
        if not os.path.lexists(path) and not require_launcher:
            return "absent"
        if not owned(path, directory=True):
            raise ValueError("Unsafe skill directory")
    if require_launcher:
        launcher = base / "account-access/scripts/access"
        if (not owned(launcher.parent.parent, directory=True) or not owned(launcher.parent, directory=True)
                or not owned(launcher) or not os.access(launcher, os.X_OK)):
            raise ValueError("Account Access launcher unavailable")
    target = base / SOURCE.name
    if not os.path.lexists(target):
        return "absent"
    for directory, expected in ((target, {"SKILL.md", "agents", "scripts"}),
                                (target / "agents", {"openai.yaml"}),
                                (target / "scripts", {"signin", "signin.py"})):
        if (not os.path.lexists(directory) or not owned(directory, directory=True)
                or not {p.name for p in directory.iterdir()} <= expected):
            raise ValueError("Existing skill left unchanged")
    missing = 0
    current = True
    digests = {}
    for name, mode in FILES.items():
        file = target / name
        if not os.path.lexists(file):
            missing += 1
            continue
        if (not owned(file) or stat.S_IMODE(file.stat().st_mode) != mode
                or file.stat().st_size > 65536):
            raise ValueError("Existing skill left unchanged")
        data = file.read_bytes()
        current &= data == (SOURCE / name).read_bytes()
        digests[name] = hashlib.sha256(data).hexdigest()
    if current and missing <= 1:
        return "partial" if missing else "current"
    if not missing and digests in (PREVIOUS, DISCOVERY, POLLING, RESUMABLE, RECOVERY, SHORT_CALLS, ON_REQUEST, MANY_WEBSITES,
                                   STOP_REASONS):
        return "previous"
    raise ValueError("Existing skill left unchanged")


def _release_stage(stage):
    # An edit during the exchange or rollback must survive cleanup.
    try:
        target = stage / SOURCE.name
        if _version(stage, require_launcher=False) in {"previous", "current", "partial"}:
            for name in FILES:
                (target / name).unlink(missing_ok=True)
            for name in ("scripts", "agents"):
                (target / name).rmdir()
            target.rmdir()
        stage.rmdir()
    except (OSError, ValueError):
        pass


def _stage(roots, stack, changes):
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError("Run as the owner of the local agent launchers")
    if not roots:
        raise ValueError("Connect Account Access to an agent first")
    # Check both hosts before changing either. A second run preserves existing skills.
    pending = [base for base in roots if not check(base)]
    for base in pending:
        stage = Path(tempfile.mkdtemp(dir=base, prefix=".signin-"))
        stack.callback(_release_stage, stage)
        new = stage / SOURCE.name
        new.mkdir(mode=0o700)
        for name, mode in FILES.items():
            path = new / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            path.write_bytes((SOURCE / name).read_bytes())
            path.chmod(mode)
        version = _version(base)
        if version == "current":
            continue
        target = base / SOURCE.name
        if version == "previous":
            before = new.lstat()
            rename_exclusive(new, target, exchange=True)
            changes.append((base, new, target, before, True))
            if _version(stage, require_launcher=False) != "previous":
                raise ValueError("Existing skill changed during upgrade")
            continue
        if version == "partial":
            # Check accepted exactly one missing file in an otherwise identical skill.
            missing = [name for name in FILES if not os.path.lexists(target / name)]
            if len(missing) != 1:
                raise ValueError("Existing skill left unchanged")
            new, target = new / missing[0], target / missing[0]
        before = new.lstat()
        rename_exclusive(new, target)
        changes.append((base, new, target, before, False))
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
            for base, new, target, before, exchanged in reversed(changes):
                try:
                    if not check(base, require_launcher=False) or not os.path.samestat(before, target.lstat()):
                        incomplete = True
                        continue
                    if exchanged:
                        rename_exclusive(target, new, exchange=True)
                    else:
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

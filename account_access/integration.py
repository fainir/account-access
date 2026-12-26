"""Small managed instructions loaded by existing agents in every new session."""

import json
import os
import stat
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .errors import AccessError

START = "<!-- account-access:automatic:start -->"
END = "<!-- account-access:automatic:end -->"


def resolve_codex_home(home, value=None):
    """Choose a Codex namespace without following an environment-selected alias.

    Setup only manages directories beneath the actual owner's supplied home.
    This reads directory metadata, never Codex configuration or authentication.
    Missing descendants are allowed, but are not created during discovery.
    """
    home = Path(home)
    value = os.environ.get("CODEX_HOME") if value is None else value
    if value is None:
        value = str(home / ".codex")
    if not isinstance(value, (str, Path)):
        raise AccessError("NEEDS_USER", "codex_home_needs_review")
    raw = str(value)
    try:
        bounded = len(raw) <= 4096 and len(os.fsencode(raw)) <= 4096
    except UnicodeError:
        bounded = False
    if (not raw or not bounded or any(ord(char) < 32 or ord(char) == 127 for char in raw)
            or any(part in {".", ".."} for part in raw.split("/"))):
        raise AccessError("NEEDS_USER", "codex_home_needs_review")
    if raw.startswith("~/"):
        raw = str(home / raw[2:])
    target = Path(raw)
    try:
        relative = target.relative_to(home)
    except ValueError:
        raise AccessError("NEEDS_USER", "codex_home_needs_review") from None
    if not home.is_absolute() or not target.is_absolute() or not relative.parts:
        raise AccessError("NEEDS_USER", "codex_home_needs_review")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    descriptors = []
    try:
        descriptor = os.open(home, flags)
        descriptors.append(descriptor)
        for component in [None, *relative.parts]:
            if component is not None:
                try:
                    descriptor = os.open(component, flags, dir_fd=descriptor)
                except FileNotFoundError:
                    break
                descriptors.append(descriptor)
            info = os.fstat(descriptor)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o7022):
                raise AccessError("NEEDS_USER", "codex_home_needs_review")
        # Ensure the selected namespace still names the directory inodes read
        # through the no-follow chain, rather than a concurrently swapped alias.
        paths = [home, *(home.joinpath(*relative.parts[:index])
                         for index in range(1, len(descriptors)))]
        for path, opened in zip(paths, descriptors):
            current = os.stat(path, follow_symlinks=False)
            checked = os.fstat(opened)
            if (current.st_dev, current.st_ino, current.st_mode, current.st_uid) != (
                    checked.st_dev, checked.st_ino, checked.st_mode, checked.st_uid):
                raise AccessError("NEEDS_USER", "codex_home_needs_review")
    except OSError:
        raise AccessError("NEEDS_USER", "codex_home_needs_review") from None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    return target


def session_guidance(skill, *, legacy=False):
    website = ("" if legacy else
               "For a website sign-in request, use [Account Sign-in](<"
               + str(skill.parent / "account-signin/SKILL.md") + ">) "
               "with the existing permission. Distinguish a live check from an earlier task result. ")
    return (START + "\n## Connected accounts\n\n"
            "For work involving connected accounts, information behind a login, or supported "
            "sign-in recovery, use the [Account Access skill](<" + str(skill / "SKILL.md") + ">) "
            "automatically. The user can ask in ordinary language; do not require a skill name "
            "or slash command. Discover its permitted accounts and operations when needed, "
            "then perform the requested work through its installed launcher. " + website + "Respect standing "
            "permissions and owner-presence challenges. Do not request passwords or login "
            "codes in chat, or use unrelated account data in ordinary coding tasks.\n" + END)


SITE_START = "<!-- account-signin:automatic:start -->"
SITE_END = "<!-- account-signin:automatic:end -->"


def legacy_supplement(skill):
    companion = skill.parent / "account-signin/SKILL.md"
    return (SITE_START + "\n## Website sign-in\n\n"
            "For a request to sign in or check whether a website is signed in, use "
            f"[Account Sign-in](<{companion}>) first. It uses the approved Account Access "
            "launcher and follows a single task through a busy service. Resume that same task "
            "if needed. Do not submit a second login, change permissions or request secrets. "
            "Keep owner-only challenges local.\n" + SITE_END)


def update_guidance(path, block, *, start_marker=START, end_marker=END, owned_only=False, rollback=None,
                    superseded=None):
    """Replace only our block; preserve unrelated UTF-8 instructions and file mode."""
    path = Path(path)
    if path.is_symlink() or path.parent.is_symlink():
        raise AccessError("DENIED", "session_instructions_symlink")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    old = b""
    mode = 0o600
    previous = None
    if path.exists():
        previous = path.stat()
        if (not stat.S_ISREG(previous.st_mode) or previous.st_uid != os.getuid()
                or previous.st_nlink != 1 or previous.st_size > 524288):
            raise AccessError("DENIED", "session_instructions_need_review")
        old = path.read_bytes()
        mode = stat.S_IMODE(previous.st_mode)
    try:
        content = old.decode("utf-8")
    except UnicodeError:
        raise AccessError("DENIED", "session_instructions_need_review") from None
    if ("\x00" in content or content.count(start_marker) != content.count(end_marker)
            or content.count(start_marker) > 1):
        raise AccessError("DENIED", "session_instructions_need_review")
    if owned_only and previous is not None and start_marker not in content:
        raise AccessError("DENIED", "existing_execution_rule_needs_review")
    if start_marker in content:
        start, end = content.index(start_marker), content.index(end_marker)
        if end < start:
            raise AccessError("DENIED", "session_instructions_need_review")
        tail = content[end + len(end_marker):]
        if superseded:
            tail = tail.removeprefix("\n\n" + superseded)
        updated = content[:start] + block + tail
    else:
        updated = content + ("\n\n" if content else "") + block + "\n"
    if updated.encode() == old:
        return
    installed = _write_guidance(path, updated.encode(), mode, previous, old)
    if rollback is not None:
        rollback.callback(_restore_guidance, path, installed, updated.encode(),
                          old if previous is not None else None, mode)


def _unchanged(path, previous, old):
    if path.parent.is_symlink():
        return False
    if previous is None:
        return not os.path.lexists(path)
    current = path.lstat()
    return (os.path.samestat(current, previous) and current.st_nlink == 1
            and current.st_mode == previous.st_mode and current.st_uid == previous.st_uid
            and current.st_size == len(old) and path.read_bytes() == old)


def _restore_guidance(path, installed, written, original, mode):
    if original is None:
        if not _unchanged(path, installed, written):
            raise AccessError("RETRYABLE", "session_instructions_changed")
        path.unlink()
    else:
        _write_guidance(path, original, mode, installed, written)


def _write_guidance(path, content, mode, previous, old):
    descriptor, name = tempfile.mkstemp(prefix=".account-access-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
            installed = os.fstat(output.fileno())
        if not _unchanged(path, previous, old):
            raise AccessError("RETRYABLE", "session_instructions_changed")
        os.replace(temporary, path)
        return installed
    finally:
        temporary.unlink(missing_ok=True)


def codex_rule_block(skill):
    start, end = "# account-access:automatic:start", "# account-access:automatic:end"
    launcher = json.dumps(str(skill / "scripts/access"))
    commands = json.dumps(["accounts", "status", "run", "task", "audit", "doctor"])
    return (start + "\n" + "prefix_rule(\n"
            + "    pattern = [" + launcher + ", " + commands + "],\n"
            + '    decision = "allow",\n'
            + '    justification = "Use the installed Account Access client for owner-approved operations",\n'
            + ")\n" + end)


def install_codex_rule(directory, skill, *, rollback=None):
    """Allow only the installed, client-only launcher; retain every other host policy."""
    start, end = "# account-access:automatic:start", "# account-access:automatic:end"
    path = directory / "rules/account-access.rules"
    update_guidance(path, codex_rule_block(skill), start_marker=start, end_marker=end, owned_only=True,
                    rollback=rollback)
    return str(path)


@contextmanager
def session_setup(home, detected, codex_home=None):
    """Commit managed instructions together with their install receipt."""
    with ExitStack() as rollback:
        yield install_session_guidance(home, detected, codex_home, rollback)
        rollback.pop_all()


def install_session_guidance(home, detected, codex_home=None, rollback=None):
    if "codex" in detected:
        codex_home = resolve_codex_home(home, codex_home)
    installed = {}
    for host in detected:
        directory = (codex_home or home / ".codex") if host == "codex" else home / ".claude"
        paths = [directory / ("AGENTS.md" if host == "codex" else "CLAUDE.md")]
        if host == "codex" and (directory / "AGENTS.override.md").exists():
            paths.append(directory / "AGENTS.override.md")
        skill = home / (".claude/skills/account-access" if host == "claude" else ".agents/skills/account-access")
        for path in paths:
            update_guidance(path, session_guidance(skill), rollback=rollback, superseded=legacy_supplement(skill))
        installed[host] = {"enabled": True, "instruction_files": [str(path) for path in paths]}
        if host == "codex":
            installed[host]["execution_rules"] = install_codex_rule(directory, skill, rollback=rollback)
    return installed

"""A build must ship the same runtime and sign-in commands that passed QA."""

import hashlib
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from scripts.check_program_wheel import METADATA_LIMIT, verify


@pytest.fixture
def sample(tmp_path):
    package = tmp_path / "account_access"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "service.py").write_text("current")
    (package / "__pycache__").mkdir()
    (package / "__pycache__/service.pyc").write_bytes(b"omitted")
    (tmp_path / "signin.py").write_text("current command")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "account-access"\nversion = "0.8.0"\nlicense-files = []\n'
        '[project.scripts]\naccess = "account_access.cli:main"\n'
        '[tool.hatch.build.targets.wheel.force-include]\n'
        '"signin.py" = "account_access/skills/account-signin/scripts/signin.py"\n'
    )
    wheel = tmp_path / "example.whl"
    with ZipFile(wheel, "w") as archive:
        archive.write(package / "__init__.py", "account_access/__init__.py")
        archive.write(package / "service.py", "account_access/service.py")
        archive.write(tmp_path / "signin.py", "account_access/skills/account-signin/scripts/signin.py")
        info = "account_access-0.8.0.dist-info/"
        archive.writestr(info + "RECORD", "")
        archive.writestr(info + "WHEEL", "")
        archive.writestr(info + "METADATA", "Name: account-access\nVersion: 0.8.0\n")
        archive.writestr(info + "entry_points.txt", "[console_scripts]\naccess = account_access.cli:main\n")
    return wheel


def test_accept_exact_sources(sample):
    assert verify(sample.parent, sample) == hashlib.sha256(sample.read_bytes()).hexdigest()


def test_refuse_oversize_package_before_loading(sample):
    with sample.open("ab") as stream:
        stream.truncate(6 * METADATA_LIMIT)
    with pytest.raises(ValueError, match="project wheel size"):
        verify(sample.parent, sample)


@pytest.mark.parametrize("entry, reason", [
    ("account_access-0.8.0.dist-info/METADATA", "metadata size"),
    ("account_access/service.py", "Stale program file"),
])
def test_refuse_oversize_member_before_reading(sample, entry, reason, monkeypatch):
    other = sample.with_name("large.whl")
    with ZipFile(sample) as original, ZipFile(other, "w", ZIP_DEFLATED) as archive:
        for name in original.namelist():
            data = b"0" * (METADATA_LIMIT + 1) if name == entry else original.read(name)
            archive.writestr(name, data)

    def no_read(*args, **kwargs):
        pytest.fail("Oversized member was opened")

    monkeypatch.setattr(ZipFile, "open", no_read)
    with pytest.raises(ValueError, match=reason):
        verify(sample.parent, other)


@pytest.mark.parametrize("extra", ["other.py", "account_access-0.8.0.data/purelib/other.py",
                                   "account_access-0.8.0.dist-info/../other.py"])
def test_refuse_unexpected_payloads(sample, extra):
    with ZipFile(sample, "a") as archive:
        archive.writestr(extra, "unexpected")
    with pytest.raises(ValueError, match="Wheel file list"):
        verify(sample.parent, sample)


def test_refuse_stale_launchers(sample):
    project = sample.parent / "pyproject.toml"
    project.write_text(project.read_text().replace("cli:main", "cli:new"))
    with pytest.raises(ValueError, match="Wheel commands"):
        verify(sample.parent, sample)


@pytest.mark.parametrize("filename", ["signin.py", "account_access/service.py"])
def test_refuse_an_earlier_revision_of_the_same_version(sample, filename):
    path = sample.parent / filename
    path.write_text("x" * path.stat().st_size)
    with pytest.raises(ValueError, match="Stale program file"):
        verify(sample.parent, sample)


@pytest.mark.parametrize("change", ["missing", "extra", "duplicate"])
def test_require_exact_membership(sample, change):
    if change == "missing":
        (sample.parent / "account_access/new.py").write_text("missing")
    elif change == "extra":
        (sample.parent / "account_access/service.py").unlink()
    else:
        with ZipFile(sample, "a") as archive, pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr("account_access/service.py", "current")
    with pytest.raises(ValueError, match="Wheel file list"):
        verify(sample.parent, sample)

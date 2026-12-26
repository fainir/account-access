"""Reject a stale program or agent command before it can enter a Mac build."""

import configparser
import hashlib
import io
import stat
import sys
import tomllib
from email.parser import BytesHeaderParser
from pathlib import Path
from zipfile import BadZipFile, ZipFile


# The project wheel contains only these local files and the small dist-info
# records. The separate native dependency audit handles much larger packages.
METADATA_LIMIT = 2 * 1024 * 1024


def verify(root, wheel):
    package = root / "account_access"
    expected = {}
    for path in package.rglob("*"):
        if "__pycache__" in path.parts or path.name == ".DS_Store" or path.is_dir():
            continue
        expected[path.relative_to(root).as_posix()] = path
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    extra = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    for source, destination in extra.items():
        if destination in expected or not destination.startswith("account_access/"):
            raise ValueError("Unexpected wheel destination")
        expected[destination] = root / source
    spec = project["project"]
    info = f"account_access-{spec['version']}.dist-info/"
    metadata = {info + name for name in ("METADATA", "WHEEL", "entry_points.txt", "RECORD")}
    for name in spec["license-files"]:
        expected[info + "licenses/" + name] = root / name
    sizes = {}
    for name, source in expected.items():
        if not source.is_relative_to(root) or source.resolve(strict=True) != source or not source.is_file():
            raise ValueError("Unexpected program source")
        sizes[name] = source.stat().st_size
    limit = sum(sizes.values()) + (len(metadata) + 1) * METADATA_LIMIT
    if not wheel.is_file() or wheel.stat().st_size > limit:
        raise ValueError("Unexpected project wheel size")
    with wheel.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Unexpected project wheel size")
    with ZipFile(io.BytesIO(data)) as archive:
        allowed = set(expected) | metadata
        if sorted(archive.namelist()) != sorted(allowed):
            raise ValueError("Wheel file list differs from the program sources")
        for item in archive.infolist():
            if (item.orig_filename != item.filename
                    or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
                raise ValueError("Unexpected wheel member")
            if item.filename in metadata:
                if item.file_size > METADATA_LIMIT:
                    raise ValueError("Unexpected wheel metadata size")
            elif item.file_size != sizes[item.filename]:
                raise ValueError(f"Stale program file in wheel: {item.filename}")
        headers = BytesHeaderParser().parsebytes(archive.read(info + "METADATA"))
        if headers.get_all("Name") != [spec["name"]] or headers.get_all("Version") != [spec["version"]]:
            raise ValueError("Wheel project or version differs from the checkout")
        commands = configparser.ConfigParser(interpolation=None)
        commands.optionxform = str
        commands.read_string(archive.read(info + "entry_points.txt").decode())
        if (commands.defaults() or commands.sections() != ["console_scripts"]
                or dict(commands["console_scripts"]) != spec["scripts"]):
            raise ValueError("Wheel commands differ from the checkout")
        for name, source in expected.items():
            with source.open("rb") as stream:
                if archive.read(name) != stream.read(sizes[name] + 1):
                    raise ValueError(f"Stale program file in wheel: {name}")
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected exactly one Account Access wheel")
    try:
        print(verify(Path(__file__).resolve().parents[1], Path(sys.argv[1])))
    except (OSError, KeyError, BadZipFile, ValueError, configparser.Error) as error:
        raise SystemExit(f"{error}. Rebuild the wheel from this checkout.") from None

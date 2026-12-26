"""Build the offline agent update for existing Account Access installations.

Only public installer code and the four companion assets belong here. No service,
host configuration, browser, enrollment files or third-party modules are bundled.
"""

import argparse
import os
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
MODULES = ("__init__.py", "errors.py", "integration.py", "publication.py", "site_skill.py")
ASSETS = ("SKILL.md", "agents/openai.yaml", "scripts/signin", "scripts/signin.py")


def build(destination):
    members = {
        "__main__.py": "scripts/install_site_signin.py",
        **{"account_access/" + name: "account_access/" + name for name in MODULES},
        **{"account_access/skills/account-signin/" + name: "integrations/account-signin/" + name
           for name in ASSETS},
    }
    content = {}
    for name, relative in members.items():
        source = ROOT / relative
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError("Expected a regular project file")
        content[name] = source.read_bytes()
    # Refuse any previous output, including a symlink. Use fixed timestamps
    # so two builds from the same public files are byte-identical.
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".agent-update-") as stream:
        with ZipFile(stream, "w") as archive:
            for name, data in content.items():
                archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
        stream.flush()
        os.fsync(stream.fileno())
        os.link(stream.name, destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New .pyz file")
    build(parser.parse_args().output)

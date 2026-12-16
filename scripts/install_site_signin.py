"""Add website sign-in to an earlier Account Access installation."""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from account_access.site_skill import install

if __name__ == "__main__":
    for installed in install(Path.home()):
        print("Verified", installed)

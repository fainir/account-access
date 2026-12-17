"""Atomic publication for local agent setup and the standalone installer."""

import ctypes
import os
import sys

from .errors import AccessError


def rename_exclusive(source, destination, *, exchange=False):
    """No missing-directory interval, and no replacement of an unknown name."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        operation, at, flag = libc.renameatx_np, -2, 2 if exchange else 4
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        operation, at, flag = libc.renameat2, -100, 2 if exchange else 1
    else:
        raise AccessError("NEEDS_USER", "client_upgrade_not_supported")
    operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                          ctypes.c_char_p, ctypes.c_uint]
    operation.restype = ctypes.c_int
    if operation(at, os.fsencode(source), at, os.fsencode(destination), flag) != 0:
        raise OSError(ctypes.get_errno(), "client_upgrade_publication_failed")

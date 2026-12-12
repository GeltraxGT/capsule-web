"""Capsule Web reference implementation."""

from .core import (
    CapsuleError,
    apply_delta,
    apply_to_dir,
    extract_files,
    inspect_manifest,
    keygen,
    load_key,
    make_delta,
    negotiate,
    pack_dir,
    pack_files,
    save_key,
    verify,
)

__version__ = "0.1.0"

__all__ = [
    "CapsuleError",
    "apply_delta",
    "apply_to_dir",
    "extract_files",
    "inspect_manifest",
    "keygen",
    "load_key",
    "make_delta",
    "negotiate",
    "pack_dir",
    "pack_files",
    "save_key",
    "verify",
    "__version__",
]

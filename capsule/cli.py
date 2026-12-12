"""Command line interface for Capsule Web.

Subcommands: keygen, pack, verify, inspect, delta, apply,
negotiate-demo.

Exit codes: 0 success; 2 verification or negotiation refusal (bad
signature/hash, expired capsule, base-version mismatch, ...);
1 usage or other errors (missing files, bad arguments, ...).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import core
from .core import CapsuleError

__all__ = ["main", "build_parser"]


class _Parser(argparse.ArgumentParser):
    """ArgumentParser that exits 1 (not argparse's 2) on usage errors."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _add_expiry_args(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--expires-at", type=int, default=None,
                       help="expiry as a unix timestamp")
    group.add_argument("--expires-in", type=int, default=None,
                       help="expiry this many seconds from now")


def _expiry_value(args):
    if getattr(args, "expires_at", None) is not None:
        return args.expires_at
    if getattr(args, "expires_in", None) is not None:
        return int(time.time()) + args.expires_in
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="capsule", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)

    p = sub.add_parser("keygen", help="generate a publisher key file (JSON)")
    p.add_argument("--out", help="write key JSON here (default: print it)")
    p.add_argument("--force", action="store_true",
                   help="overwrite --out if it exists")

    p = sub.add_parser("pack", help="pack a directory into a signed capsule")
    p.add_argument("directory", help="site directory to pack")
    p.add_argument("--key", required=True, help="publisher key JSON file")
    p.add_argument("--out", required=True, help="capsule file to write")
    p.add_argument("--name", help="capsule name (default: directory name)")
    p.add_argument("--version", type=int, default=1)
    p.add_argument("--entry", default="index.html")
    _add_expiry_args(p)

    p = sub.add_parser("verify", help="verify a capsule end to end")
    p.add_argument("capsule")
    p.add_argument("--allow-expired", action="store_true")
    p.add_argument("--publisher",
                   help="expected publisher public key (base64)")

    p = sub.add_parser("inspect", help="verify and print the manifest JSON")
    p.add_argument("capsule")
    p.add_argument("--allow-expired", action="store_true")

    p = sub.add_parser("delta", help="build a delta capsule from a base")
    p.add_argument("--base", required=True, help="base full capsule file")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--dir", help="new site directory")
    source.add_argument("--new-capsule", help="new full capsule file")
    p.add_argument("--key", required=True, help="publisher key JSON file")
    p.add_argument("--out", required=True, help="delta capsule file to write")
    p.add_argument("--version", type=int, default=None,
                   help="new version (default: new capsule's, else base + 1)")
    _add_expiry_args(p)

    p = sub.add_parser("apply", help="apply a delta capsule to its base")
    p.add_argument("--base", required=True, help="base full capsule file")
    p.add_argument("--delta", required=True, help="delta capsule file")
    p.add_argument("--out-dir", help="write the merged site here")
    p.add_argument("--out-capsule",
                   help="re-pack the merged site as a signed full capsule "
                        "(requires --key)")
    p.add_argument("--key", help="publisher key JSON file (for --out-capsule)")
    p.add_argument("--allow-expired", action="store_true")

    sub.add_parser("negotiate-demo",
                   help="print the version-negotiation matrix as JSON")
    return parser


def _read(path) -> bytes:
    return Path(path).read_bytes()


def _cmd_keygen(args) -> int:
    key = core.keygen()
    if args.out:
        if Path(args.out).exists() and not args.force:
            print(f"error: {args.out} already exists (use --force)",
                  file=sys.stderr)
            return 1
        core.save_key(key, args.out)
        print(f"wrote key to {args.out}")
        print(f"public: {key['public']}")
    else:
        print(json.dumps(key, indent=2, sort_keys=True))
    return 0


def _cmd_pack(args) -> int:
    data = core.pack_dir(
        args.directory, key=core.load_key(args.key), name=args.name,
        version=args.version, entry=args.entry,
        expires_at=_expiry_value(args),
    )
    Path(args.out).write_bytes(data)
    manifest = core.inspect_manifest(data, allow_expired=True)
    print(f"packed {manifest['name']} v{manifest['version']} "
          f"({len(manifest['files'])} files, {len(data)} bytes) -> {args.out}")
    return 0


def _cmd_verify(args) -> int:
    manifest = core.verify(
        _read(args.capsule), allow_expired=args.allow_expired,
        expected_publisher=args.publisher,
    )
    print(f"OK {manifest['name']} v{manifest['version']} "
          f"({manifest['kind']}, {len(manifest['files'])} files, "
          f"publisher {manifest['publisher']})")
    return 0


def _cmd_inspect(args) -> int:
    manifest = core.inspect_manifest(
        _read(args.capsule), allow_expired=args.allow_expired
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


def _cmd_delta(args) -> int:
    base_manifest = core.inspect_manifest(_read(args.base), allow_expired=True)
    new_source = args.dir if args.dir else _read(args.new_capsule)
    data = core.make_delta(
        base_manifest, new_source, core.load_key(args.key),
        version=args.version, expires_at=_expiry_value(args),
    )
    Path(args.out).write_bytes(data)
    manifest = core.inspect_manifest(data, allow_expired=True)
    changed = sum(1 for f in manifest["files"] if not f["deleted"])
    removed = sum(1 for f in manifest["files"] if f["deleted"])
    print(f"delta {manifest['name']} v{manifest['base_version']} -> "
          f"v{manifest['version']} ({changed} changed, {removed} removed, "
          f"{len(data)} bytes) -> {args.out}")
    return 0


def _cmd_apply(args) -> int:
    if not args.out_dir and not args.out_capsule:
        print("error: apply needs --out-dir and/or --out-capsule",
              file=sys.stderr)
        return 1
    if args.out_capsule and not args.key:
        print("error: --out-capsule requires --key to re-sign",
              file=sys.stderr)
        return 1
    base, delta = _read(args.base), _read(args.delta)
    files, manifest = core.apply_delta(
        base, delta, allow_expired=args.allow_expired
    )
    if args.out_dir:
        core.apply_to_dir(base, delta, args.out_dir,
                          allow_expired=args.allow_expired)
        print(f"applied delta: {manifest['name']} v{manifest['version']} "
              f"({len(files)} files) -> {args.out_dir}")
    if args.out_capsule:
        data = core.pack_files(
            files, name=manifest["name"], version=manifest["version"],
            key=core.load_key(args.key), entry=manifest["entry"],
            expires_at=manifest["expires_at"],
            created_at=manifest["created_at"],
        )
        Path(args.out_capsule).write_bytes(data)
        print(f"re-packed signed capsule ({len(data)} bytes) "
              f"-> {args.out_capsule}")
    return 0


def _cmd_negotiate_demo(args) -> int:
    now = int(time.time())
    server = {"name": "mini-site", "version": 3, "format": 1,
              "kind": "full", "expires_at": now + 86400,
              "delta_from": [2]}
    cases = [
        ("same version",
         {"name": "mini-site", "version": 3, "runtime": 1, "caps": ["delta"]},
         server),
        ("older, delta offered",
         {"name": "mini-site", "version": 2, "runtime": 1, "caps": ["delta"]},
         server),
        ("older, no delta from that base",
         {"name": "mini-site", "version": 1, "runtime": 1, "caps": ["delta"]},
         server),
        ("no capsule yet",
         {"name": "mini-site", "version": None, "runtime": 1, "caps": ["delta"]},
         server),
        ("runtime too old",
         {"name": "mini-site", "version": 2, "runtime": 0, "caps": ["delta"]},
         server),
        ("expired server capsule",
         {"name": "mini-site", "version": 2, "runtime": 1, "caps": ["delta"]},
         dict(server, expires_at=now - 1)),
    ]
    for label, client, srv in cases:
        print(json.dumps({"case": label,
                          **core.negotiate(client, srv, now=now)},
                         sort_keys=True))
    return 0


_COMMANDS = {
    "keygen": _cmd_keygen,
    "pack": _cmd_pack,
    "verify": _cmd_verify,
    "inspect": _cmd_inspect,
    "delta": _cmd_delta,
    "apply": _cmd_apply,
    "negotiate-demo": _cmd_negotiate_demo,
}


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_usage(sys.stderr)
        return 1
    try:
        return _COMMANDS[args.command](args)
    except CapsuleError as exc:
        # Verification / negotiation refusal.
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

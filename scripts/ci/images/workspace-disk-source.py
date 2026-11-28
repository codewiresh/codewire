#!/usr/bin/env python3
"""Select the pinned unified workspace image that `build-workspace-disk` builds (#5638).

Resolves `digest`, `public-image`, and `harbor-image` directly from the
canonical workspace pin in `crates/codewire-workspace-image/src/pin.rs`
(`codewire/workspace`, which ships systemd directly).
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REGISTRY_RE = re.compile(r"^[a-z0-9]+([.-][a-z0-9]+)*(:[0-9]+)?$")
FIELDS = ("digest", "public-image", "harbor-image")


class PinError(Exception):
    pass


def load_workspace_pin_module():
    spec = importlib.util.spec_from_file_location(
        "workspace_image_pin",
        ROOT / "scripts/ci/images/workspace-image-pin.py",
    )
    if spec is None or spec.loader is None:
        raise PinError("workspace-image-pin.py could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def harbor_host() -> str:
    host = os.environ.get("CODEWIRE_IMAGE_REGISTRY", "")
    if not REGISTRY_RE.fullmatch(host):
        raise PinError("CODEWIRE_IMAGE_REGISTRY must name the image registry host")
    return host


def read_workspace_pin(root: Path, commit: str | None) -> tuple[object, dict]:
    workspace_pin = load_workspace_pin_module()
    try:
        return workspace_pin, workspace_pin.read_pin(root, commit)
    except workspace_pin.PinError as error:
        raise PinError(str(error)) from None


def show_field(root: Path, commit: str | None, field_name: str) -> str:
    workspace_pin, pin = read_workspace_pin(root, commit)
    if field_name == "harbor-image":
        return f"{harbor_host()}/codewire/workspace@{pin['digest']}"
    try:
        return str(workspace_pin.field(pin, field_name))
    except workspace_pin.PinError as error:
        raise PinError(str(error)) from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--root", default=str(ROOT))
    commands = parser.add_subparsers(dest="command", required=True)

    show_parser = commands.add_parser("show")
    show_parser.add_argument("--commit")
    show_parser.add_argument("field", choices=FIELDS)

    check_parser = commands.add_parser("check")
    check_parser.add_argument("--commit")

    args = parser.parse_args(argv)
    root = Path(args.root)
    try:
        if args.command == "show":
            print(show_field(root, args.commit, args.field))
        elif args.command == "check":
            _, pin = read_workspace_pin(root, args.commit)
            print(f"workspace disk source: canonical workspace pin ({pin['digest']})")
    except PinError as error:
        print(f"workspace disk source: ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Trigger support-images.yaml's pod-runtime pin proposal right after signing.

Dev delivery's `sign-pod-runtime-image` job runs this after publishing the
verified `fp-<fingerprint>` tag. `propose-pod-runtime-image-pin` lives in
`support-images.yaml` so OpenBao's `codewire-source-support-publisher` role
stays bound solely to `support-images.yaml` on push to `main` (zero trust
widening). Delegates to `rerun-egress-pin-propose.py` so there is one
implementation of the Forgejo rerun handshake.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROPOSE_JOB = "Propose the signed pod-runtime image pin"
ALREADY_HANDLED = (
    "pod-runtime image pin: opened proposal #",
    "pod-runtime image pin: updated the open proposal on ",
    "pod-runtime image pin: main already pins ",
    "pod-runtime image pin: the open proposal already pins ",
    "pod-runtime image pin: main has moved past ",
)


def _load_shared():
    path = HERE / "rerun-egress-pin-propose.py"
    spec = importlib.util.spec_from_file_location("codewire_ci_rerun_pin_propose_shared", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_shared = _load_shared()


def trigger(api, sha: str, **kwargs) -> int:
    return _shared.trigger(
        api,
        sha,
        propose_job=PROPOSE_JOB,
        already_handled=ALREADY_HANDLED,
        image_label="pod-runtime",
        **kwargs,
    )


def main() -> int:
    return _shared.run_main(
        propose_job=PROPOSE_JOB,
        already_handled=ALREADY_HANDLED,
        image_label="pod-runtime",
        wait_env="CODEWIRE_POD_RUNTIME_PIN_PROPOSE_WAIT_SECONDS",
        poll_env="CODEWIRE_POD_RUNTIME_PIN_PROPOSE_POLL_SECONDS",
    )


if __name__ == "__main__":
    raise SystemExit(main())

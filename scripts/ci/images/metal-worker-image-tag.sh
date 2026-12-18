#!/usr/bin/env bash
# The cw-metal-worker image's tags in Harbor (#8109), exactly as
# egress-image-tag.sh keeps cw-egress's: Dev delivery builds and signs the
# image but never delivers it, and keys it by the planner's metal_worker_image
# fingerprint. The same commands and the same rules apply.
set -euo pipefail
CODEWIRE_SIGNED_IMAGE_REPOSITORY=codewire/metal-worker \
  exec "$(dirname "${BASH_SOURCE[0]}")/egress-image-tag.sh" "$@"

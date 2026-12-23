#!/usr/bin/env bash
# The codewire-trustee-custody image's tags in Harbor (#76), exactly as
# egress-image-tag.sh keeps cw-egress's: Dev delivery builds and signs the
# image but never delivers it, and keys it by the planner's
# trustee_custody_image fingerprint. The same commands and the same rules apply.
set -euo pipefail
CODEWIRE_SIGNED_IMAGE_REPOSITORY=codewire/trustee-custody \
  exec "$(dirname "${BASH_SOURCE[0]}")/egress-image-tag.sh" "$@"

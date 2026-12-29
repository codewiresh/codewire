#!/usr/bin/env bash
# Check out a pull request's exact merged tree onto merge_onto so every PR
# capability group verifies the same tree that a solo merge-queue squash
# produces. Fails closed if the merge conflicts or does not match merged_tree.
set -euo pipefail

merge_onto="${MERGE_ONTO:-}"
merged_tree="${MERGED_TREE:-}"
base_ref="${BASE_REF:-main}"

if [ -z "$merge_onto" ]; then
  exit 0
fi

[[ "$merge_onto" =~ ^[0-9a-f]{40}$ ]] || {
  echo "::error::checkout-merged-tree: invalid MERGE_ONTO=$merge_onto" >&2
  exit 2
}
[[ "$merged_tree" =~ ^[0-9a-f]{40}$ ]] || {
  echo "::error::checkout-merged-tree: invalid MERGED_TREE=$merged_tree" >&2
  exit 2
}
[[ "$base_ref" =~ ^[A-Za-z0-9._/-]+$ ]] || {
  echo "::error::checkout-merged-tree: invalid BASE_REF=$base_ref" >&2
  exit 2
}

head_sha="$(git rev-parse --verify 'HEAD^{commit}')"
head_tree="$(git rev-parse --verify 'HEAD^{tree}')"

# Fast path: HEAD is already on top of merge_onto with the exact merged tree.
if [ "$head_tree" = "$merged_tree" ] \
    && git merge-base --is-ancestor "$merge_onto" "$head_sha" 2>/dev/null; then
  echo "checkout-merged-tree: HEAD ${head_sha:0:12} already descends from ${merge_onto:0:12} with tree ${merged_tree:0:12}"
  exit 0
fi

# Shallow checkouts (e.g. fetch-depth: 1) may lack merge_onto or the common
# merge-base; fetch only HEAD and merge_onto without sweeping branches/tags.
if ! git cat-file -e "${merge_onto}^{commit}" 2>/dev/null \
    || ! git merge-base "$merge_onto" "$head_sha" >/dev/null 2>&1; then
  if [ -f .git/shallow ]; then
    git -c protocol.version=2 fetch -q --no-tags --depth=50 origin "$head_sha" "$merge_onto" || true
    if ! git cat-file -e "${merge_onto}^{commit}" 2>/dev/null \
        || ! git merge-base "$merge_onto" "$head_sha" >/dev/null 2>&1; then
      git -c protocol.version=2 fetch -q --no-tags --unshallow origin "$head_sha" "$merge_onto"
    fi
  else
    git -c protocol.version=2 fetch -q --no-tags origin "$merge_onto"
  fi
fi

if ! merge_out="$(git merge-tree --write-tree "$merge_onto" "$head_sha")"; then
  echo "::error::checkout-merged-tree: ${head_sha:0:12} does not merge cleanly onto $base_ref ${merge_onto:0:12}" >&2
  exit 1
fi
computed_tree="$(head -n 1 <<<"$merge_out")"
if [ "$computed_tree" != "$merged_tree" ]; then
  echo "::error::checkout-merged-tree: computed tree ${computed_tree:0:12} != expected ${merged_tree:0:12}" >&2
  exit 1
fi

merge_commit="$(
  GIT_AUTHOR_NAME='Codewire CI' \
  GIT_AUTHOR_EMAIL='ci@codewire.invalid' \
  GIT_COMMITTER_NAME='Codewire CI' \
  GIT_COMMITTER_EMAIL='ci@codewire.invalid' \
  git commit-tree "$merged_tree" -p "$merge_onto" -p "$head_sha" \
    -m "ci: merge ${head_sha:0:12} onto ${merge_onto:0:12}"
)"
git checkout -q --detach "$merge_commit"
actual_tree="$(git rev-parse --verify 'HEAD^{tree}')"
if [ "$actual_tree" != "$merged_tree" ]; then
  echo "::error::checkout-merged-tree: checked-out tree ${actual_tree:0:12} != expected ${merged_tree:0:12}" >&2
  exit 1
fi
echo "checkout-merged-tree: checked out merged tree ${merged_tree:0:12} (${head_sha:0:12} onto ${merge_onto:0:12})"

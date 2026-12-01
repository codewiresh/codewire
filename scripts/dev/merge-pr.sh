#!/usr/bin/env bash
# Supply public-safe merge metadata explicitly; CLI defaults may contain URLs.
set -euo pipefail

if [[ $# == 1 && ( "$1" == --help || "$1" == -h ) ]]; then
  printf 'usage: scripts/dev/merge-pr.sh PR_NUMBER "COMMIT TITLE"\n'
  exit 0
fi
if [[ $# != 2 || ! "$1" =~ ^[1-9][0-9]*$ || -z "$2" || "$2" == *$'\n'* || "$2" == *$'\r'* || "$2" == *'Reviewed-on:'* ]]; then
  printf 'usage: scripts/dev/merge-pr.sh PR_NUMBER "COMMIT TITLE"\n' >&2
  exit 2
fi
pr="$1" title="$2"
# The title becomes a commit on main and on the public mirror, and it cannot be
# changed afterwards. A placeholder is refused: #4834's pull request was
# created with the title "x", and main carries "x (#4834)". Among main's last
# 3,000 subjects the rule refuses only that one; the shortest real title is
# "style: rustfmt", 14 characters and two words.
subject="${title% (#"$pr")}"
read -ra words <<<"$subject"
if [[ ${#subject} -lt 10 || ${#words[@]} -lt 2 ]]; then
  printf 'merge-pr.sh: "%s" is not a commit title: it needs at least 10 characters and two words\n' "$subject" >&2
  exit 2
fi
[[ "$title" == *" (#$pr)" ]] || title="$title (#$pr)"

# A pull request's CI checks its own head, so two valid Cargo lockfiles can
# still merge textually into one Cargo refuses (b34cf2bb: a bare "base64" once
# main locked two). Check every lockfile of the merge itself before merging.
root="$(cd "$(dirname "$0")/../.." && pwd)"
git -C "$root" fetch -q origin "refs/pull/$pr/head"
head="$(git -C "$root" rev-parse FETCH_HEAD)"
git -C "$root" fetch -q origin main
base="$(git -C "$root" rev-parse FETCH_HEAD)"
if ! tree="$(git -C "$root" merge-tree --write-tree "$base" "$head")"; then
  printf 'merge-pr.sh: #%s does not merge cleanly with main\n' "$pr" >&2
  exit 1
fi
while IFS= read -r lock; do
  if ! git -C "$root" show "$tree:$lock" |
      python3 "$root/scripts/checks/repo_checks.py" cargo-lock-integrity --lock - --label "merged $lock"; then
    printf 'merge-pr.sh: #%s would leave main with a %s Cargo refuses; merge main into it and update the lock\n' \
      "$pr" "$lock" >&2
    exit 1
  fi
done < <(git -C "$root" ls-tree -r --name-only "$tree" | grep -E '(^|/)([A-Za-z0-9_-]+\.)?Cargo\.lock$')

# Forgejo branch protection ranks "skipped" above "success", so a skipped
# required context passes IsPullCommitStatusPass (#5010). Require both
# required contexts to be exactly Success on the exact PR head SHA.
plain() { LC_ALL=C sed -e 's/\xe2\x81[\xa6-\xa9]//g' -e 's/STYLE()//g'; }
status_ok() {
  local line sep_dash=$' \xe2\x80\x94 '
  while IFS= read -r line; do
    if [[ "$line" == "- Success${sep_dash}$2" || "$line" == "- Success - $2" || "$line" == "• Success - $2" ]]; then
      return 0
    fi
  done <<<"$1"
  return 1
}

if ! status_out="$(fj pr -R origin status "$pr" 2>&1)"; then
  printf 'merge-pr.sh: could not read required statuses for #%s: %s\n' "$pr" "$status_out" >&2
  exit 1
fi
status_plain="$(plain <<<"$status_out")"
required_contexts=(
  'CI / Required verification (pull_request)'
  'Supply-chain scan / Supply-chain scan (pull_request_target)'
)
for context in "${required_contexts[@]}"; do
  if ! status_ok "$status_plain" "$context"; then
    printf 'merge-pr.sh: #%s refused: "%s" is not Success on %s (skipped, pending, failed, or missing statuses never merge)\n' \
      "$pr" "$context" "$head" >&2
    exit 1
  fi
done
current_head="$(git -C "$root" ls-remote origin "refs/pull/$pr/head" | awk 'NR == 1 { print $1 }')"
if [[ "$current_head" != "$head" ]]; then
  printf 'merge-pr.sh: #%s head moved from %s to %s while reading required statuses; refusing to merge\n' \
    "$pr" "$head" "${current_head:-missing}" >&2
  exit 1
fi

if ! fj pr -R origin merge "$pr" -M squash -t "$title" -m "Reviewed-on: #$pr"; then
  # Once main lands only through the merge queue (infra#2599), Forgejo refuses
  # every other merge.
  printf 'merge-pr.sh: Forgejo refused the merge; if main lands through the merge queue, queue it: scripts/dev/queue-pr.sh %s "%s"\n' \
    "$pr" "$subject" >&2
  exit 1
fi

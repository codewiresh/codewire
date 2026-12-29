#!/usr/bin/env bash
# The metal guest's warm Rust cache: used only by a main push or a pull request
# on a guest that mounts it, wiped weekly or on an operator epoch,
# kept under its caps by whole least recently used profile directories.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly SELECT="$ROOT/scripts/ci/setup/select-warm-rust-cache.sh"
readonly FINISH="$ROOT/scripts/ci/setup/finish-warm-rust-cache.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() {
  printf '[test-warm-rust-cache] FAIL: %s\n' "$*" >&2
  exit 1
}

# A fake df for the cache filesystem: FAKE_DF_SIZE_KIB in all, of which
# FAKE_DF_OTHER_KIB is used by something else and the rest by what is really
# under the cache, so removing a directory frees exactly its size.
mkdir -p "$work/fake"
cat > "$work/fake/df" <<'DF'
#!/bin/sh
used=$(du -sk "$FAKE_DF_ROOT" | awk '{print $1}')
used=$((used + FAKE_DF_OTHER_KIB))
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/loop1 $FAKE_DF_SIZE_KIB $used $((FAKE_DF_SIZE_KIB - used)) 0% /ci-cache"
DF
chmod +x "$work/fake/df"

run() {
  local job="$1" event="$2" ref="$3"
  shift 3
  rm -rf "$work/workspace"
  mkdir -p "$work/workspace/target/ci-cache"
  env -i PATH="$PATH" HOME="$work" WARM_CACHE_ROOT="$work/cache" GITHUB_WORKSPACE="$work/workspace" \
    WARM_CACHE_DF="$work/fake/df" FAKE_DF_ROOT="$work/cache" \
    FAKE_DF_SIZE_KIB="${FAKE_DF_SIZE_KIB:-1000000000}" FAKE_DF_OTHER_KIB="${FAKE_DF_OTHER_KIB:-0}" \
    GITHUB_JOB="$job" GITHUB_EVENT_NAME="$event" GITHUB_REF="$ref" "$@" "$SELECT"
}

# Other refs and other events never touch the cache.
out="$(run rust-compile push refs/heads/feature)"; grep -qF 'not a push to main, a merge-queue batch or a pull request' <<<"$out" || fail 'another ref used the cache'
out="$(run rust-compile schedule refs/heads/main)"; grep -qF 'not a push to main, a merge-queue batch or a pull request' <<<"$out" || fail 'a scheduled run used the cache'
[[ ! -e "$work/cache/v1" && ! -L "$work/workspace/target/ci-cache" ]] || fail 'a skipped job changed the cache'

# A main push links its target and Cargo home into the cache.
out="$(run rust-compile push refs/heads/main)"; grep -qF 'using' <<<"$out" || fail 'a main push did not use the cache'
[[ "$(readlink "$work/workspace/target/ci-cache")" == "$work/cache/v1/ci-cache" ]] || fail 'target is not linked'
[[ "$(readlink "$work/workspace/target/ci-rust-cargo-home")" == "$work/cache/v1/cargo-home" ]] || fail 'Cargo home is not linked'
week="$(date -u +%G-W%V)"
[[ "$(cat "$work/cache/v1/.key")" == "$week/0" ]] || fail 'the cache key is not this week'
# A pull request and a merge-queue batch use the same cache on their guest.
out="$(run rust-compile pull_request refs/pull/1/head)"; grep -qF 'using' <<<"$out" || fail 'a pull request did not use the cache'
[[ "$(readlink "$work/workspace/target/ci-cache")" == "$work/cache/v1/ci-cache" ]] || fail 'a pull request target is not linked'
out="$(run standard push refs/heads/mq/1795699609963)"; grep -qF 'using' <<<"$out" || fail 'a merge-queue batch did not use the cache'
[[ "$(readlink "$work/workspace/target/ci-cache")" == "$work/cache/v1/ci-cache" ]] || fail 'a merge-queue batch target is not linked'

# A build is kept for the next job; a new epoch (or week) wipes everything.
mkdir -p "$work/cache/v1/ci-cache/host-debug"
echo artifact > "$work/cache/v1/ci-cache/host-debug/lib.rlib"
run database push refs/heads/main >/dev/null
[[ -f "$work/cache/v1/ci-cache/host-debug/lib.rlib" ]] || fail 'a build was not kept'
out="$(run database push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)"; grep -qF 'clean build' <<<"$out" || fail 'a new epoch did not wipe'
[[ ! -e "$work/cache/v1/ci-cache/host-debug" && "$(cat "$work/cache/v1/.key")" == "$week/2" ]] || fail 'the wipe left content'
echo old > "$work/cache/v1/.key"
out="$(run database push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)"; grep -qF 'clean build' <<<"$out" || fail 'a new week did not wipe'

# Over the cap, whole profile directories go, least recently used first.
for dir in host-debug host-ci desktop-release; do
  mkdir -p "$work/cache/v1/ci-cache/$dir"
  head -c 3000000 /dev/zero > "$work/cache/v1/ci-cache/$dir/blob"
done
touch -d '3 days ago' "$work/cache/v1/ci-cache/host-ci/.last-used"
touch -d '2 days ago' "$work/cache/v1/ci-cache/desktop-release/.last-used"
touch -d '1 day ago' "$work/cache/v1/ci-cache/host-debug/.last-used"
run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 WARM_CACHE_TARGET_CAP_KIB=7000 >/dev/null
[[ ! -e "$work/cache/v1/ci-cache/host-ci" && -d "$work/cache/v1/ci-cache/desktop-release" && -d "$work/cache/v1/ci-cache/host-debug" ]] ||
  fail 'the least recently used directory was not the one removed'
head -c 3000000 /dev/zero > "$work/cache/v1/cargo-home/registry.blob"
out="$(run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 WARM_CACHE_CARGO_HOME_CAP_KIB=1000)"; grep -qF 'Cargo home cap' <<<"$out" ||
  fail 'an oversized Cargo home was kept'
[[ ! -e "$work/cache/v1/cargo-home/registry.blob" ]] || fail 'the Cargo home was not wiped'

# Go's module and build caches live in the cache too (infra#1534): the step
# exports them for the job's later steps, with GOFLAGS that keep every test
# running (-count=1) and the module cache removable (-modcacherw), after any
# GOFLAGS the job already had.
: > "$work/github-env"
run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 GITHUB_ENV="$work/github-env" >/dev/null
[[ "$(cat "$work/github-env")" == "GOMODCACHE=$work/cache/v1/go/mod
GOCACHE=$work/cache/v1/go/build
GOFLAGS=-modcacherw -count=1" ]] || fail "the Go caches were not exported: $(cat "$work/github-env")"
[[ -d "$work/cache/v1/go/mod" && -d "$work/cache/v1/go/build" ]] || fail 'the Go cache directories were not made'
: > "$work/github-env"
run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 GITHUB_ENV="$work/github-env" GOFLAGS=-mod=mod >/dev/null
grep -qxF 'GOFLAGS=-mod=mod -modcacherw -count=1' "$work/github-env" || fail "the job's own GOFLAGS were dropped: $(cat "$work/github-env")"
# Kept for the next job; over its cap, wiped whole, even where Go left its
# module cache read-only.
go_module_cache() {
  mkdir -p "$work/cache/v1/go/mod/example.com/module@v1.0.0" "$work/cache/v1/go/build/00"
  head -c 2000000 /dev/zero > "$work/cache/v1/go/mod/example.com/module@v1.0.0/blob"
  echo output > "$work/cache/v1/go/build/00/entry-d"
  chmod -R a-w "$work/cache/v1/go/mod/example.com"
}
go_module_cache
run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 >/dev/null
[[ -f "$work/cache/v1/go/mod/example.com/module@v1.0.0/blob" && -f "$work/cache/v1/go/build/00/entry-d" ]] ||
  fail 'the Go caches were not kept for the next job'
out="$(run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 WARM_CACHE_GO_CAP_KIB=1000)"
grep -qF '[warm-rust-cache] over the Go cache cap: wiping it' <<<"$out" || fail "an oversized Go cache was kept: $out"
[[ ! -e "$work/cache/v1/go/mod/example.com" && ! -e "$work/cache/v1/go/build/00" && -d "$work/cache/v1/go/mod" ]] ||
  fail 'the Go caches were not wiped and remade'
# A new epoch wipes a read-only Go module cache with the rest.
go_module_cache
out="$(run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=3)"; grep -qF 'clean build' <<<"$out" || fail 'a new epoch did not wipe'
[[ ! -e "$work/cache/v1/go/mod/example.com" ]] || fail 'the epoch wipe left the read-only Go module cache'
run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 >/dev/null

# Under the free-space floor (a quarter of the filesystem, at least 2 GiB),
# whole profile directories go, least recently used first and logged, until
# the floor holds; the step continues (main run 19967).
cache_used_kib() { du -sk "$work/cache" | awk '{print $1}'; }
fresh_profiles() {
  rm -rf "$work/cache/v1/ci-cache" && mkdir -p "$work/cache/v1/ci-cache"
  for dir in host-debug host-ci desktop-release; do
    mkdir -p "$work/cache/v1/ci-cache/$dir"
    head -c 3000000 /dev/zero > "$work/cache/v1/ci-cache/$dir/blob"
  done
  touch -d '3 days ago' "$work/cache/v1/ci-cache/host-ci/.last-used"
  touch -d '2 days ago' "$work/cache/v1/ci-cache/desktop-release/.last-used"
  touch -d '1 day ago' "$work/cache/v1/ci-cache/host-debug/.last-used"
}
readonly fs_kib=40000000 floor_kib=10000000
fresh_profiles
# 1000 KiB short of the floor: the least recently used directory frees enough.
other=$(( fs_kib - floor_kib + 1000 - $(cache_used_kib) ))
out="$(FAKE_DF_SIZE_KIB=$fs_kib FAKE_DF_OTHER_KIB=$other run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)" ||
  fail "a cache under its floor failed instead of pruning: $out"
grep -qE "^\[warm-rust-cache\] under $floor_kib KiB free: removing host-ci \([0-9]+ KiB\)$" <<<"$out" ||
  fail "the least recently used removal was not logged: $out"
[[ ! -e "$work/cache/v1/ci-cache/host-ci" && -d "$work/cache/v1/ci-cache/desktop-release" && -d "$work/cache/v1/ci-cache/host-debug" ]] ||
  fail 'pruning to the floor removed more or other than the least recently used directory'
grep -qF '[warm-rust-cache] using ' <<<"$out" || fail 'the step did not continue after pruning'
# Under the floor, the Go caches go first; when that frees enough, every Rust
# profile stays.
fresh_profiles
go_module_cache
other=$(( fs_kib - floor_kib + 1000 - $(cache_used_kib) ))
out="$(FAKE_DF_SIZE_KIB=$fs_kib FAKE_DF_OTHER_KIB=$other run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)" ||
  fail "a cache under its floor failed instead of wiping the Go caches: $out"
grep -qE "^\[warm-rust-cache\] under $floor_kib KiB free: wiping the Go caches \([0-9]+ KiB\) before any Rust profile$" <<<"$out" ||
  fail "the Go caches did not go first under the floor: $out"
! grep -qF 'removing' <<<"$out" || fail "a Rust profile went though the Go caches freed enough: $out"
[[ ! -e "$work/cache/v1/go/mod/example.com" && -d "$work/cache/v1/ci-cache/host-ci" ]] ||
  fail 'the Go caches survived the floor, or a Rust profile did not'
# Far under the floor: every profile directory goes in order, then the Cargo
# home; above the 2 GiB hard minimum the step still continues.
fresh_profiles
head -c 1000000 /dev/zero > "$work/cache/v1/cargo-home/registry.blob"
go_module_cache
other=$(( fs_kib - 3000000 - $(cache_used_kib) ))
out="$(FAKE_DF_SIZE_KIB=$fs_kib FAKE_DF_OTHER_KIB=$other run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)" ||
  fail "a cache that pruning can bring over 2 GiB failed: $out"
[[ "$(grep -oE 'removing [a-z-]+' <<<"$out" | tr '\n' ' ')" == 'removing host-ci removing desktop-release removing host-debug ' ]] ||
  fail "profile directories were not removed least recently used first: $out"
grep -qE 'with no target left: wiping the Cargo home \([0-9]+ KiB\) and the Go caches \([0-9]+ KiB\)$' <<<"$out" ||
  fail "the Cargo home and Go caches were not wiped under the floor: $out"
[[ ! -e "$work/cache/v1/cargo-home/registry.blob" ]] || fail 'the Cargo home survived the floor'
[[ ! -e "$work/cache/v1/go/mod/example.com" && -d "$work/cache/v1/go/mod" ]] || fail 'the Go caches survived the floor'
# Equal last use: the name decides, so pruning is deterministic.
fresh_profiles
touch -d '2 days ago' "$work/cache/v1/ci-cache/host-ci/.last-used" "$work/cache/v1/ci-cache/desktop-release/.last-used"
other=$(( fs_kib - floor_kib + 1000 - $(cache_used_kib) ))
out="$(FAKE_DF_SIZE_KIB=$fs_kib FAKE_DF_OTHER_KIB=$other run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)"
grep -qE 'removing desktop-release ' <<<"$out" && [[ -d "$work/cache/v1/ci-cache/host-ci" ]] ||
  fail "a tie in last use was not broken by name: $out"
# Nothing left to remove and under 2 GiB free: the job runs cold in its own
# workspace, says why, and never fails (infra#1534).
fresh_profiles
other=$(( fs_kib - 1000000 - $(cache_used_kib) ))
out="$(FAKE_DF_SIZE_KIB=$fs_kib FAKE_DF_OTHER_KIB=$other run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2 2>&1)" ||
  fail "a full cache filesystem failed the job: $out"
grep -qE '::warning::the warm Rust cache has [0-9]+ KiB free with nothing left to remove \(at least 2097152 KiB needed\); this job runs cold' <<<"$out" ||
  fail "the cold fallback did not say why: $out"
[[ ! -L "$work/workspace/target/ci-cache" && ! -L "$work/workspace/target/ci-rust-cargo-home" ]] ||
  fail 'a job running cold still linked the full cache'
# The floor is a quarter of the filesystem but never under 2 GiB.
fresh_profiles
other=$(( 6000000 - 2097152 + 1000 - $(cache_used_kib) ))
out="$(FAKE_DF_SIZE_KIB=6000000 FAKE_DF_OTHER_KIB=$other run standard push refs/heads/main CODEWIRE_WARM_CACHE_EPOCH=2)"
grep -qF 'under 2097152 KiB free: removing host-ci' <<<"$out" || fail "a small filesystem's floor is not the 2 GiB minimum: $out"
# The finish-step cases below start from the LRU case's directories.
fresh_profiles
rm -rf "$work/cache/v1/ci-cache/host-ci"

# The default caps start a job at most 80% into the 110 GB image, whose
# filesystem holds 105149384 KiB (measured on the metal guests, 2026-10-22),
# so the job's own build has room: 70 GB of targets and 12 GB of Cargo home.
default_cap() {
  sed -n "s/^readonly $1=\"\${[A-Z_]*:-\([0-9]*\)}\"\$/\1/p" "$SELECT"
}
target_default="$(default_cap target_cap_kib)"
cargo_home_default="$(default_cap cargo_home_cap_kib)"
[[ "$target_default" == 68359375 && "$cargo_home_default" == 11718750 ]] ||
  fail "default caps are ${target_default:-unset} and ${cargo_home_default:-unset} KiB, not 70 GB and 12 GB"
(( (target_default + cargo_home_default) * 100 <= 105149384 * 80 )) ||
  fail 'the default caps leave a job less than 20% of the cache image'

# The finish step marks what the job built and reports sizes.
echo started-before > "$work/cache/v1/ci-cache/host-debug/older"
date -u -d '1 minute ago' +%s > "$work/cache/v1/.job-started"
touch -d '1 day ago' "$work/cache/v1/ci-cache/host-debug/.last-used" "$work/cache/v1/ci-cache/desktop-release/.last-used"
touch -d '2 minutes ago' "$work/cache/v1/ci-cache/desktop-release/blob"
echo new > "$work/cache/v1/ci-cache/host-debug/new.rlib"
report="$(env -i PATH="$PATH" WARM_CACHE_ROOT="$work/cache" GITHUB_WORKSPACE="$work/workspace" "$FINISH")"
grep -qF '[warm-rust-cache] size host-debug' <<<"$report" || fail 'the finish step did not report sizes'
for go_dir in mod build; do
  grep -qE "^\\[warm-rust-cache\\] size $go_dir [0-9]+ KiB\$" <<<"$report" ||
    fail "the finish step did not report the Go $go_dir cache: $report"
done
[[ "$(find "$work/cache/v1/ci-cache/host-debug/.last-used" -mmin -1)" ]] || fail 'a built directory was not marked used'
[[ -z "$(find "$work/cache/v1/ci-cache/desktop-release/.last-used" -mmin -1)" ]] || fail 'an untouched directory was marked used'
grep -qE '^\[warm-rust-cache\] filesystem [0-9]+ KiB used of [0-9]+$' <<<"$report" || fail 'the finish step did not report the cache disk'

# Over 85% full after a job, the finish step warns on the run page; at or
# under 85% it stays quiet. A fake df reports the cache disk's usage.
mkdir -p "$work/bin"
finish_at() {
  printf '#!/bin/sh\necho "Filesystem 1024-blocks Used Available Capacity Mounted on"\necho "/dev/loop1 1000 %s 0 0%% /ci-cache"\n' "$1" > "$work/bin/df"
  chmod +x "$work/bin/df"
  env -i PATH="$work/bin:$PATH" WARM_CACHE_ROOT="$work/cache" GITHUB_WORKSPACE="$work/workspace" "$FINISH"
}
report="$(finish_at 880)"
grep -qxF '::warning::the warm Rust cache disk is 88% full after this job; the next job may run out of space' <<<"$report" ||
  fail "a cache disk 88% full did not warn: $report"
report="$(finish_at 850)"
! grep -qF '::warning::' <<<"$report" || fail 'a cache disk 85% full warned'
rm -f "$work/bin/df"

# The workflow wires exactly the families that build a shared profile target,
# each right after its checkout and under the same condition, and never a job
# that ships an artifact.
python3 -I - "$ROOT/.gitea/workflows/ci.yaml" <<'WIRING'
import sys
import yaml

jobs = yaml.safe_load(open(sys.argv[1]))["jobs"]
# Compile once (infra#1632): the compile job and Rust checks build in their
# build runner's own warm folder, so they do not use it; the packages shard
# does, for the build it falls back to when its test archive is missing. The
# Rust SDK package job keeps its registry dependencies there (infra#1534).
expected = {"contracts", "standard", "rust-stack-frames", "rust-sdk-package", "rust-packages", "rust-features",
            "rust-transport", "database", "services-control", "services-runtime"}
# Archive-backed jobs that compile nothing when their test archive is ready
# acquire a warm compile seat only on an archive miss (#3013).
archive_gated = {
    "rust-packages": "test-archive",
    "rust-features": "feature-archives",
    "database": "database-archives",
    "services-control": "services-archives",
    "services-runtime": "services-archives",
}
wired = set()
for name, job in jobs.items():
    steps = job.get("steps") or []
    names = [step.get("name") for step in steps]
    if "Select the warm Rust cache" not in names:
        assert "Report the warm Rust cache" not in names, name
        continue
    wired.add(name)
    index = names.index("Select the warm Rust cache")
    if name in archive_gated:
        archive_id = archive_gated[name]
        fetch_idx = next(i for i, s in enumerate(steps) if s.get("id") == archive_id)
        assert index > fetch_idx, name
        miss_guard = f"steps.{archive_id}.outputs.ready != 'true'"
        assert miss_guard in steps[index]["if"], name
        assert steps[index]["run"] == "scripts/ci/setup/select-warm-rust-cache.sh", name
        report = steps[-1]
        assert report["name"] == "Report the warm Rust cache", name
        assert report["if"].startswith("${{ always() && "), name
        assert miss_guard in report["if"], name
    else:
        # On a pull request a costly job first asks whether a check of its run has
        # already failed (fail-fast-watch.py --at-start); the checkout comes before.
        before = index - 1
        while before >= 0 and steps[before].get("name") in (
            "Check out merged PR tree",
            "Stop if a check of this run has already failed",
        ):
            before -= 1
        checkout = steps[before]
        assert str(checkout.get("uses", "")).startswith("noel/actions-checkout@"), name
        # A job that compiles once on the build runner (infra#1632) uses the warm
        # cache only where it still compiles: a main push.
        gate = checkout["if"]
        if "BUILD_ONCE" in (job.get("env") or {}):
            gate = gate[:-len(" }}")] + " && env.BUILD_ONCE != 'true' }}"
        assert steps[index]["if"] == gate, name
        assert steps[index]["run"] == "scripts/ci/setup/select-warm-rust-cache.sh", name
        # The report is the job's last step.
        report = steps[-1]
        assert report["name"] == "Report the warm Rust cache", name
        assert report["if"] == gate.replace("${{ ", "${{ always() && ", 1), name
assert wired == expected, sorted(wired ^ expected)
WIRING

# Main's warm VM: concurrent jobs share one filesystem, each in a seat named
# after its job and locked for the job's life; the next step finds it through
# GITHUB_ENV, a second concurrent job of the same name takes the next seat,
# and a seat comes back free once its holder (the job container) is gone.
seats="$work/seats"
mkdir -p "$seats"
seat_run() {
  local job="$1"
  shift
  rm -rf "$work/workspace"
  mkdir -p "$work/workspace/target"
  : > "$work/github-env"
  env -i PATH="$PATH" HOME="$work" GITHUB_WORKSPACE="$work/workspace" GITHUB_ENV="$work/github-env" \
    CODEWIRE_CI_WARM_SEATS="$seats" WARM_CACHE_SEATS_ANY_FS=1 \
    WARM_CACHE_DF="$work/fake/df" FAKE_DF_ROOT="$seats" FAKE_DF_SIZE_KIB=1000000000 FAKE_DF_OTHER_KIB=0 \
    GITHUB_JOB="$job" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main "$@" "$SELECT"
}
kill_holders() {
  local holder
  for holder in "$seats"/*.holder; do
    [[ -f "$holder" ]] || continue
    kill "$(cat "$holder")" 2>/dev/null || true
    rm -f -- "$holder"
  done
}
trap 'kill_holders; rm -rf "$work"' EXIT
out="$(seat_run rust-checks)"; grep -qF '[warm-rust-cache] seat rust-checks-1' <<<"$out" || fail "the first job did not take seat 1: $out"
grep -qxF "WARM_CACHE_ROOT=$seats/rust-checks-1" "$work/github-env" || fail 'the seat was not passed to the later steps'
[[ "$(readlink "$work/workspace/target/ci-cache")" == "$seats/rust-checks-1/v1/ci-cache" ]] || fail 'the target is not linked into the seat'
out="$(seat_run rust-checks)"; grep -qF '[warm-rust-cache] seat rust-checks-2' <<<"$out" || fail "a concurrent job shared a busy seat: $out"
out="$(seat_run standard)"; grep -qF '[warm-rust-cache] seat standard-1' <<<"$out" || fail "another job did not take its own seat: $out"
kill_holders
sleep 0.2
out="$(seat_run rust-checks)"; grep -qF '[warm-rust-cache] seat rust-checks-1' <<<"$out" || fail "a seat whose job ended stayed busy: $out"
kill_holders
# When every seat of a job is momentarily busy, take_seat waits with bounded
# backoff and acquires a seat as soon as one frees without polluting GITHUB_ENV.
for n in 1 2 3 4; do
  out="$(seat_run rust-packages)" || fail "could not occupy seat $n: $out"
  grep -qF "[warm-rust-cache] seat rust-packages-$n" <<<"$out" || fail "unexpected seat for occupant $n: $out"
done
(
  sleep 0.4
  kill "$(cat "$seats/rust-packages-3.holder")" 2>/dev/null || true
) &
releaser_pid=$!
out="$(seat_run rust-packages WARM_CACHE_SEAT_WAIT_SECONDS=5 WARM_CACHE_SEAT_POLL_MIN_MS=100 \
  WARM_CACHE_SEAT_POLL_MAX_MS=200 WARM_CACHE_SEAT_LOG_INTERVAL_SECONDS=1 2>&1)" ||
  fail "waiting for a busy seat failed after seat 3 freed: $out"
wait "$releaser_pid" 2>/dev/null || true
grep -qF '[warm-rust-cache] every seat of rust-packages is busy; waiting up to 5s for a free seat' <<<"$out" ||
  fail "busy wait did not log initial wait message: $out"
grep -qE '^\[warm-rust-cache\] acquired seat rust-packages-3 after waiting [0-9]+s$' <<<"$out" ||
  fail "busy wait did not log acquired seat: $out"
grep -qF '[warm-rust-cache] seat rust-packages-3' <<<"$out" ||
  fail "busy wait did not select the freed seat: $out"
grep -qxF "WARM_CACHE_ROOT=$seats/rust-packages-3" "$work/github-env" ||
  fail "busy wait polluted WARM_CACHE_ROOT in GITHUB_ENV: $(cat "$work/github-env")"
[[ "$(readlink "$work/workspace/target/ci-cache")" == "$seats/rust-packages-3/v1/ci-cache" ]] ||
  fail 'busy wait did not link target into the freed seat'
# When all seats stay busy past the timeout, take_seat logs progress and fails
# cleanly without exporting WARM_CACHE_ROOT or linking the workspace.
rc=0
out="$(seat_run rust-packages WARM_CACHE_SEAT_WAIT_SECONDS=2 WARM_CACHE_SEAT_POLL_MIN_MS=150 \
  WARM_CACHE_SEAT_POLL_MAX_MS=300 WARM_CACHE_SEAT_LOG_INTERVAL_SECONDS=1 2>&1)" || rc=$?
(( rc != 0 )) || fail "seat timeout succeeded unexpectedly: $out"
grep -qF '[warm-rust-cache] every seat of rust-packages is busy; waiting up to 2s for a free seat' <<<"$out" ||
  fail "seat timeout did not log initial wait message: $out"
grep -qE '^\[warm-rust-cache\] still waiting for a free seat of rust-packages \([0-9]+s/2s elapsed\)$' <<<"$out" ||
  fail "seat timeout did not log periodic progress: $out"
grep -qE '^\[warm-rust-cache\] ERROR: every seat of rust-packages is busy \(timed out after [0-9]+s\)$' <<<"$out" ||
  fail "seat timeout did not log timeout error: $out"
[[ ! -s "$work/github-env" && ! -L "$work/workspace/target/ci-cache" ]] ||
  fail 'seat timeout exported GITHUB_ENV or linked target'
# Zero wait fails immediately on the first pass.
rc=0
out="$(seat_run rust-packages WARM_CACHE_SEAT_WAIT_SECONDS=0 2>&1)" || rc=$?
(( rc != 0 )) || fail "zero-wait busy seat succeeded unexpectedly: $out"
grep -qxF '[warm-rust-cache] ERROR: every seat of rust-packages is busy' <<<"$out" ||
  fail "zero-wait error message unexpected: $out"
kill_holders
sleep 0.2
# Seats unused for longer than the idle bound go when free; a held one stays.
touch -d '5 days ago' "$seats/standard-1" "$seats/rust-checks-2"
exec 8>"$seats/rust-checks-2.lock"
flock -n 8 || fail 'could not hold a seat in the test'
out="$(seat_run tooling)"
exec 8>&-
grep -qF 'removed the seat standard-1' <<<"$out" || fail "an idle seat was kept: $out"
[[ ! -e "$seats/standard-1" && -d "$seats/rust-checks-2" ]] || fail 'the idle sweep removed a held seat or kept a free one'
kill_holders
# Shared seats (infra#1534: 45.5 GB filled at 100 %): under the floor, idle
# seats go whole before the job's own profiles, a second seat of a job that
# has another first, then the least recently taken; a held seat never goes.
rm -rf "$seats"
mkdir -p "$seats"
for seat in database-1 database-2 services-runtime-1 rust-packages-1; do
  mkdir -p "$seats/$seat/v1/ci-cache/host-debug"
  head -c 400000 /dev/zero > "$seats/$seat/v1/ci-cache/host-debug/blob"
  : > "$seats/$seat.lock"
done
touch -d '3 hours ago' "$seats/services-runtime-1"
touch -d '2 hours ago' "$seats/rust-packages-1"
touch -d '1 hour ago' "$seats/database-1"
touch -d '90 minutes ago' "$seats/database-2"
# rust-packages-1 is held by a running job.
exec 8>"$seats/rust-packages-1.lock"
flock -n 8 || fail 'could not hold a seat in the test'
seats_kib() { du -sk "$seats" | awk '{print $1}'; }
# 8 GB in all with a 2.5 GB floor (over the 2 GiB hard minimum); OVER KiB
# under the floor, so one 400 KB seat brings it back.
shared_run() {
  local job="$1" over="$2"
  rm -rf "$work/workspace"
  mkdir -p "$work/workspace/target"
  : > "$work/github-env"
  env -i PATH="$PATH" HOME="$work" GITHUB_WORKSPACE="$work/workspace" GITHUB_ENV="$work/github-env" \
    CODEWIRE_CI_WARM_SEATS="$seats" WARM_CACHE_SEATS_ANY_FS=1 WARM_CACHE_MIN_FREE_KIB=2500000 \
    WARM_CACHE_DF="$work/fake/df" FAKE_DF_ROOT="$seats" FAKE_DF_SIZE_KIB=8000000 \
    FAKE_DF_OTHER_KIB="$(( 8000000 - 2500000 - $(seats_kib) + over ))" \
    GITHUB_JOB="$job" GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main "$SELECT"
}
out="$(shared_run standard 300)" || fail "the shared floor failed a job: $out"
grep -qF 'removed the idle seat database-2' <<<"$out" || fail "a duplicate seat did not go first: $out"
[[ ! -e "$seats/database-2" && -d "$seats/database-1" && -d "$seats/services-runtime-1" ]] ||
  fail "the shared floor removed more than one seat or the wrong one: $out; $(ls "$seats")"
grep -qF 'removing host-debug' <<<"$out" && fail "the job's own profile went before an idle seat: $out"
# Further under the floor: the least recently taken idle seat goes next; the
# held seat, though older, stays.
out="$(shared_run standard 300)" || fail "the shared floor failed a job: $out"
grep -qF 'removed the idle seat services-runtime-1' <<<"$out" || fail "the least recently taken seat did not go: $out"
[[ -d "$seats/rust-packages-1" ]] || fail 'the shared floor removed a held seat'
exec 8>&-
kill_holders
# A seat's targets stay under a quarter of the shared filesystem: a 4000 KiB
# filesystem (the fake df reports plenty free) caps a seat at 1000 KiB.
rm -rf "$seats"
mkdir -p "$seats/rust-packages-1/v1/ci-cache/host-debug" "$seats/rust-packages-1/v1/ci-cache/host-ci"
head -c 700000 /dev/zero > "$seats/rust-packages-1/v1/ci-cache/host-debug/blob"
head -c 700000 /dev/zero > "$seats/rust-packages-1/v1/ci-cache/host-ci/blob"
touch -d '1 hour ago' "$seats/rust-packages-1/v1/ci-cache/host-debug/.last-used"
touch "$seats/rust-packages-1/v1/ci-cache/host-ci/.last-used"
week_key="$(date -u +%G-W%V)/0"
echo "$week_key" > "$seats/rust-packages-1/v1/.key"
out="$(env -i PATH="$PATH" HOME="$work" GITHUB_WORKSPACE="$work/workspace" GITHUB_ENV="$work/github-env" \
  CODEWIRE_CI_WARM_SEATS="$seats" WARM_CACHE_SEATS_ANY_FS=1 \
  WARM_CACHE_DF="$work/fake/df" FAKE_DF_ROOT="$seats" FAKE_DF_SIZE_KIB=4000 FAKE_DF_OTHER_KIB=-3000000 \
  GITHUB_JOB=rust-packages GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main "$SELECT")" ||
  fail "the seat cap failed a job: $out"
kill_holders
grep -qF 'over the target cap: removing host-debug' <<<"$out" || fail "a seat over a quarter of the filesystem kept its targets: $out"
[[ -d "$seats/rust-packages-1/v1/ci-cache/host-ci" ]] || fail 'the seat cap removed more than it needed'
# Without the seats variable (every other runner) nothing changes.
grep -q 'CODEWIRE_CI_WARM_SEATS' "$FINISH" && fail 'the finish step should read the seat from WARM_CACHE_ROOT only'

printf '[test-warm-rust-cache] main and pull requests only, weekly and epoch wipes, LRU, Cargo home and Go caps, free-space floor, warm-VM seats, shared floor, cold fallback: OK\n'

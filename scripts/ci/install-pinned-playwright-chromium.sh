#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

readonly chromium_version='145.0.7632.6'
readonly chromium_sha256='b5e3195041af345a668d110f5daf5581961fa3608626ea588c97dd0fe81c4e38'
readonly chromium_url="https://storage.googleapis.com/chrome-for-testing-public/${chromium_version}/linux64/chrome-linux64.zip"

attempts="${CODEWIRE_CHROMIUM_DOWNLOAD_ATTEMPTS:-5}"
delay="${CODEWIRE_CHROMIUM_RETRY_DELAY_SECONDS:-5}"
[[ "$attempts" =~ ^[1-9][0-9]?$ ]] || {
  echo 'install-pinned-playwright-chromium: CODEWIRE_CHROMIUM_DOWNLOAD_ATTEMPTS must be 1-99' >&2
  exit 2
}
[[ "$delay" =~ ^[0-9]{1,3}$ ]] || {
  echo 'install-pinned-playwright-chromium: CODEWIRE_CHROMIUM_RETRY_DELAY_SECONDS must be 0-999' >&2
  exit 2
}

mkdir -p "$ROOT/.tmp"
install_dir="$(mktemp -d "$ROOT/.tmp/playwright-chromium.XXXXXX")"
archive="${CODEWIRE_CHROMIUM_ARCHIVE:-$install_dir/chrome-linux64.zip}"
partial=""
succeeded=0

cleanup() {
  if [[ -n "$partial" ]]; then
    rm -f -- "$partial"
  fi
  if [[ "$succeeded" != 1 && -n "${install_dir:-}" ]]; then
    rm -rf -- "$install_dir"
  fi
}
trap cleanup EXIT

log_storage_diagnostics() {
  local label="$1"
  local partial_bytes=0
  if [[ -n "$partial" && -f "$partial" ]]; then
    partial_bytes="$(wc -c <"$partial" 2>/dev/null | tr -d '[:space:]' || printf '0')"
  fi
  printf '[chromium-download] diagnostics context=%s dest=%s partial_bytes=%s\n' \
    "$label" "$install_dir" "$partial_bytes" >&2
  df -Pk "$install_dir" /tmp 2>/dev/null | sed 's/^/[chromium-download] df-k: /' >&2 || true
  df -Pi "$install_dir" /tmp 2>/dev/null | sed 's/^/[chromium-download] df-i: /' >&2 || true
}

if [[ -z "${CODEWIRE_CHROMIUM_ARCHIVE:-}" ]]; then
  partial="$archive.partial"
  attempt=1
  while :; do
    rm -f -- "$partial"
    status=0
    http_code="$(curl --fail --silent --show-error --location \
      --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --connect-timeout 20 --speed-limit 1024 --speed-time 30 --max-time 900 \
      --write-out '%{http_code}' --output "$partial" "$chromium_url")" || status=$?
    [[ "$status" -ne 0 ]] || break
    case "$status" in
      5|6|7|16|18|28|35|52|55|56|92)
        reason="curl exit $status"
        ;;
      23)
        reason="curl exit 23 (write error)"
        log_storage_diagnostics "attempt-$attempt-write-error"
        ;;
      22)
        case "$http_code" in
          408|429|5[0-9][0-9]) reason="HTTP $http_code" ;;
          *)
            printf '[chromium-download] non-retryable HTTP %s for %s\n' \
              "$http_code" "$chromium_url" >&2
            exit "$status"
            ;;
        esac
        ;;
      *)
        log_storage_diagnostics "attempt-$attempt-curl-$status"
        printf '[chromium-download] non-retryable curl exit %d for %s\n' \
          "$status" "$chromium_url" >&2
        exit "$status"
        ;;
    esac
    rm -f -- "$partial"
    if [[ "$attempt" -ge "$attempts" ]]; then
      log_storage_diagnostics "exhausted"
      printf '[chromium-download] class=download-exhausted url=%s reason="%s" attempts=%d\n' \
        "$chromium_url" "$reason" "$attempts" >&2
      exit "$status"
    fi
    wait_seconds=$((delay * attempt))
    attempt=$((attempt + 1))
    printf '[chromium-download] transient failure url=%s reason="%s"; retrying in %ds (attempt %d/%d)\n' \
      "$chromium_url" "$reason" "$wait_seconds" "$attempt" "$attempts" >&2
    if [[ "$wait_seconds" -gt 0 ]]; then
      sleep "$wait_seconds"
    fi
  done

  if ! printf '%s  %s\n' "$chromium_sha256" "$partial" | sha256sum --check --status; then
    actual_sha256="$(sha256sum "$partial" 2>/dev/null | cut -c1-64 || printf 'unreadable')"
    printf '[chromium-download] SHA-256 mismatch for %s (expected %s, got %s)\n' \
      "$chromium_url" "$chromium_sha256" "$actual_sha256" >&2
    exit 1
  fi
  mv -f -- "$partial" "$archive"
  partial=""
else
  printf '%s  %s\n' "$chromium_sha256" "$archive" | sha256sum --check --status
fi

if ! unzip -q "$archive" -d "$install_dir"; then
  log_storage_diagnostics "unzip-failed"
  exit 1
fi

chromium="$install_dir/chrome-linux64/chrome"
if [[ ! -x "$chromium" ]]; then
  echo "verified Chromium archive did not contain the expected executable" >&2
  exit 1
fi

missing_libraries="$(ldd "$chromium" | awk '/not found/ {print $1}' | LC_ALL=C sort -u)"
if [[ -n "$missing_libraries" ]]; then
  printf 'pinned Chromium cannot run with the immutable CI image; missing libraries:\n%s\n' \
    "$missing_libraries" >&2
  exit 1
fi

succeeded=1
printf '%s\n' "$chromium"

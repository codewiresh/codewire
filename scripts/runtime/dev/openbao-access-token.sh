#!/usr/bin/env bash
# Shared OpenBao read helpers for workstation scripts:
#
# 1. Narrow workstation reader roles (`openbao_access_*`), minted via the
#    workstation access client (`CODEWIRE_ACCESS_CLIENT` when set as an
#    absolute path, else `access` on PATH, else `$CODEWIRE_INFRA_DIR/scripts/access`).
#    Each caller names its narrow role (never `human`); the short-lived token
#    lives only in a private 0600 file, reaches the fixed KV read through that
#    process's environment, never argv or output, and is revoked and shredded
#    afterwards.
#
# 2. The owner's 15-minute browser-only `human-operator` session
#    (`openbao_operator_*`), read from `$XDG_RUNTIME_DIR/openbao-operator/session`
#    (established via `scripts/secrets/openbao-human-login --operator` in infra).
#    Refuses ambient `BAO_TOKEN` / `VAULT_TOKEN`, never falls back to the
#    everyday `human` session, passes the token only via `BAO_TOKEN` to the
#    single `bao kv get` process with an isolated empty HOME, and does not
#    revoke the shared operator session token.
#
# Source this file; it defines functions only.

# openbao_access_client_usable PATH: an absolute path to an executable file.
openbao_access_client_usable() {
  [[ "$1" == /* && -f "$1" && -x "$1" ]]
}

# openbao_access_admit: refuse to start without a usable access client and the
# fixed revocation transport. Sets CODEWIRE_ACCESS_CLIENT to the client found.
openbao_access_admit() {
  unset BAO_TOKEN VAULT_TOKEN
  local found=''
  if [[ -n "${CODEWIRE_ACCESS_CLIENT:-}" ]]; then
    # Named explicitly: use exactly that, or stop; never fall back from it.
    openbao_access_client_usable "$CODEWIRE_ACCESS_CLIENT" || {
      printf '%s\n' 'openbao-access: CODEWIRE_ACCESS_CLIENT is not the absolute path of an executable access client' >&2
      return 1
    }
    found="$CODEWIRE_ACCESS_CLIENT"
  elif found="$(command -v access 2>/dev/null)" && openbao_access_client_usable "$found"; then
    :
  elif [[ -n "${CODEWIRE_INFRA_DIR:-}" ]] &&
       openbao_access_client_usable "$CODEWIRE_INFRA_DIR/scripts/access"; then
    found="$CODEWIRE_INFRA_DIR/scripts/access"
  else
    printf '%s\n' 'openbao-access: no access client found; set CODEWIRE_ACCESS_CLIENT to its absolute path, or CODEWIRE_INFRA_DIR to the infrastructure checkout that holds scripts/access, or put access on PATH' >&2
    return 1
  fi
  CODEWIRE_ACCESS_CLIENT="$found"
  local command
  for command in curl shred timeout; do
    command -v "$command" >/dev/null 2>&1 || {
      printf 'openbao-access: missing required command: %s\n' "$command" >&2
      return 1
    }
  done
}

# openbao_access_token_file PATH: exactly one line of opaque token bytes,
# mode 0600, owned by this user, with one link.
openbao_access_token_file() {
  local path="$1" size
  [[ -f "$path" && ! -L "$path" &&
     "$(stat -c '%a:%u:%h' "$path")" == "600:$(id -u):1" ]] || return 1
  size="$(stat -c '%s' "$path")" || return 1
  (( size >= 2 && size <= 2049 )) || return 1
  (( $(wc -l <"$path") == 1 )) || return 1
  LC_ALL=C grep -aE '^[A-Za-z0-9._~-]+$' "$path" | cmp -s - "$path"
}

# openbao_access_acquire DIR ROLE: write a short-lived workstation token for
# ROLE to DIR/bao-token. DIR is a private 0700 directory; DIR/bao-home becomes
# the bao CLI's HOME, so no saved session or token helper is read. ROLE must be
# a narrow workstation reader role (never `human`).
openbao_access_acquire() {
  local directory="$1" role="${2:-}" size
  [[ -n "$role" && "$role" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ && "$role" != human ]] || {
    printf '%s\n' 'openbao-access: a narrow workstation OpenBao role is required' >&2
    return 1
  }
  [[ -d "$directory" && ! -L "$directory" &&
     "$(stat -c '%a:%u' "$directory")" == "700:$(id -u)" ]] || return 1
  [[ ! -e "$directory/bao-token" && ! -L "$directory/bao-token" ]] || return 1
  if [[ -e "$directory/bao-home" || -L "$directory/bao-home" ]]; then
    [[ -d "$directory/bao-home" && ! -L "$directory/bao-home" &&
       "$(stat -c '%a:%u' "$directory/bao-home")" == "700:$(id -u)" ]] || return 1
  else
    mkdir -m 0700 "$directory/bao-home" || return 1
  fi
  if ! (umask 077; timeout --foreground --signal=TERM --kill-after=5s 60s \
      "$CODEWIRE_ACCESS_CLIENT" bao "$role" \
      3>"$directory/bao-token" >"$directory/access.out" 2>"$directory/access.err"); then
    # Only a closed access session needs the owner; anything else is a fault.
    if grep -Eq 'login-required|explicit login required' "$directory/access.err"; then
      printf '%s\n' 'openbao-access: the access client session is closed; run its login once' >&2
    else
      printf '%s\n' 'openbao-access: the access client did not issue a token; no login attempted' >&2
    fi
    return 1
  fi
  [[ ! -s "$directory/access.out" && ! -s "$directory/access.err" ]] || {
    printf '%s\n' 'openbao-access: the access client wrote unexpected output' >&2
    return 1
  }
  # The client writes the token without a final newline; add exactly one.
  if (( $(wc -l <"$directory/bao-token") == 0 )); then
    size="$(stat -c '%s' "$directory/bao-token")" || return 1
    (( size >= 1 && size <= 2048 )) || return 1
    printf '\n' >>"$directory/bao-token" || return 1
  fi
  openbao_access_token_file "$directory/bao-token" || {
    printf '%s\n' 'openbao-access: the access client issued a malformed token' >&2
    return 1
  }
}

# openbao_access_kv_get DIR ADDR PATH OUTPUT ERROR: the one fixed KV read, as
# JSON, with the acquired token and no ambient proxy, session or helper.
openbao_access_kv_get() {
  local directory="$1" address="$2" path="$3" output="$4" error="$5"
  HTTP_PROXY='' HTTPS_PROXY='' ALL_PROXY='' http_proxy='' https_proxy='' all_proxy='' \
    HOME="$directory/bao-home" BAO_ADDR="$address" \
    BAO_TOKEN="$(<"$directory/bao-token")" \
    bao kv get -format=json "$path" >"$output" 2>"$error"
}

# openbao_access_revoke DIR ADDR: revoke the token and shred it. Succeeds only
# on an HTTP 2xx from revoke-self; the token is always shredded either way.
openbao_access_revoke() {
  local directory="$1" address="$2" code=0
  openbao_access_token_file "$directory/bao-token" || return 1
  (umask 077; sed 's/^/X-Vault-Token: /' "$directory/bao-token" >"$directory/revoke.header") ||
    return 1
  # The token is only in the private header file, never argv or environment.
  HTTP_PROXY='' HTTPS_PROXY='' ALL_PROXY='' http_proxy='' https_proxy='' all_proxy='' \
    HOME="$directory/bao-home" curl --disable --silent --show-error --proto '=https' \
      --noproxy '*' --retry 0 --max-redirs 0 --connect-timeout 10 --max-time 30 \
      --request POST --header "@$directory/revoke.header" \
      --output /dev/null --write-out '%{http_code}' \
      --url "$address/v1/auth/token/revoke-self" \
      >"$directory/revoke.status" 2>"$directory/revoke.err" || code=$?
  shred -u "$directory/bao-token" "$directory/revoke.header" || return 1
  if [[ "$code" != 0 ]] || ! LC_ALL=C grep -Eqx '2[0-9]{2}' "$directory/revoke.status"; then
    printf '%s\n' 'openbao-access: OpenBao did not confirm the token was revoked' >&2
    return 1
  fi
}

# openbao_access_cleanup DIR ADDR: on an early exit, revoke a token still held.
openbao_access_cleanup() {
  local directory="$1" address="$2"
  [[ -s "$directory/bao-token" ]] || return 0
  openbao_access_revoke "$directory" "$address"
}

# openbao_operator_private_dir DIR: owned non-symlink absolute directory with
# no group or other permission bits (an inherited setgid bit grants nobody
# access).
openbao_operator_private_dir() {
  local dir="$1" mode
  [[ "$dir" == /* && -d "$dir" && ! -L "$dir" && -O "$dir" ]] || return 1
  mode="$(stat -c '%a' "$dir")" || return 1
  (( (8#$mode & 8#077) == 0 ))
}

# openbao_operator_session_token_file PATH: regular non-symlink owned file
# mode 0600 (1 link) in a private owned non-symlink directory, containing one
# opaque token matching ^[A-Za-z0-9._~-]{20,512}$ (with 0 or 1 trailing LF).
# Returns 0 when valid, 2 when the file shape/token is malformed, 1 otherwise.
openbao_operator_session_token_file() {
  local path="$1" dir size lines
  [[ "$path" == /* ]] || return 1
  dir="$(dirname "$path")"
  openbao_operator_private_dir "$dir" || return 1
  [[ -f "$path" && ! -L "$path" && -O "$path" &&
     "$(stat -c '%a:%u:%h' "$path")" == "600:$(id -u):1" ]] || return 1
  size="$(stat -c '%s' "$path")" || return 2
  (( size >= 20 && size <= 513 )) || return 2
  lines="$(wc -l <"$path")" || return 2
  if (( lines == 1 )); then
    LC_ALL=C grep -aE '^[A-Za-z0-9._~-]{20,512}$' "$path" | cmp -s - "$path" || return 2
  elif (( lines == 0 )); then
    (( size <= 512 )) || return 2
    LC_ALL=C grep -aE '^[A-Za-z0-9._~-]{20,512}$' "$path" | cmp -s - <(cat "$path"; printf '\n') || return 2
  else
    return 2
  fi
}

# openbao_operator_admit [EXPECTED_ADDR]: refuse ambient BAO_* / VAULT_*, TLS
# trust and proxy overrides, verify Linux tmpfs/ramfs on XDG_RUNTIME_DIR, and
# validate the owner's 15-minute human-operator session at
# $XDG_RUNTIME_DIR/openbao-operator/session. Sets OPENBAO_OPERATOR_SESSION_FILE.
openbao_operator_admit() {
  local expected_addr="${1:-}" name
  if [[ -n "${BAO_TOKEN:-}" || -n "${VAULT_TOKEN:-}" ]]; then
    printf '%s\n' 'openbao-operator: ambient BAO_TOKEN or VAULT_TOKEN is refused; unset it and use scripts/secrets/openbao-human-login --operator' >&2
    return 1
  fi
  for name in ${!BAO_@} ${!VAULT_@}; do
    if [[ "$name" == BAO_ADDR ]]; then
      if [[ -n "$expected_addr" ]]; then
        [[ "${!name}" == "$expected_addr" ]] && continue
      elif [[ "${!name}" == https://* ]]; then
        continue
      fi
    fi
    printf '%s\n' 'openbao-operator: authority override forbidden' >&2
    return 1
  done
  for name in SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE; do
    ! declare -p "$name" >/dev/null 2>&1 || {
      printf '%s\n' 'openbao-operator: trust override forbidden' >&2
      return 1
    }
  done
  for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do
    [[ -z "${!name:-}" ]] || {
      printf '%s\n' 'openbao-operator: proxy override forbidden' >&2
      return 1
    }
  done
  local command
  for command in bao cat cmp dirname grep id stat uname wc; do
    command -v "$command" >/dev/null 2>&1 || {
      printf 'openbao-operator: missing required command: %s\n' "$command" >&2
      return 1
    }
  done
  if ! openbao_operator_private_dir "${XDG_RUNTIME_DIR:-}"; then
    printf '%s\n' 'openbao-operator: no valid operator session; run scripts/secrets/openbao-human-login --operator' >&2
    return 1
  fi
  if [[ "$(uname -s)" == Linux ]]; then
    local filesystem
    filesystem="$(stat -f -c '%T' "$XDG_RUNTIME_DIR" 2>/dev/null || true)"
    if [[ "$filesystem" != tmpfs && "$filesystem" != ramfs ]]; then
      printf '%s\n' 'openbao-operator: XDG_RUNTIME_DIR must reside on tmpfs or ramfs' >&2
      return 1
    fi
  fi
  local session="$XDG_RUNTIME_DIR/openbao-operator/session" rc=0
  openbao_operator_session_token_file "$session" || rc=$?
  if [[ "$rc" == 2 ]]; then
    printf '%s\n' 'openbao-operator: operator session file is malformed; run scripts/secrets/openbao-human-login --operator' >&2
    return 1
  elif [[ "$rc" != 0 ]]; then
    printf '%s\n' 'openbao-operator: no valid operator session; run scripts/secrets/openbao-human-login --operator' >&2
    return 1
  fi
  OPENBAO_OPERATOR_SESSION_FILE="$session"
}

# openbao_operator_kv_get DIR ADDR PATH OUTPUT ERROR: one fixed KV JSON read
# using the validated human-operator session and an isolated empty HOME under
# DIR so no saved everyday human session or token helper is read. Does not
# revoke the shared operator session token.
openbao_operator_kv_get() {
  local directory="$1" address="$2" path="$3" output="$4" error="$5"
  openbao_operator_admit "$address" || return 1
  [[ -d "$directory" && ! -L "$directory" &&
     "$(stat -c '%a:%u' "$directory")" == "700:$(id -u)" ]] || return 1
  if [[ -e "$directory/bao-home" || -L "$directory/bao-home" ]]; then
    [[ -d "$directory/bao-home" && ! -L "$directory/bao-home" &&
       "$(stat -c '%a:%u' "$directory/bao-home")" == "700:$(id -u)" ]] || return 1
  else
    mkdir -m 0700 "$directory/bao-home" || return 1
  fi
  HTTP_PROXY='' HTTPS_PROXY='' ALL_PROXY='' http_proxy='' https_proxy='' all_proxy='' \
    HOME="$directory/bao-home" BAO_ADDR="$address" \
    BAO_TOKEN="$(<"$OPENBAO_OPERATOR_SESSION_FILE")" \
    bao kv get -format=json "$path" >"$output" 2>"$error"
}

# openbao_operator_kv_get_field ADDR PATH FIELD: one fixed KV field read using
# the validated human-operator session and an isolated empty HOME so no saved
# everyday human session or token helper is read. Writes only the field value
# to stdout; never prints or revokes the operator session token.
openbao_operator_kv_get_field() {
  local address="$1" path="$2" field="$3" work err rc=0
  openbao_operator_admit "$address" || return 1
  work="$(mktemp -d "$XDG_RUNTIME_DIR/openbao-operator-home.XXXXXX")" || return 1
  chmod 0700 "$work" || { rmdir "$work" 2>/dev/null || true; return 1; }
  mkdir -m 0700 "$work/bao-home" || { rmdir "$work" 2>/dev/null || true; return 1; }
  err="$work/bao.stderr"
  (umask 077; : >"$err")
  chmod 0600 "$err"
  HTTP_PROXY='' HTTPS_PROXY='' ALL_PROXY='' http_proxy='' https_proxy='' all_proxy='' \
    HOME="$work/bao-home" BAO_ADDR="$address" \
    BAO_TOKEN="$(<"$OPENBAO_OPERATOR_SESSION_FILE")" \
    bao kv get "-field=$field" "$path" 2>"$err" || rc=$?
  if [[ "$rc" != 0 ]]; then
    if grep -Eqi 'permission denied|status code: 403|code 403' "$err"; then
      printf 'openbao-operator: permission denied reading %s; run scripts/secrets/openbao-human-login --operator\n' \
        "$path" >&2
    else
      printf 'openbao-operator: failed to read %s; if expired, run scripts/secrets/openbao-human-login --operator\n' \
        "$path" >&2
    fi
  fi
  rm -f -- "$err" 2>/dev/null || true
  rmdir "$work/bao-home" "$work" 2>/dev/null || true
  return "$rc"
}

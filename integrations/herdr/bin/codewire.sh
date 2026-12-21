#!/bin/sh
# herdr runs this for every Codewire action and pane (see herdr-plugin.toml):
#   codewire.sh open ENTRYPOINT [KEY=VALUE]...  opens that plugin pane
#   codewire.sh pane ENTRYPOINT                 is the program the pane runs
# A pane for one environment gets CW_ENV, CW_PLACEMENT (local, cloud or host),
# and optionally CW_SESSION_ID or CW_AGENT; without CW_ENV it uses the
# environment `cw use` selected. Zero jq dependency; OSC 7501/7577 and
# `herdr pane report-metadata` / `report-agent` run natively inside `cw`.
set -eu

herdr="${HERDR_BIN_PATH:-herdr}"
plugin="${HERDR_PLUGIN_ID:-codewire}"

die() { printf 'codewire: %s\n' "$*" >&2; exit 1; }

# herdr's server may not have the login shell's PATH.
cw="$(command -v cw 2>/dev/null || true)"
for candidate in "$HOME/.local/bin/cw" /usr/local/bin/cw /opt/homebrew/bin/cw; do
  [ -z "$cw" ] && [ -x "$candidate" ] && cw="$candidate"
done

need_cw() {
  [ -n "$cw" ] || die "cw is not installed; see https://codewire.sh/docs/install/"
}

# Leaves a failed command's output on screen until Enter.
finish() { # status
  if [ "$1" -ne 0 ]; then
    printf '\n[exited with status %d; press Enter to close]' "$1"
    IFS= read -r _ || true
  fi
  exit "$1"
}

pause_close() {
  printf '\n[press Enter to close]'
  IFS= read -r _ || true
}

placement_flag() { # [placement]
  value="${1:-${CW_PLACEMENT:-}}"
  case "$value" in
    local | cloud) printf -- '--%s' "$value" ;;
    "" | host) ;;
    *) die "unknown placement: $value" ;;
  esac
}

validate_agent() { # agent
  case "$1" in
    claude | codex | agy) ;;
    *) die "unknown agent: $1" ;;
  esac
}

open_pane() { # entrypoint [KEY=VALUE]...
  entrypoint="$1"
  shift
  for pair in "$@"; do
    set -- "$@" --env "$pair"
    shift
  done
  if [ "$entrypoint" = action ] && [ -n "${HERDR_PANE_ID:-}" ]; then
    set -- "$@" --env "CW_SOURCE_PANE=$HERDR_PANE_ID"
  fi
  set -- plugin pane open --plugin "$plugin" --entrypoint "$entrypoint" --focus "$@"
  case "$entrypoint" in
    environments) ;;
    doctor | action)
      [ -z "${HERDR_PANE_ID:-}" ] || set -- "$@" --target-pane "$HERDR_PANE_ID" --direction right
      ;;
    *)
      [ -z "${HERDR_WORKSPACE_ID:-}" ] || set -- "$@" --workspace "$HERDR_WORKSPACE_ID"
      ;;
  esac
  status=0
  "$herdr" "$@" >/dev/null || status=$?
  finish "$status"
}

# Queries `herdr pane list` best-effort to find an already-attached pane for
# (env, session_id or session_name) so selecting it focuses the existing tab.
find_attached_pane() { # env session_id session_name
  panes="$("$herdr" pane list 2>/dev/null || true)"
  [ -n "$panes" ] || return 0
  printf '%s\n' "$panes" | awk -v env="$1" -v sid="$2" -v sname="$3" '
    function has_token(line, key, val) {
      if (val == "") return 0
      return index(line, key "=" val) > 0 || index(line, "\"" key "\":\"" val "\"") > 0
    }
    {
      if (!has_token($0, "cw_env", env)) next
      if ((sid != "" && index($0, sid) > 0) || has_token($0, "cw_session", sname)) {
        if ($1 ~ /^[A-Za-z0-9_.:-]+$/) {
          print $1
          exit 0
        }
      }
    }
  '
}

# Reads a reported `codewire` metadata token (cw_env, cw_placement, cw_session)
# for the given pane ID from `herdr pane list`.
pane_metadata_token() { # pane_id key
  [ -n "$1" ] || return 0
  panes="$("$herdr" pane list 2>/dev/null || true)"
  [ -n "$panes" ] || return 0
  printf '%s\n' "$panes" | awk -v pid="$1" -v key="$2" '
    $1 == pid {
      if (match($0, key "=[^ \t]+")) {
        raw = substr($0, RSTART + length(key) + 1, RLENGTH - length(key) - 1)
        print raw
        exit 0
      }
      pat = "\"" key "\":\"[^\"]+\""
      if (match($0, pat)) {
        raw = substr($0, RSTART + length(key) + 4, RLENGTH - length(key) - 5)
        print raw
        exit 0
      }
    }
  '
}

# Opens cw's interactive fuzzy VM, Sessions & Attention picker, focuses an
# existing Herdr tab if already attached, or opens a pure screen-mode attach tab.
choose_environment() {
  status=0
  picked="$("$cw" ui --picker --emit-target)" || status=$?
  if [ "$status" -ne 0 ]; then
    finish "$status"
  fi
  tab="$(printf '\t')"
  chosen="$(printf '%s\n' "$picked" | awk -F "$tab" '$1 == "attach" { line = $0 } END { print line }')"
  [ -n "$chosen" ] || exit 0
  IFS="$tab" read -r kind placement name session_id session_name <<EOF
$chosen
EOF
  [ "$kind" = attach ] || die "unexpected picker output: $chosen"
  [ -n "$name" ] || die "picker returned no environment name"

  existing="$(find_attached_pane "$name" "$session_id" "$session_name")"
  if [ -n "$existing" ]; then
    "$herdr" pane focus "$existing" >/dev/null || finish $?
    exit 0
  fi

  if [ -n "$session_id" ]; then
    open_pane attach "CW_ENV=$name" "CW_PLACEMENT=$placement" "CW_SESSION_ID=$session_id"
  else
    open_pane attach "CW_ENV=$name" "CW_PLACEMENT=$placement"
  fi
}

run_action() {
  action="${CW_ACTION:-}"
  [ -n "$action" ] || die "missing CW_ACTION"
  source_pane="${CW_SOURCE_PANE:-${HERDR_PANE_ID:-}}"

  env_name="${CW_ENV:-}"
  placement="${CW_PLACEMENT:-}"
  session_ref="${CW_SESSION:-${CW_SESSION_ID:-}}"

  if [ -z "$env_name" ] && [ -n "$source_pane" ]; then
    env_name="$(pane_metadata_token "$source_pane" cw_env)"
  fi
  if [ -z "$placement" ] && [ -n "$source_pane" ]; then
    placement="$(pane_metadata_token "$source_pane" cw_placement)"
  fi
  if [ -z "$session_ref" ] && [ -n "$source_pane" ]; then
    session_ref="$(pane_metadata_token "$source_pane" cw_session)"
  fi

  flag="$(placement_flag "$placement")"
  status=0

  # shellcheck disable=SC2086 # $flag is empty or one word.
  case "$action" in
    msg)
      [ -n "$env_name" ] && [ -n "$session_ref" ] || die "focus a Codewire pane before sending a message"
      printf 'Message to %s/%s: ' "$env_name" "$session_ref"
      IFS= read -r line || exit 0
      [ -n "$line" ] || exit 0
      "$cw" $flag msg "$env_name" --session "$session_ref" "$line" || status=$?
      pause_close
      ;;
    steer)
      [ -n "$env_name" ] && [ -n "$session_ref" ] || die "focus a Codewire pane before steering an agent"
      printf 'Steer %s/%s: ' "$env_name" "$session_ref"
      IFS= read -r line || exit 0
      [ -n "$line" ] || exit 0
      "$cw" $flag steer "$env_name" --session "$session_ref" "$line" || status=$?
      pause_close
      ;;
    interrupt)
      [ -n "$env_name" ] && [ -n "$session_ref" ] || die "focus a Codewire pane before interrupting an agent"
      "$cw" $flag interrupt "$env_name" --session "$session_ref" || status=$?
      pause_close
      ;;
    ports)
      "$cw" $flag ports ${env_name:+"$env_name"} || status=$?
      pause_close
      ;;
    vscode)
      "$cw" $flag vscode ${env_name:+"$env_name"} || status=$?
      ;;
    snapshot)
      [ -n "$env_name" ] || die "focus a Codewire pane before creating a snapshot"
      printf 'Snapshot name for %s (Enter for automatic): ' "$env_name"
      IFS= read -r snap_name || exit 0
      "$cw" $flag snapshot create "$env_name" ${snap_name:+"$snap_name"} || status=$?
      pause_close
      ;;
    *) die "unknown action: $action" ;;
  esac
  finish "$status"
}

run_pane() { # entrypoint
  need_cw
  flag="$(placement_flag)"
  status=0
  # shellcheck disable=SC2086 # $flag is empty or one word.
  case "$1" in
    environments) choose_environment ;;
    attach)
      [ -n "${CW_ENV:-}" ] || die "attach pane requires CW_ENV"
      "$cw" $flag attach "$CW_ENV" ${CW_SESSION_ID:+--session "$CW_SESSION_ID"} --view screen || status=$?
      ;;
    shell) "$cw" $flag shell ${CW_ENV:+"$CW_ENV"} || status=$? ;;
    agent)
      agent="${CW_AGENT:-claude}"
      validate_agent "$agent"
      "$cw" $flag run "$agent" ${CW_ENV:+--in "$CW_ENV"} || status=$?
      ;;
    action) run_action ;;
    new)
      "$cw" create || finish $?
      open_pane environments
      ;;
    doctor)
      "$cw" doctor || status=$?
      pause_close
      ;;
    *) die "unknown pane: $1" ;;
  esac
  finish "$status"
}

case "${1:-}" in
  open)
    [ $# -ge 2 ] || die "usage: codewire.sh open ENTRYPOINT [KEY=VALUE]..."
    shift
    open_pane "$@"
    ;;
  pane)
    [ $# -eq 2 ] || die "usage: codewire.sh pane ENTRYPOINT"
    run_pane "$2"
    ;;
  *) die "usage: codewire.sh open|pane ENTRYPOINT" ;;
esac

#!/usr/bin/env bash
# Dev billing round trip (#3263 item 3): a real Stripe test-mode charge, and
# Stripe's own webhook delivery of it, observed through the product.
#
# As the billing-rehearsal identity, whose organization is on the Regular
# rate card and holds a saved Stripe test card, it signs in with a browser
# session (AddCredit is NeverKey per #5688), adds EUR 5 of credit once, waits
# for Stripe's `invoice.paid` webhook delivery, and signs out before exit.
# Billing charges the saved card through Stripe and credits the balance at
# once. The proof that Stripe then reached billing is the `invoice_paid`
# billing event for that charge: only billing's handler of Stripe's
# `invoice.paid` delivery writes it.
#
# Usage, from a codewire checkout:
#   scripts/runtime/dev/smoke-dev-billing-roundtrip.sh
#
# On a workstation, the script reads apps/codewire/dev/ci-billing-rehearsal
# once with a short-lived OpenBao token from the workstation access client,
# revokes that token before touching Dev, signs in to Dev, shreds the document
# straight after sign-in, runs the round trip with the session cookie, and
# signs out and shreds its private tmpfs directory on every exit.
#
# In CI (codewire/deploy), pass --document-stdin and pipe the bounded KV v2
# document on stdin; no bao or access client is used.
#
# Inputs: CODEWIRE_SERVER_URL (default https://codewire-dev.sh),
# XDG_RUNTIME_DIR (owner-0700 tmpfs directory), and
# BILLING_ROUNDTRIP_WAIT_SECONDS (default 180). It prints figures and IDs
# only. Nothing real is charged: Dev's Stripe account is in test mode, and
# the script refuses any server but Dev's.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly DEV_SERVER_URL="https://codewire-dev.sh"
readonly OPENBAO_ADDR="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"
readonly OPENBAO_PATH="apps/codewire/dev/ci-billing-rehearsal"
readonly REHEARSAL_EMAIL="codewire-dev-billing-rehearsal@codewire-dev.sh"
readonly AMOUNT_CENTS=500
readonly NANO_EUR_PER_CENT=10000000

WORK=""
COOKIE_JAR=""
DOCUMENT_STDIN=false
SIGNED_IN=false

usage() {
  cat <<'USAGE'
Usage:
  scripts/runtime/dev/smoke-dev-billing-roundtrip.sh [--document-stdin]

Dev only. Signs in as codewire-dev-billing-rehearsal@codewire-dev.sh using the
password in apps/codewire/dev/ci-billing-rehearsal, charges EUR 5 against the
saved Stripe test card via BillingService/AddCredit, waits for Stripe's
invoice.paid webhook delivery, and signs out on every exit.

With --document-stdin, reads at most 4 KiB of the OpenBao KV v2 document from
stdin instead of calling bao through the workstation access client.
USAGE
}

log() { printf '%s billing-roundtrip: %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() {
  printf 'billing-roundtrip: %s\n' "$*" >&2
  exit 1
}

secure_remove() {
  [[ "$#" -gt 0 ]] || return 0
  if command -v shred >/dev/null 2>&1; then
    shred -u -- "$@" 2>/dev/null && return 0
  fi
  rm -f -- "$@" 2>/dev/null
}

end_session() {
  local status=0 session
  [[ -n "$COOKIE_JAR" && -s "$COOKIE_JAR" ]] && grep -q 'codewire\.session_token' "$COOKIE_JAR" || return 0
  curl -sS --max-time 30 -o /dev/null -b "$COOKIE_JAR" -H "Origin: $server" \
    -X POST "$server/api/auth/sign-out" || {
      printf 'billing-roundtrip: signing the session out failed\n' >&2
      status=1
    }
  if session="$(curl -sS --max-time 30 -b "$COOKIE_JAR" "$server/api/auth/get-session")" &&
      [[ "$session" == null ]]; then
    :
  else
    printf 'billing-roundtrip: session is still active after sign-out\n' >&2
    status=1
  fi
  return "$status"
}

remove_work() {
  local status=0
  [[ -n "$WORK" && -d "$WORK" ]] || return 0
  while IFS= read -r -d '' file; do secure_remove "$file" || status=1; done \
    < <(find "$WORK" -type f -print0)
  rm -rf -- "$WORK" || status=1
  [[ ! -e "$WORK" ]] || status=1
  WORK=""
  return "$status"
}

finish() {
  local status="$1"
  trap - EXIT HUP INT TERM
  if [[ -n "$WORK" && -d "$WORK" ]]; then
    if [[ "$DOCUMENT_STDIN" == false && -d "$WORK/bao" ]]; then
      openbao_access_cleanup "$WORK/bao" "$OPENBAO_ADDR" 2>/dev/null || status=$((status ? status : 1))
    fi
    if [[ "$SIGNED_IN" == true || ( -n "$COOKIE_JAR" && -s "$COOKIE_JAR" ) ]]; then
      end_session || status=$((status ? status : 1))
    fi
  fi
  remove_work || {
    printf 'billing-roundtrip: private tmpfs cleanup failed\n' >&2
    status=$((status ? status : 1))
  }
  exit "$status"
}

case "$-" in *x*) die 'shell tracing is enabled; rerun without set -x' ;; esac
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --document-stdin)
      [[ "$DOCUMENT_STDIN" == false ]] || die '--document-stdin is given twice'
      DOCUMENT_STDIN=true
      shift ;;
    -h|--help)
      usage
      exit 0 ;;
    *)
      die "unknown argument: $1" ;;
  esac
done
readonly DOCUMENT_STDIN

server="${CODEWIRE_SERVER_URL:-$DEV_SERVER_URL}"
[[ "$server" == "$DEV_SERVER_URL" ]] || die "Dev only: CODEWIRE_SERVER_URL must be $DEV_SERVER_URL"
wait_seconds="${BILLING_ROUNDTRIP_WAIT_SECONDS:-180}"
[[ "$wait_seconds" =~ ^[0-9]+$ && "$wait_seconds" -ge 30 && "$wait_seconds" -le 900 ]] ||
  die 'BILLING_ROUNDTRIP_WAIT_SECONDS must be 30 to 900'

required=(curl find grep head id jq mktemp rm stat tr)
[[ "$DOCUMENT_STDIN" == true ]] || required+=(bao cmp dirname sed timeout wc)
for cmd in "${required[@]}"; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required"
done

[[ "${XDG_RUNTIME_DIR:-}" == /* && -d "$XDG_RUNTIME_DIR" && ! -L "$XDG_RUNTIME_DIR" &&
  "$(stat -c '%a:%u' "$XDG_RUNTIME_DIR")" == "700:$(id -u)" ]] ||
  die 'XDG_RUNTIME_DIR must be an owner-0700 runtime directory'
case "$(stat -f -c %T "$XDG_RUNTIME_DIR")" in
  tmpfs|ramfs) ;;
  *) die 'XDG_RUNTIME_DIR must be on tmpfs so credentials never reach disk' ;;
esac

if [[ "$DOCUMENT_STDIN" == false ]]; then
  # shellcheck source=scripts/runtime/dev/openbao-access-token.sh
  source "$ROOT/scripts/runtime/dev/openbao-access-token.sh"
  openbao_access_admit || die 'the workstation access client is not available'
  [[ "${BAO_ADDR:-$OPENBAO_ADDR}" == "$OPENBAO_ADDR" ]] ||
    die 'BAO_ADDR must be the canonical OpenBao Tailnet endpoint'
fi

ulimit -c 0 || die 'cannot disable core dumps'
umask 077
trap 'finish $?' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

WORK="$(mktemp -d "$XDG_RUNTIME_DIR/codewire-billing-roundtrip.XXXXXX")"
chmod 0700 "$WORK"
mkdir -m 0700 "$WORK/bao"
DOCUMENT="$WORK/document.json"
COOKIE_JAR="$WORK/cookies"
: >"$DOCUMENT"
: >"$COOKIE_JAR"
chmod 0600 "$DOCUMENT" "$COOKIE_JAR"

if [[ "$DOCUMENT_STDIN" == true ]]; then
  head -c 4096 >"$DOCUMENT"
else
  openbao_access_acquire "$WORK/bao" codewire-dev-test-identities-reader || die 'no OpenBao token from the access client'
  if ! openbao_access_kv_get "$WORK/bao" "$OPENBAO_ADDR" "$OPENBAO_PATH" "$DOCUMENT" \
      "$WORK/bao.err"; then
    if grep -Eqi 'permission denied|status code: 403|code 403' "$WORK/bao.err"; then
      die "the access client token lacks the exact Dev path $OPENBAO_PATH"
    fi
    die "failed to read $OPENBAO_PATH; output suppressed"
  fi
  openbao_access_revoke "$WORK/bao" "$OPENBAO_ADDR" ||
    die 'the OpenBao token was not confirmed revoked; nothing runs'
fi

[[ "$(stat -c '%a' "$DOCUMENT")" == 600 ]] || die 'the credential document is not 0600'
jq -e --arg email "$REHEARSAL_EMAIL" '
  (.data.metadata.version | type == "number" and . > 0) and
  (.data.data | type == "object" and
    (keys == ["password", "userEmail"] or keys == ["apiKey", "password", "userEmail"])) and
  (.data.data.password | type == "string" and test("^[A-Za-z0-9_-]{43}$")) and
  .data.data.userEmail == $email
' "$DOCUMENT" >/dev/null 2>&1 || {
  secure_remove "$DOCUMENT"
  die "$OPENBAO_PATH has an unexpected shape"
}

# Scrub inherited OpenBao and API-key environment before calling Dev.
for name in "${!BAO_@}"; do unset "$name"; done
unset VAULT_TOKEN VAULT_ADDR CODEWIRE_ACCESS_CLIENT CODEWIRE_OPENBAO_ADDR \
  CODEWIRE_API_KEY CODEWIRE_DEV_SMOKE_API_KEY EXPECTED_CODEWIRE_SMOKE_USER_EMAIL

# Sign in with the password piped from the 0600 document and shred it at once.
sign_in_status="$(jq -c '{email: .data.data.userEmail, password: .data.data.password}' "$DOCUMENT" |
  curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -c "$COOKIE_JAR" \
    -H 'Content-Type: application/json' --data @- \
    "$server/api/auth/sign-in")" || sign_in_status=unreachable
secure_remove "$DOCUMENT"
[[ ! -e "$DOCUMENT" ]] || die 'the credential document was not removed'
[[ "$sign_in_status" == 200 ]] || die "password sign-in answered HTTP $sign_in_status"
grep -q 'codewire\.session_token' "$COOKIE_JAR" || die 'password sign-in returned no session cookie'
SIGNED_IN=true

session="$(curl -sS --max-time 30 -b "$COOKIE_JAR" "$server/api/auth/get-session")" ||
  die 'cannot confirm signed-in session identity'
jq -e --arg email "$REHEARSAL_EMAIL" '.user.email == $email' <<<"$session" >/dev/null 2>&1 ||
  die 'signed-in session is not the billing-rehearsal identity'

# One Connect JSON call using the session cookie jar on tmpfs, never on argv.
call() {
  local method="$1" body="$2" response status
  response="$(curl -sS --max-time 30 -X POST -b "$COOKIE_JAR" \
    -H 'Content-Type: application/json' \
    --data "$body" -w '\n%{http_code}' "$server/$method")" || die "$method: request failed"
  status="${response##*$'\n'}"
  response="${response%$'\n'*}"
  [[ "$status" == 200 ]] || die "$method: HTTP $status $(jq -c '{code, message}' <<<"$response" 2>/dev/null || true)"
  printf '%s' "$response"
}

orgs="$(call codewire.v1.OrganizationService/ListOrganizations '{}')"
[[ "$(jq '.organizations | length' <<<"$orgs")" == 1 ]] ||
  die 'the identity must belong to exactly one organization'
org_id="$(jq -r '.organizations[0].organization.id' <<<"$orgs")"
billing_page="$server/$(jq -r '.organizations[0].organization.slug' <<<"$orgs")/billing/"
org_body="$(jq -nc --arg org "$org_id" '{orgId: $org}')"

overview="$(call codewire.console.v1.BillingService/GetBillingOverview "$org_body")"
[[ "$(jq -r '.unmetered // false' <<<"$overview")" == false ]] ||
  die 'the organization is on Unlimited, which is never charged'
[[ "$(jq -r '.hasPaymentMethod // false' <<<"$overview")" == true ]] ||
  die 'the organization has no saved card'
# Only Stripe's succeeding test card proves a payment. A declining test card
# left by an earlier walk (0341, 0002 and the like) must not read as a
# billing failure.
card="$(jq -c '.defaultCard | {brand, last4}' <<<"$overview")"
[[ "$card" == '{"brand":"visa","last4":"4242"}' ]] ||
  die "the saved default card is $card, not Stripe's succeeding test card visa 4242; add 4242 4242 4242 4242 on the organization's Billing page (Add payment method) and rerun"
before="$(jq -r '.creditBalanceNanoEur // "0"' <<<"$overview")"
seen="$(call codewire.console.v1.BillingService/ListBillingEvents "$org_body" |
  jq -c '[.events[]? | select(.eventType == "invoice_paid") | .id]')"
log "organization $org_id, balance before ${before} nano-EUR"

request_id="roundtrip-$(tr -d '-' </proc/sys/kernel/random/uuid)"
started="$(date +%s)"
added="$(call codewire.console.v1.BillingService/AddCredit \
  "$(jq -nc --arg org "$org_id" --arg request "$request_id" --argjson cents "$AMOUNT_CENTS" \
    --arg page "$billing_page" \
    '{orgId: $org, amountCents: $cents, requestId: $request, successUrl: $page, cancelUrl: $page}')")"
outcome="$(jq -r '.outcome // ""' <<<"$added")"
[[ "$outcome" == ADD_CREDIT_OUTCOME_PAID ]] ||
  die "AddCredit answered $outcome $(jq -c '{refusal, declineCode}' <<<"$added") with card $card"
log "AddCredit $request_id: paid"

after="$(call codewire.console.v1.BillingService/GetBillingOverview "$org_body" |
  jq -r '.creditBalanceNanoEur // "0"')"
delta=$((after - before))
expected=$((AMOUNT_CENTS * NANO_EUR_PER_CENT))
# Usage drawn meanwhile can only lower it; a tenth of the amount bounds that.
((delta <= expected && delta >= expected - expected / 10)) ||
  die "balance moved by $delta nano-EUR, not $expected"
log "balance after ${after} nano-EUR (+${delta})"

# Stripe's own delivery of invoice.paid writes one new invoice_paid event for
# this amount.
deadline=$((started + wait_seconds))
while :; do
  event="$(call codewire.console.v1.BillingService/ListBillingEvents "$org_body" |
    jq -c --argjson seen "$seen" --argjson cents "$AMOUNT_CENTS" '
      [.events[]? | select(.eventType == "invoice_paid" and .amountCents == $cents
        and ((.id as $id | $seen | index($id)) | not))] | first // empty')"
  if [[ -n "$event" ]]; then
    log "Stripe delivered invoice.paid for $(jq -r '.stripeItemId // "?"' <<<"$event") after $(($(date +%s) - started))s"
    printf 'billing-roundtrip: PASS charged EUR %d.%02d, credited, and delivered by Stripe\n' \
      $((AMOUNT_CENTS / 100)) $((AMOUNT_CENTS % 100))
    exit 0
  fi
  (($(date +%s) < deadline)) || die "no invoice_paid delivery within ${wait_seconds}s"
  sleep 5
done

#!/usr/bin/env bash
set -euo pipefail

case "$-" in
  *x*)
    printf '[local-secrets] ERROR: shell tracing must be disabled\n' >&2
    exit 1
    ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
readonly kube_context="${KUBE_CONTEXT:-kind-codewire}"
readonly kube_namespace="${KUBE_NAMESPACE:-default}"
readonly secret_name="codewire-local-anthropic"
readonly openbao_addr="${CODEWIRE_OPENBAO_ADDR:-https://openbao.example.invalid}"
readonly openbao_path="apps/codewire/dev/runtime"

# shellcheck source=scripts/runtime/dev/openbao-access-token.sh
source "$ROOT/scripts/runtime/dev/openbao-access-token.sh"

declare -a openbao_env_unsets=()
for name in "${!BAO_@}"; do
  openbao_env_unsets+=( -u "$name" )
done

kubectl_without_openbao() {
  env "${openbao_env_unsets[@]}" kubectl "$@"
}

command -v kubectl >/dev/null 2>&1 || {
  printf '[local-secrets] ERROR: kubectl is required\n' >&2
  exit 1
}

credential_env() {
  if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
    printf 'ANTHROPIC_API_KEY=%s\n' "$ANTHROPIC_API_KEY"
    return
  fi

  command -v bao >/dev/null 2>&1 || return 1
  [[ "${BAO_ADDR:-$openbao_addr}" == "$openbao_addr" ]] || return 1
  openbao_operator_kv_get_field "$openbao_addr" "$openbao_path" ANTHROPIC_API_KEY |
    {
      local value
      IFS= read -r value
      [[ -n "$value" ]] || exit 1
      printf 'ANTHROPIC_API_KEY=%s\n' "$value"
      unset value
    }
}

sync_from_stdin() {
  local line
  IFS= read -r line || return 1
  [[ "$line" == ANTHROPIC_API_KEY=?* ]] || return 1
  printf '%s\n' "$line" |
    kubectl_without_openbao --context "$kube_context" --namespace "$kube_namespace" \
      create secret generic "$secret_name" \
      --from-env-file=/dev/stdin \
      --dry-run=client \
      -o json |
    kubectl_without_openbao --context "$kube_context" --namespace "$kube_namespace" \
      apply -f - >/dev/null
}

if [[ -z "${ANTHROPIC_API_KEY:-}" && ( -n "${BAO_TOKEN:-}" || -n "${VAULT_TOKEN:-}" ) ]]; then
  printf '%s\n' \
    '[local-secrets] ERROR: ambient BAO_TOKEN or VAULT_TOKEN is refused; unset it and use scripts/secrets/openbao-human-login --operator' >&2
  exit 1
fi

if ! credential_env | sync_from_stdin; then
  printf '%s\n' \
    '[local-secrets] ANTHROPIC_API_KEY is unavailable; existing local credential state was left unchanged.' >&2
  exit 0
fi

kubectl_without_openbao --context "$kube_context" --namespace "$kube_namespace" \
  label secret "$secret_name" \
  app.kubernetes.io/managed-by=codewire-local \
  app.kubernetes.io/component=orchestration \
  --overwrite >/dev/null

printf '%s\n' \
  '[local-secrets] Synced the Anthropic credential reference for local orchestration.'

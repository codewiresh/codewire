# Hosted nested KVM access request and per-sandbox gating

Hosted Metal V2 nested KVM is strictly opt-in at both the organization and
sandbox level (#8818, #9010).

## Steps

| Step | Action | Expected | Status |
| --- | --- | --- | --- |
| `unapproved-refusal` | Run `cw create --cloud --nested-kvm` in an organization without nested KVM approval | Fails closed before billing with `nested_kvm_access_required` and an actionable hint pointing to Organization Settings and `cw org request-access nested-kvm` | not yet observed |
| `capabilities-before` | Run `cw runtime capabilities -o json` in the unapproved organization | Reports `nested_kvm_enabled: false` and no active approval | not yet observed |
| `request-access` | Submit a nested KVM request via `cw org request-access nested-kvm --reason "..."` or Dashboard `/{slug}/nested-kvm/` | Request is persisted with status `pending`, audit entry recorded, duplicate pending request refused | not yet observed |
| `admin-approve` | Global admin approves the pending request in `/admin/nested-kvm/` (or via `ApproveNestedKvmAccessRequest`) | Request transitions to `approved`, `organizations.nested_kvm_enabled` becomes `true` atomically, audit entry recorded | not yet observed |
| `sandbox-create-nested` | Run `cw create --cloud --nested-kvm` in the approved organization and exec `test -r /dev/kvm && test -w /dev/kvm` as the default user | Sandbox boots on Metal V2 with `/dev/kvm` usable by the default user; default `cw create --cloud` without `--nested-kvm` stays non-nested | not yet observed |
| `admin-revoke` | Global admin revokes nested KVM access in `/admin/nested-kvm/` (or via `RevokeOrganizationNestedKvmAccess`) | `organizations.nested_kvm_enabled` becomes `false`, request history records `revoked`, and subsequent `cw create --cloud --nested-kvm` fails closed with `nested_kvm_access_required` | not yet observed |

#!/usr/bin/env python3
"""Stable command-line dispatcher for Codewire repository policy checks."""

from __future__ import annotations

from repo_policy.shared import ROOT, argparse
from repo_policy.credential_words import check_credential_words
from repo_policy.design_tokens import check_design_tokens
from repo_policy.edge_routing import check_connect_edge_routing
from repo_policy.egress_manifests import check_egress_manifests
from repo_policy.tracked_symlinks import check_tracked_symlinks
from repo_policy.hosted_overlay_contract import check_hosted_overlay_contract
from repo_policy.idp_security import check_idp_signing_kek_isolation
from repo_policy.journey_paths import check_journey_paths
from repo_policy.kind_overlay_peers import check_kind_overlay_peers
from repo_policy.kind_suite_rows import check_kind_suite_rows
from repo_policy.ses_security import check_ses_sender_isolation
from repo_policy.turnstile_security import check_turnstile_access_projection
from repo_policy.licensing import check_license_map
from repo_policy.live_state import check_live_state
from repo_policy.material_cache import check_epoch_material_cache_owner
from repo_policy.database_pools import check_database_pools
from repo_policy.deployment_http_clients import check_deployment_http_clients
from repo_policy.forgejo_list_paging import check_forgejo_list_paging
from repo_policy.error_first_word import check_error_first_word
from repo_policy.trace_context_callers import check_trace_context_callers
from repo_policy.identity_file_exclusions import check_identity_file_exclusions
from repo_policy.mcp_settings import check_mcp_settings
from repo_policy.merge_queue_boundary import check_merge_queue_boundary
from repo_policy.migration_integrity import check_migration_integrity
from repo_policy.public_api_semantics import check_public_api_semantics
from repo_policy.dashboard_security import check_dashboard_security
from repo_policy.design_dom_sinks import check_design_dom_sinks
from repo_policy.fixture_sidebar_sync import check_fixture_sidebar_sync
from repo_policy.metal_worker_split_pod import check_metal_worker_split_pod
from repo_policy.mesh import check_mesh_surface_freeze
from repo_policy.orchestration_layer_boundary import check_orchestration_layer_boundary
from repo_policy.orchestration_security import check_orchestration_authz
from repo_policy.os_splits import check_os_splits
from repo_policy.permanent_raw import check_permanent_raw_surface
from repo_policy.production import check_production_source_ownership
from repo_policy.public_addresses import check_public_address_literals
from repo_policy.private_hosts import check_private_host_literals
from repo_policy.proto import check_proto_package_boundaries
from repo_policy.workspace_identity import check_identity_free_workspace
from repo_policy.kube_tls_backend import check_kube_tls_backend
from repo_policy.curve25519_dalek_backend import check_curve25519_dalek_backend
from repo_policy.zbus_floor import check_zbus_floor
from repo_policy.rsa_floor import check_rsa_floor
from repo_policy.cargo_lock_integrity import check_cargo_lock_integrity
from repo_policy.chart_deletion_guard import check_chart_deletion_guard
from repo_policy.aws_eks_cfn import check_aws_eks_cfn
from repo_policy.sqlx_sqlite_unused import check_sqlx_sqlite_unused
from repo_policy.revocation_log_writers import check_revocation_log_writers
from repo_policy.sandbox_audit_writers import check_sandbox_audit_writers
from repo_policy.bearer_refused_reason import check_bearer_refused_reason
from repo_policy.user_token_deletes import check_user_token_deletes
from repo_policy.key_method_classes import check_key_method_classes
from repo_policy.image_patch_paths import check_image_patch_paths
from repo_policy.image_vulnerability_exceptions import check_image_vulnerability_exceptions
from repo_policy.workspace_image_pin import check_workspace_image_pin
from repo_policy.workspace_lints import check_workspace_lints
from repo_policy.source_classification import (
    check_go_source_classification,
    check_retired_reference_source,
    check_rust_validation_source,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Codewire repository policy checks")
    subparsers = parser.add_subparsers(dest="command", required=True)

    edge_parser = subparsers.add_parser("connect-edge-routing")
    edge_parser.add_argument("--self-test", action="store_true")
    edge_parser.set_defaults(func=check_connect_edge_routing)
    permanent_raw_parser = subparsers.add_parser("permanent-raw-surface")
    permanent_raw_parser.add_argument("--self-test", action="store_true")
    permanent_raw_parser.set_defaults(func=check_permanent_raw_surface)
    mesh_parser = subparsers.add_parser("mesh-surface-freeze")
    mesh_parser.add_argument("--self-test", action="store_true")
    mesh_parser.set_defaults(func=check_mesh_surface_freeze)
    proto_package_parser = subparsers.add_parser("proto-package-boundaries")
    proto_package_parser.add_argument("--self-test", action="store_true")
    proto_package_parser.set_defaults(func=check_proto_package_boundaries)
    subparsers.add_parser("license-map").set_defaults(func=check_license_map)
    subparsers.add_parser("rust-validation-source").set_defaults(func=check_rust_validation_source)
    subparsers.add_parser("retired-reference-source").set_defaults(func=check_retired_reference_source)
    subparsers.add_parser("go-source-classification").set_defaults(func=check_go_source_classification)
    prod_parser = subparsers.add_parser("production-source-ownership")
    prod_parser.add_argument("--self-test", action="store_true")
    prod_parser.add_argument("--root", default=str(ROOT))
    prod_parser.set_defaults(func=check_production_source_ownership)
    identity_free_parser = subparsers.add_parser("identity-free-workspace")
    identity_free_parser.add_argument("--self-test", action="store_true")
    identity_free_parser.set_defaults(func=check_identity_free_workspace)
    database_pools_parser = subparsers.add_parser("database-pools")
    database_pools_parser.add_argument("--self-test", action="store_true")
    database_pools_parser.set_defaults(func=check_database_pools)
    deployment_http_clients_parser = subparsers.add_parser("deployment-http-clients")
    deployment_http_clients_parser.add_argument("--self-test", action="store_true")
    deployment_http_clients_parser.set_defaults(func=check_deployment_http_clients)
    forgejo_list_paging_parser = subparsers.add_parser("forgejo-list-paging")
    forgejo_list_paging_parser.add_argument("--self-test", action="store_true")
    forgejo_list_paging_parser.set_defaults(func=check_forgejo_list_paging)
    error_first_word_parser = subparsers.add_parser("error-first-word")
    error_first_word_parser.add_argument("--self-test", action="store_true")
    error_first_word_parser.set_defaults(func=check_error_first_word)
    trace_context_callers_parser = subparsers.add_parser("trace-context-callers")
    trace_context_callers_parser.add_argument("--self-test", action="store_true")
    trace_context_callers_parser.set_defaults(func=check_trace_context_callers)
    identity_file_exclusions_parser = subparsers.add_parser("identity-file-exclusions")
    identity_file_exclusions_parser.add_argument("--self-test", action="store_true")
    identity_file_exclusions_parser.set_defaults(func=check_identity_file_exclusions)
    mcp_parser = subparsers.add_parser("mcp-settings")
    mcp_parser.add_argument("--self-test", action="store_true")
    mcp_parser.set_defaults(func=check_mcp_settings)
    orchestration_authz_parser = subparsers.add_parser("orchestration-authz")
    orchestration_authz_parser.add_argument("--self-test", action="store_true")
    orchestration_authz_parser.set_defaults(func=check_orchestration_authz)
    idp_parser = subparsers.add_parser("idp-signing-kek-isolation")
    idp_parser.add_argument("--live", action="store_true")
    idp_parser.add_argument("--context", default="kind-codewire")
    idp_parser.add_argument("--namespace", default="default")
    idp_parser.set_defaults(func=check_idp_signing_kek_isolation)
    ses_parser = subparsers.add_parser("ses-email-isolation")
    ses_parser.set_defaults(func=check_ses_sender_isolation)
    turnstile_parser = subparsers.add_parser("turnstile-access-projection")
    turnstile_parser.add_argument("--self-test", action="store_true")
    turnstile_parser.set_defaults(func=check_turnstile_access_projection)
    hosted_overlay_parser = subparsers.add_parser("hosted-overlay-contract")
    hosted_overlay_parser.add_argument("--self-test", action="store_true")
    hosted_overlay_parser.set_defaults(func=check_hosted_overlay_contract)
    kind_overlay_parser = subparsers.add_parser("kind-overlay-peers")
    kind_overlay_parser.add_argument("--self-test", action="store_true")
    kind_overlay_parser.set_defaults(func=check_kind_overlay_peers)
    design_parser = subparsers.add_parser("design-tokens")
    design_parser.add_argument("--self-test", action="store_true")
    design_parser.add_argument("--root", default=str(ROOT))
    design_parser.set_defaults(func=check_design_tokens)
    credential_words_parser = subparsers.add_parser("credential-words")
    credential_words_parser.add_argument("--self-test", action="store_true")
    credential_words_parser.set_defaults(func=check_credential_words)
    live_state_parser = subparsers.add_parser("live-state")
    live_state_parser.add_argument("--self-test", action="store_true")
    live_state_parser.set_defaults(func=check_live_state)
    workspace_pin_parser = subparsers.add_parser("workspace-image-pin")
    workspace_pin_parser.add_argument("--self-test", action="store_true")
    workspace_pin_parser.set_defaults(func=check_workspace_image_pin)
    egress_manifests_parser = subparsers.add_parser("egress-manifests")
    egress_manifests_parser.add_argument("--self-test", action="store_true")
    egress_manifests_parser.set_defaults(func=check_egress_manifests)

    tracked_symlinks_parser = subparsers.add_parser("tracked-symlinks")
    tracked_symlinks_parser.add_argument("--self-test", action="store_true")
    tracked_symlinks_parser.set_defaults(func=check_tracked_symlinks)
    kind_suite_rows_parser = subparsers.add_parser("kind-suite-rows")
    kind_suite_rows_parser.add_argument("--self-test", action="store_true")
    kind_suite_rows_parser.set_defaults(func=check_kind_suite_rows)
    journey_paths_parser = subparsers.add_parser("journey-paths")
    journey_paths_parser.add_argument("--self-test", action="store_true")
    journey_paths_parser.set_defaults(func=check_journey_paths)
    os_splits_parser = subparsers.add_parser("os-splits")
    os_splits_parser.add_argument("--self-test", action="store_true")
    os_splits_parser.set_defaults(func=check_os_splits)

    kube_tls_parser = subparsers.add_parser("kube-tls-backend")
    kube_tls_parser.add_argument("--self-test", action="store_true")
    kube_tls_parser.set_defaults(func=check_kube_tls_backend)
    curve25519_parser = subparsers.add_parser("curve25519-dalek-backend")
    curve25519_parser.add_argument("--self-test", action="store_true")
    curve25519_parser.set_defaults(func=check_curve25519_dalek_backend)
    zbus_floor_parser = subparsers.add_parser("zbus-floor")
    zbus_floor_parser.add_argument("--self-test", action="store_true")
    zbus_floor_parser.set_defaults(func=check_zbus_floor)
    rsa_floor_parser = subparsers.add_parser("rsa-floor")
    rsa_floor_parser.add_argument("--self-test", action="store_true")
    rsa_floor_parser.set_defaults(func=check_rsa_floor)
    cargo_lock_parser = subparsers.add_parser("cargo-lock-integrity")
    cargo_lock_parser.add_argument("--self-test", action="store_true")
    cargo_lock_parser.add_argument("--lock", help="check this lockfile, or - for standard input")
    cargo_lock_parser.add_argument("--label", help="the name reported for --lock")
    cargo_lock_parser.set_defaults(func=check_cargo_lock_integrity)
    sqlx_sqlite_parser = subparsers.add_parser("sqlx-sqlite-unused")
    sqlx_sqlite_parser.add_argument("--self-test", action="store_true")
    sqlx_sqlite_parser.set_defaults(func=check_sqlx_sqlite_unused)
    revocation_log_parser = subparsers.add_parser("revocation-log-writers")
    revocation_log_parser.add_argument("--self-test", action="store_true")
    revocation_log_parser.set_defaults(func=check_revocation_log_writers)
    sandbox_audit_parser = subparsers.add_parser("sandbox-audit-writers")
    sandbox_audit_parser.add_argument("--self-test", action="store_true")
    sandbox_audit_parser.set_defaults(func=check_sandbox_audit_writers)
    orch_layer_parser = subparsers.add_parser("orchestration-layer-boundary")
    orch_layer_parser.add_argument("--self-test", action="store_true")
    orch_layer_parser.set_defaults(func=check_orchestration_layer_boundary)
    bearer_refused_parser = subparsers.add_parser("bearer-refused-reason")
    bearer_refused_parser.add_argument("--self-test", action="store_true")
    bearer_refused_parser.set_defaults(func=check_bearer_refused_reason)
    user_token_deletes_parser = subparsers.add_parser("user-token-deletes")
    user_token_deletes_parser.add_argument("--self-test", action="store_true")
    user_token_deletes_parser.set_defaults(func=check_user_token_deletes)
    key_method_classes_parser = subparsers.add_parser("key-method-classes")
    key_method_classes_parser.add_argument("--self-test", action="store_true")
    key_method_classes_parser.set_defaults(func=check_key_method_classes)
    workspace_lints_parser = subparsers.add_parser("workspace-lints")
    workspace_lints_parser.add_argument("--self-test", action="store_true")
    workspace_lints_parser.set_defaults(func=check_workspace_lints)
    image_patch_parser = subparsers.add_parser("image-patch-paths")
    image_patch_parser.add_argument("--self-test", action="store_true")
    image_patch_parser.set_defaults(func=check_image_patch_paths)
    image_vuln_exceptions_parser = subparsers.add_parser("image-vulnerability-exceptions")
    image_vuln_exceptions_parser.add_argument("--self-test", action="store_true")
    image_vuln_exceptions_parser.set_defaults(func=check_image_vulnerability_exceptions)
    material_cache_parser = subparsers.add_parser("epoch-material-cache-owner")
    material_cache_parser.add_argument("--self-test", action="store_true")
    material_cache_parser.set_defaults(func=check_epoch_material_cache_owner)
    public_address_parser = subparsers.add_parser("public-address-literals")
    public_address_parser.add_argument("--self-test", action="store_true")
    public_address_parser.add_argument(
        "--files",
        nargs="+",
        help="scan only these repo-relative paths instead of all tracked files",
    )
    public_address_parser.set_defaults(func=check_public_address_literals)
    private_host_parser = subparsers.add_parser("private-host-literals")
    private_host_parser.add_argument("--self-test", action="store_true")
    private_host_parser.set_defaults(func=check_private_host_literals)
    chart_guard_parser = subparsers.add_parser("chart-deletion-guard")
    chart_guard_parser.add_argument("--self-test", action="store_true")
    chart_guard_parser.set_defaults(func=check_chart_deletion_guard)
    aws_eks_cfn_parser = subparsers.add_parser("aws-eks-cfn")
    aws_eks_cfn_parser.add_argument("--self-test", action="store_true")
    aws_eks_cfn_parser.set_defaults(func=check_aws_eks_cfn)
    boundary_parser = subparsers.add_parser("merge-queue-boundary")
    boundary_parser.add_argument("--self-test", action="store_true")
    boundary_parser.set_defaults(func=check_merge_queue_boundary)
    migration_integrity_parser = subparsers.add_parser("migration-integrity")
    migration_integrity_parser.add_argument("--self-test", action="store_true")
    migration_integrity_parser.set_defaults(func=check_migration_integrity)
    public_api_parser = subparsers.add_parser("public-api-semantics")
    public_api_parser.add_argument("--self-test", action="store_true")
    public_api_parser.set_defaults(func=check_public_api_semantics)
    dashboard_security_parser = subparsers.add_parser("dashboard-security")
    dashboard_security_parser.add_argument("--self-test", action="store_true")
    dashboard_security_parser.set_defaults(func=check_dashboard_security)
    design_dom_sinks_parser = subparsers.add_parser("design-dom-sinks")
    design_dom_sinks_parser.add_argument("--self-test", action="store_true")
    design_dom_sinks_parser.set_defaults(func=check_design_dom_sinks)
    fixture_sidebar_sync_parser = subparsers.add_parser("fixture-sidebar-sync")
    fixture_sidebar_sync_parser.add_argument("--self-test", action="store_true")
    fixture_sidebar_sync_parser.add_argument("--sync", action="store_true")
    fixture_sidebar_sync_parser.add_argument("--root", default=str(ROOT))
    fixture_sidebar_sync_parser.set_defaults(func=check_fixture_sidebar_sync)
    metal_split_pod_parser = subparsers.add_parser("metal-worker-split-pod")
    metal_split_pod_parser.add_argument("--self-test", action="store_true")
    metal_split_pod_parser.set_defaults(func=check_metal_worker_split_pod)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

//! Standard SQLx migration entrypoint shared by the Rust services.

use std::time::Duration;

use anyhow::Context;
use sqlx::migrate::Migrator;
use sqlx::{Connection, PgConnection};

// Allow N-1 binaries to start against a database that already has newer
// forward-compatible migrations applied (during rolling deploys or rollbacks).
// Checksum mismatches and dirty ledger rows still fail closed.
static MIGRATOR: Migrator = {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.ignore_missing = true;
    migrator
};

/// Maximum time startup migrations wait on any PostgreSQL lock before failing
/// fast, preventing queued DDL from blocking live service traffic behind it.
pub const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

fn migration_lock_timeout_sql(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 && timeout.as_secs() > 0 {
        format!("SET lock_timeout = '{}s'", timeout.as_secs())
    } else {
        let millis = timeout.as_millis().max(1);
        format!("SET lock_timeout = '{millis}ms'")
    }
}

async fn set_migration_lock_timeout(
    connection: &mut PgConnection,
    timeout: Duration,
) -> anyhow::Result<()> {
    sqlx::query(sqlx::AssertSqlSafe(migration_lock_timeout_sql(timeout)))
        .execute(connection)
        .await
        .context("set PostgreSQL lock_timeout for SQLx database migrations")?;
    Ok(())
}

/// Return the single embedded application-schema migration history.
///
/// Services that must validate the accepted SQLx ledger use this accessor
/// instead of embedding a second migration path.
pub fn application_migrator() -> &'static Migrator {
    &MIGRATOR
}

/// Apply the immutable application migration history.
///
/// SQLx owns the migration table, advisory lock, ordering, checksums, dirty
/// state, and transaction boundaries. Keep this function as a thin entrypoint;
/// schema inference and migration-ledger repair do not belong in services.
pub async fn ensure_schema(database_url: &str) -> anyhow::Result<()> {
    ensure_schema_with_lock_timeout(database_url, MIGRATION_LOCK_TIMEOUT).await
}

async fn ensure_schema_with_lock_timeout(
    database_url: &str,
    lock_timeout: Duration,
) -> anyhow::Result<()> {
    let mut connection = PgConnection::connect(database_url)
        .await
        .context("connect for SQLx database migrations")?;
    set_migration_lock_timeout(&mut connection, lock_timeout).await?;
    application_migrator()
        .run(&mut connection)
        .await
        .context("run SQLx database migrations")?;
    connection
        .close()
        .await
        .context("close SQLx migration connection")?;
    Ok(())
}

/// Apply migrations and expose a clear startup boundary in service logs.
pub async fn ensure_schema_logged(database_url: &str) -> anyhow::Result<()> {
    tracing::info!("ensuring database schema");
    ensure_schema(database_url).await?;
    tracing::info!("database schema ready");
    Ok(())
}

#[cfg(test)]
mod tests {
    mod account_deletion;
    mod account_deletion_initiator;
    mod account_suspension;
    mod admin_operational_notices;
    mod api_key_permissions;
    mod artifact_versions_expected_size_bytes;
    mod audience_sync;
    mod automations;
    mod aws_kms_kek_provider;
    mod billing_plan_payg_pro_disk_120;
    mod billing_plan_rate_limits;
    mod billing_plan_ultra_and_concurrency;
    mod billing_plans_and_onboarding;
    mod billing_rate_card_gvisor_multiplier;
    mod billing_rate_card_storage;
    mod billing_rate_cards;
    mod billing_session_pause;
    mod billing_top_up_claim_lease;
    mod binding_user_token_confirmation;
    mod blank_pvc_slots;
    mod bound_credentials;
    mod build_cache;
    mod cache_storage_billing;
    mod checkpoint_ram_blobs_gc_backoff;
    mod checkpoint_ram_blobs_purpose;
    mod cloud_activation;
    mod confidential_activation_slots;
    mod credential_names_per_provider;
    mod credential_revocations;
    mod credit_changes;
    mod credit_ledger_outlives_organization;
    mod cw_runtime_resolution;
    mod default_access_profile;
    mod detach_deleted_credential_from_profiles;
    mod direct_warm_pool_slots;
    mod egress_lockdown_refusal;
    mod enable_agent_chat_default;
    mod environment_error_code;
    mod environment_idle_stop;
    mod environment_idle_suspend;
    mod environment_labels;
    mod environment_mesh;
    mod environment_quota_defaults;
    mod environment_region_cell;
    mod environment_restart_cause_variants;
    mod environment_runtime_profile;
    mod environment_source_snapshot;
    mod environment_systemd_runtime_profile;
    mod environment_visibility;
    mod feedback;
    mod feedback_notices;
    mod feedback_reply_email;
    mod first_bind_bound_secrets;
    mod hibernate_interception_ca;
    mod host_credential_bridge_admission;
    mod host_environment_ssh_host_keys;
    mod host_environments_ssh_host_key;
    mod host_operations;
    mod hosted_checkpoints_and_restores;
    mod hosted_snapshot_live_checkpoint;
    mod hosted_snapshot_storage_layout;
    mod hosted_snapshots;
    mod hosted_snapshots_r2_disk_backup;
    mod hosts;
    mod identity_group_grants;
    mod interception_ca_kek_rewrap;
    mod interception_cas;
    mod invitation_link;
    mod invite_only_sign_up;
    mod lease_owner_incarnation;
    mod live_changes;
    mod local_placeholder_roots;
    mod membership_revocations;
    mod nested_kvm_access_requests;
    mod network_policies;
    mod network_policy_web;
    mod node_maintenance_hibernate;
    mod nullable_environment_preset_id;
    mod oauth_sign_in;
    mod oauth_sign_in_id;
    mod oci_cache_and_checkpoint_storage_node;
    mod oci_image_cache_blue_green;
    mod oci_image_cache_entries;
    mod oidc_auth_request_prompt_max_age;
    mod oidc_consumed_refresh_tokens;
    mod oidc_user_tokens;
    mod orchestration_jobs;
    mod orchestration_jobs_phase4;
    mod org_host_spread_node_name;
    mod org_invitation_emails;
    mod org_nested_kvm_opt_in;
    mod org_otel_export;
    mod org_rate_limit_overrides;
    mod org_usage_discount;
    mod organization_agent_chat;
    mod organization_confidential_environments;
    mod organization_dedicated_cpu;
    mod organization_gvisor_environments;
    mod organization_has_payment_method;
    mod organization_suspension_reason;
    mod organization_systemd_environments;
    mod owner_sources;
    mod placeholder_keys;
    mod platform_agent_agy;
    mod platform_agent_pi;
    mod preview_browser;
    mod rate_limit_settings;
    mod refresh_rate_limited;
    mod resend_verification_purpose;
    mod reserve_legal_page_slugs;
    mod reserved_cpu_and_tier_pricing;
    mod runtime_dispatch_scope;
    mod sandbox_audit_log;
    mod sandbox_egress;
    mod sandbox_identity;
    mod sandbox_pod_front_door_hosts;
    mod sandbox_pod_interception_trust;
    mod sandbox_restart_notices;
    mod sandbox_spawn_ancestry;
    mod sandbox_suspension_notices;
    mod secret_bindings;
    mod secret_project_environments;
    mod session_mutation;
    mod setup_owner_workflow_run;
    mod signup_credit_3_usd_and_card_bonus;
    mod signup_credit_default_20_usd;
    mod signup_credit_setting;
    mod snapshot_storage_billing;
    mod snapshot_storage_rate_default;
    mod ssh;
    mod ssh_host_keys;
    mod standard_block_storage_layout;
    mod standard_hibernate;
    mod stripe_webhook_event_lease;
    mod tailscale_connections;
    mod tenant_secret_local_keyring;
    mod two_factor_replacements;
    mod user_cli_sign_in;
    mod user_preferred_locale;
    mod warm_pool_slot_storage_layout;
    mod workspace_binding;
    mod workspace_binding_live_hotsync;

    use sha2::{Digest, Sha384};
    use sqlx::{PgPool, postgres::PgPoolOptions};

    use super::*;

    // Measured on disposable PostgreSQL from the full history: the baseline
    // (which equals the 41-migration history it replaced), 0002 to 0179.
    const ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT: &str =
        "1e8a1ecc0b79608c73ede29be0c244d0bed87c7386d860f54837528bd7ddb203";
    // SHA-384 of 0001_baseline.sql. A change to the baseline is a change to
    // every database that already applied it; later schema changes are new
    // migrations.
    const APPLIED_BASELINE_CHECKSUM: &str = "b7977e9e949c128762a0a357a1ed3d7ba910f5003bdc23a249a3ec24a3610aef6c1030101b5a2441dfdf9dbeb3b3ff4f";
    // SHA-384 of 0002_environment_mesh_attachment.sql (#3350).
    const APPLIED_ENVIRONMENT_MESH_CHECKSUM: &str = "1580d3734456d7e5ef52527fb29e286529be4df083d5e5884db1ec59570609026ed0d70c0cdba61da5fe1baeaa70cfaa";
    // SHA-384 of 0003_default_access_profile.sql (#3550).
    const APPLIED_DEFAULT_ACCESS_PROFILE_CHECKSUM: &str = "729b64927ce42848db8f5a96d8a15845d50232f8dfccc409618974cad9f1c87e964b2416e5da27cf126273f10000c0cd";
    // SHA-384 of 0004_environment_quota_defaults.sql (#3583).
    const APPLIED_ENVIRONMENT_QUOTA_DEFAULTS_CHECKSUM: &str = "4c28b1cb4809bd52472e999eaf8693d840036cb096ad94bef2782ef599c1010ed5fc247d04ef62ef65da8a61d7e53189";
    // SHA-384 of 0005_organization_confidential_environments.sql (#2497).
    const APPLIED_ORGANIZATION_CONFIDENTIAL_CHECKSUM: &str = "acb8d45a0ff44e775eeb1e34f87f6f2e01011e78790ac341e3a7e44b45d303046f8481706f2078eeef6b96bbff7d2047";
    // SHA-384 of 0006_billing_rate_cards.sql (#3381).
    const APPLIED_BILLING_RATE_CARDS_CHECKSUM: &str = "c8ff676f48fe8ce0b9b9a60070996cfeb9e43bdb065532fe54564bbb2b738a52629af8ab4602079737181ba7c0be9a49";
    // SHA-384 of 0007_account_deletion.sql (#3679).
    const APPLIED_ACCOUNT_DELETION_CHECKSUM: &str = "2b75e286fd87195ac1637b18f50b8d5dc602ee3eafcf09b7c2e4497cc3147ac5221ec9265aad6f46ced75501df0e0ce5";

    // SHA-384 of 0008_organization_dedicated_cpu.sql (#3635).
    const APPLIED_ORGANIZATION_DEDICATED_CPU_CHECKSUM: &str = "60d10bbbe5d559f31ee792693b94e71c78677cdcc4ef39768281655486ffedfcfad95a30145208e1f2c9ad6627263fe8";

    // SHA-384 of 0009_hosted_snapshots.sql (#3046).
    const APPLIED_HOSTED_SNAPSHOTS_CHECKSUM: &str = "ca4e72846fc159e91a1fafb505a6253ba211790b8acc665fbe04e675dd727dadfd98cd06e560a216cae8deab9d8ed5bf";

    // SHA-384 of 0010_environment_source_snapshot.sql (#3046).
    const APPLIED_ENVIRONMENT_SOURCE_SNAPSHOT_CHECKSUM: &str = "757bd0253e49b76952d2b54ed3a7f9af32adcb454661aed33042a24c2e05e039a5d5be2c18f3eff954100154142766c3";

    // SHA-384 of 0011_environment_error_code.sql (#3635).
    const APPLIED_ENVIRONMENT_ERROR_CODE_CHECKSUM: &str = "b6cf1988b8d51f6d4b37d485e4bb51328e17d3acf0602504c2ba5e716afe4e50f205c6d33422c723ddfa02dcefcae13d";

    // SHA-384 of 0012_signup_credit_setting.sql (#3381).
    const APPLIED_SIGNUP_CREDIT_SETTING_CHECKSUM: &str = "8cf73e83d985a84859354a789134c853940e969d262b5e648c251daa8b520ef84a8d53e8bba238574ee20ea165119741";

    // SHA-384 of 0013_feedback.sql (#4061).
    const APPLIED_FEEDBACK_CHECKSUM: &str = "84b91df55fdd5bc3579b1f5c4317568bcdc199d2081b3f329937b848e33988465586f13fe7ec46e5286863d91da47108";

    // SHA-384 of 0014_user_cli_sign_in.sql (Get started checklist, owner
    // 2026-11-10).
    const APPLIED_USER_CLI_SIGN_IN_CHECKSUM: &str = "e14f098ce3c4cd9d032047c1ee29285a856536c97d5528aa805ebb77ea6ba9ac77965121d564b6c0e042e4fdeb299c4a";

    // SHA-384 of 0015_hosts.sql (#3609).
    const APPLIED_HOSTS_CHECKSUM: &str = "2f3a94dd113b5f2ae08d352f10093f0a352c100b0414da65d0326e0d433db4eb27a4e75c6c06d9033b8e4c8869a20b11";

    // SHA-384 of 0016_oauth_sign_in.sql (#4062).
    const APPLIED_OAUTH_SIGN_IN_CHECKSUM: &str = "869731a7fb4588c584032c5a239596e0182867bcea7d5af3fe3c361b50627390b06fe6ddb6b9ed3fc2fd43252fc70457";

    // SHA-384 of 0017_reserve_legal_page_slugs.sql (the public /privacy and
    // /terms pages).
    const APPLIED_RESERVE_LEGAL_PAGE_SLUGS_CHECKSUM: &str = "cf4af5d327730d2435d300c0b7bea3c7d3b9c389d5b6552ecf266b01ef953795a8263b1aa08bca5fef9fd12e68f11bea";

    // SHA-384 of 0018_confidential_activation_slots.sql (#4281).
    const APPLIED_CONFIDENTIAL_ACTIVATION_SLOTS_CHECKSUM: &str = "ead3d33957e48430244fca9215827bc76899f840480b8df795cb1d3afbe6087021d977fe06204db25a5dd805a4d5a59e";

    // SHA-384 of 0019_resend_verification_purpose.sql (#4322).
    const APPLIED_RESEND_VERIFICATION_PURPOSE_CHECKSUM: &str = "8bcd5d0e0f1739393232fb0dc2fa737f31c71edc753feb69aea40368e246cf7e29b2e2c3161fd3a4033fdff16f4e4711";

    // SHA-384 of 0020_oidc_consumed_refresh_tokens.sql.
    const APPLIED_OIDC_CONSUMED_REFRESH_TOKENS_CHECKSUM: &str = "40ba4f98317550bcd65b8f1cc1bfc710457652f1eaab2e388de08d49d26091f4e138848b2a75e5907e98dff70975bafa";

    // SHA-384 of 0021_org_invitation_emails.sql (#3847).
    const APPLIED_ORG_INVITATION_EMAILS_CHECKSUM: &str = "049767700a5a4f914d6031c532423842a720d2b1b90cf20a95250db3810d954eb0fe25dcda61878c626af7f493cd3485";
    // SHA-384 of 0022_rate_limit_settings.sql (#3297).
    const APPLIED_RATE_LIMIT_SETTINGS_CHECKSUM: &str = "577f30add81a0745385c6c74cef04e52ce2dd9057018cf5ceb9ba5841e4ea93f159c971cb80dd081225f7d4be24d18bb";
    // SHA-384 of 0023_invite_only_sign_up.sql (#4121).
    const APPLIED_INVITE_ONLY_SIGN_UP_CHECKSUM: &str = "0d29a3cd63e528e7948271c704451f4d80d7eed6b4d48127407cef12d41945163367cea5b5cb7513842c45d039558e5e";
    // SHA-384 of 0024_account_deletion_initiator.sql (#4541).
    const APPLIED_ACCOUNT_DELETION_INITIATOR_CHECKSUM: &str = "346922afaa78226b36b08669ec9f693fdfc3722bf0b2b377b048c0e986761526ac9eae29bc57216dfbdb9fdf7c340298";
    // SHA-384 of 0025_platform_network_policies.sql (#4000).
    const APPLIED_NETWORK_POLICIES_CHECKSUM: &str = "67288f134a1f317b753e94fb84201daf0f23159db9a2847df8a5a4053533df08e0a7dbaefe1da77ca0c2d6cffb1009ce";

    // SHA-384 of 0026_host_operations.sql (#3609).
    const APPLIED_HOST_OPERATIONS_CHECKSUM: &str = "232e295da610657e51ec588699ca5ab53b75d28b7a1536e25737bf11d4edb8eba80046e9f63299c6edf74fe424ff997b";
    // SHA-384 of 0029_credit_changes.sql (#4754).
    const APPLIED_CREDIT_CHANGES_CHECKSUM: &str = "5890781b448b2e68a80826bd5cb9e02e80032b0cd287aa430f85b80de81788a09b7fff259d557502f62f7c546f16ec1a";
    // SHA-384 of 0031_credit_ledger_outlives_organization.sql (#4823).
    const APPLIED_CREDIT_LEDGER_OUTLIVES_ORGANIZATION_CHECKSUM: &str = "30480e481eac31b4cd445fb38f45faf767092986d3be629cadc12f3a8de79ed0051995d079eb720d0e13ec1b8f8b4c4f";

    // SHA-384 of 0030_sandbox_egress.sql (#4000).
    const APPLIED_SANDBOX_EGRESS_CHECKSUM: &str = "060c5a6779c3363d0ef750233672b62e0e60978c26ec296d58c14705a57ff68543e01fd06b8758d8c608d10889f5ab3d";
    // SHA-384 of 0033_egress_lockdown_refusal.sql (#5068).
    const APPLIED_EGRESS_LOCKDOWN_REFUSAL_CHECKSUM: &str = "ba15daf4f5299549d66d3312664ea3b558c916a02222c46cfa8e4a5b59fb0883a85dfb7e83cb158c38c0c52eebc02f88";

    // SHA-384 of 0027_account_suspension.sql (#3297).
    const APPLIED_ACCOUNT_SUSPENSION_CHECKSUM: &str = "1d65c097962b0485945992adfa2bb69e53886b2195359748805e894a37192d1bcc7659ab74d2019845b128b1b0e5dbf4";
    // SHA-384 of 0028_cw_runtime_resolution.sql (#4518).
    const APPLIED_CW_RUNTIME_RESOLUTION_CHECKSUM: &str = "a82fc1081ebe3b471b501e4bc796e5b24049538d1786d1bd4c38416f90760d1e3ab62c4b190b33f75d03ab2eb62f377c";
    // SHA-384 of 0032_platform_interception_cas.sql (#5030).
    const APPLIED_PLATFORM_INTERCEPTION_CAS_CHECKSUM: &str = "ad834ee8ec78b22fdf2ac6e17fd5ca3ead20b7d6e645d60d44c0d99b456a80589b4ee2545d8b4be67c3081ff5c1f8f1a";
    // SHA-384 of 0034_oidc_auth_request_prompt_max_age.sql (#4785).
    const APPLIED_OIDC_AUTH_REQUEST_PROMPT_MAX_AGE_CHECKSUM: &str = "634f3efb309564b4f3f34f18e804a1fb0d037196a2d625b10ad1960f3854607362275bac5f23c776dc6942651c726454";
    // SHA-384 of 0035_credential_revocations.sql (#3586).
    const APPLIED_CREDENTIAL_REVOCATIONS_CHECKSUM: &str = "91390548640b9552e06867a6ea6491d28e42bce354d902a12ea004bfb0c8655dee1cb8f7bc255a6dfd06c9fad0106623";
    // SHA-384 of 0036_invitation_link.sql (#4121, #3840).
    const APPLIED_INVITATION_LINK_CHECKSUM: &str = "7b1bc9aba94635635c654a3874c2eb56841c1e626c49c7cfd014844b3671cd437645239286cc3242bf280f337ba1f2be";
    // SHA-384 of 0037_refresh_rate_limited.sql (#4975).
    const APPLIED_REFRESH_RATE_LIMITED_CHECKSUM: &str = "12248fb74e3a591d6ae97fbaf733c244f4ecb739ec0c2556cd47342600875d48ea2c7bff8b94949f005a31f41519288a";
    // SHA-384 of 0038_platform_placeholder_keys.sql (#4001).
    const APPLIED_PLATFORM_PLACEHOLDER_KEYS_CHECKSUM: &str = "1b363dbd30bedcc9e6d8f1776f59b145f73046e727bdfe0abe0237c53550816d1e2d5c39ed1b71387ba053a14f4fb015";
    // SHA-384 of 0039_feedback_notices.sql (#5466).
    const APPLIED_FEEDBACK_NOTICES_CHECKSUM: &str = "cbfb4f2e53aeb19849895c40c8b5bdfebcfe6be83f94ee1253d4142cd22559196a179d23c48622d79b905c9397550dee";
    // SHA-384 of 0040_feedback_reply_email.sql (#5466).
    const APPLIED_FEEDBACK_REPLY_EMAIL_CHECKSUM: &str = "a0a973be7d99d2d72279b838c343ccf25386c66f0069f1cee4d96ec6a830e4407f764f16fc4a7f897ddfd9aa2a7ad6d5";
    // SHA-384 of 0041_environment_idle_stop.sql (#3384).
    const APPLIED_ENVIRONMENT_IDLE_STOP_CHECKSUM: &str = "b62bff004fd3a1a59d3c50c2b2a403b85a967154ece6180b4b02dba2079b2d0a1a0044f8a395180fa1c2a15a5bb3d07d";
    // SHA-384 of 0042_workspace_binding_interception.sql (#4001).
    const APPLIED_WORKSPACE_BINDING_INTERCEPTION_CHECKSUM: &str = "7f78b8b22f06737e57baa532d97ade89dab6ea972b4f6c16bc4cfae08c314e527eb44af24004ab754b8c13c6d89a052b";
    // SHA-384 of 0043_credential_names_per_provider.sql (#4928).
    const APPLIED_CREDENTIAL_NAMES_PER_PROVIDER_CHECKSUM: &str = "810fab514904408cabb7f6cafca421c301a4a130c30b39c16bbea815a4bf55af271ceac13e01a76fca635fe0630d94c5";
    // SHA-384 of 0044_organization_systemd_environments.sql (#5638).
    const APPLIED_ORGANIZATION_SYSTEMD_ENVIRONMENTS_CHECKSUM: &str = "359caa675b0fef3cc070a7660869e0d541339a3db7558ad672042325c5bf3a6f09d76b43e1342df0dd90bd20a83a7758";
    // SHA-384 of 0045_live_changes.sql (#4762).
    const APPLIED_LIVE_CHANGES_CHECKSUM: &str = "b2e7462f36709b3f9a5979b2f8769d0b6fec8a1c8cbe70e8e978f01a9759bf561ba2de1019bd8a573fb9a2e097333672";
    // SHA-384 of 0046_billing_rate_card_storage.sql (#5782).
    const APPLIED_BILLING_RATE_CARD_STORAGE_CHECKSUM: &str = "ad90987bdb916c10e0792de20b66f089f79ea7f89d5b5969c23ae0166a53175669a3de0646eab2b2c188ff4219498279";
    // SHA-384 of 0047_environment_systemd_runtime_profile.sql (#5638).
    const APPLIED_ENVIRONMENT_SYSTEMD_RUNTIME_PROFILE_CHECKSUM: &str = "79af0ae198ee42b11f07ab6d1250148993a393760dcd035262c8d5a4e764694af9e5932d9ef2ad317c7a0b4754f20a73";
    // SHA-384 of 0048_environment_unplanned_restart.sql (#5997).
    const APPLIED_ENVIRONMENT_UNPLANNED_RESTART_CHECKSUM: &str = "910f83ce3fca64b36bf15daa7ece70986d940dd0e7cb2f67761de7630c2d1eaf1bb37ffbfdd2e44fd6117d9e6d3757fb";
    // SHA-384 of 0049_lease_owner_incarnation.sql (#4523).
    const APPLIED_LEASE_OWNER_INCARNATION_CHECKSUM: &str = "ecec5ff8ded38472dc1a49413f1e2ee193d1792c776d20af654d83ad8492b24a3d6ddb48333a360a13b7280663f20a36";
    // SHA-384 of 0050_sandbox_identity.sql (#4663, #4664).
    const APPLIED_SANDBOX_IDENTITY_CHECKSUM: &str = "66d704bb19dcc769bc984b1df07992e75472e602b18f3ec85485835e5aa0edd96782d68f08dffc311c258ee88dda3c1f";
    // SHA-384 of 0051_platform_local_placeholder_roots.sql (#6191).
    const APPLIED_PLATFORM_LOCAL_PLACEHOLDER_ROOTS_CHECKSUM: &str = "a1d4bf77a060656a5e62a378004324c9c9da04fae3e22d0e0d166f06d4190a49d3de35cf2e3ce7de84da026ca9be43d5";
    // SHA-384 of 0052_sandbox_pod_interception_trust.sql (#6200).
    const APPLIED_SANDBOX_POD_INTERCEPTION_TRUST_CHECKSUM: &str = "47b562730c130ade8691a214e7947ddf9f872e18b68c5ff597374c0c3a40332db8baddb31727814fc5091205b2b43516";
    // SHA-384 of 0053_network_policy_web.sql (#3997).
    const APPLIED_NETWORK_POLICY_WEB_CHECKSUM: &str = "90d5f230122f9b9617c62a3d419d8f35a9254f686bef60b1cfc94e00530987ccd47b49cdd9c1a5e93bc3e020805d54d4";
    // SHA-384 of 0054_membership_revocations.sql (#3586).
    const APPLIED_MEMBERSHIP_REVOCATIONS_CHECKSUM: &str = "f572abecbbf55ece933cde7bb7b6f2f363c7f04db8959afe13608b8bf15087a557cd1ae96105d41076b8b637f2811590";
    // SHA-384 of 0055_sandbox_audit_log.sql (#6189).
    const APPLIED_SANDBOX_AUDIT_LOG_CHECKSUM: &str = "13d460a1a2e003103dab368783fa1d0a35b347128566edfa8ded09972a661f26f5ec38823a01af2cd271c6c8d25236cd";
    // SHA-384 of 0056_environment_runtime_profile.sql (#5602).
    const APPLIED_ENVIRONMENT_RUNTIME_PROFILE_CHECKSUM: &str = "e453f89de129f836a3996e8cd7a2c65a5e31ee6d20a38ce18ad463d27272d57bb70842be52d9bf81b14fdb83f223ded1";
    // SHA-384 of 0057_oauth_sign_in_id.sql (#5688).
    const APPLIED_OAUTH_SIGN_IN_ID_CHECKSUM: &str = "29919a40bed204debf1df6d605ff0998e4c70a825b65facc3c4d26f7c85c3547736bbb9c4c88c359686fac51d0ea43c4";
    // SHA-384 of 0058_oidc_user_tokens.sql (#5688).
    const APPLIED_OIDC_USER_TOKENS_CHECKSUM: &str = "ad78cf3c5572ab29c52b8ffe33816462bcbc36be5ce7004a409f9feac34768549ba983adb9a8d52fa44dc3d799666d76";
    // SHA-384 of 0059_environment_idle_suspend.sql (#5529).
    const APPLIED_ENVIRONMENT_IDLE_SUSPEND_CHECKSUM: &str = "a31d372d4c3fb06c65ada9dd71b89064b9a5c25c1c4ae240abdb202ae29f6212c69ba8bbd9dc0a5986e018f035d9bdfc";
    // SHA-384 of 0060_binding_user_token_confirmation.sql (#5688).
    const APPLIED_BINDING_USER_TOKEN_CONFIRMATION_CHECKSUM: &str = "dc0bef04ddbbd5dc39d75af6b872f87a87f74f24f4de3fe02e99c383ae480f4ce021917ebe8e664bb2f073734aea29cd";
    // SHA-384 of 0061_billing_session_pause.sql (#5529).
    const APPLIED_BILLING_SESSION_PAUSE_CHECKSUM: &str = "bfb8742f9328b24ff6810eba08a18862b3acffd95a6a5aa2ff321feea3c19e90b54f4d1c5277124ec725c96d706b9134";
    // SHA-384 of 0062_standard_hibernate.sql (#6647).
    const APPLIED_STANDARD_HIBERNATE_CHECKSUM: &str = "f0e06db64ed4169244db1d278742ba3af6d3de356ee3c3bddbe85f4fdd81ba5ebb2f80a381d1c63fd134ed5ca601d9fb";
    // SHA-384 of 0063_billing_plans_and_onboarding.sql (#6659).
    const APPLIED_BILLING_PLANS_AND_ONBOARDING_CHECKSUM: &str = "124baa783d8c1e1f14b87cd03364db85b0654a6035e42b52a05235f2b5f579b5141933cbb3f8ef35f5d71e88c2307d5d";
    // SHA-384 of 0064_organization_agent_chat.sql.
    const APPLIED_ORGANIZATION_AGENT_CHAT_CHECKSUM: &str = "849f0abf4ef6f4be73f88bf2dfbce11c838be1bfad9eceab5c555f6f0ca5eb764c683381751988ee11befe37cbe2e160";
    // SHA-384 of 0065_platform_agent_agy.sql.
    const APPLIED_PLATFORM_AGENT_AGY_CHECKSUM: &str = "c87d48d93fa439c72fc268ee00d0ca7c0f11a16c7657985407f2b9672d2412cb3cdd6f4964e5ee511261a65f7d7c6094";
    // SHA-384 of 0066_tenant_secret_local_keyring.sql (#4121).
    const APPLIED_TENANT_SECRET_LOCAL_KEYRING_CHECKSUM: &str = "3c18b73a2ab54a35d067f05dfb7ec0bfeeab170be83353fad5892c1b53649fa5369d213fcb9c2d19c8b8a2a24341e0a0";
    // SHA-384 of 0067_secret_bindings.sql (#4003).
    const APPLIED_SECRET_BINDINGS_CHECKSUM: &str = "8eba482c071716ff690ae20565cae8d79f36dbe5a176a846e64b8659741b1a41690a94a4e001eae1d6714e7d2ebb2036";
    // SHA-384 of 0068_host_environment_ssh_host_keys.sql (#3609).
    const APPLIED_HOST_ENVIRONMENT_SSH_HOST_KEYS_CHECKSUM: &str = "72321878893c14f41f8ee7673b2d777e2583ca3f7ee13e0e55ebed58c38e3f70eb7143f072bff4739c8111f224f8a53e";
    // SHA-384 of 0069_sandbox_pod_front_door_hosts.sql (#6290).
    const APPLIED_SANDBOX_POD_FRONT_DOOR_HOSTS_CHECKSUM: &str = "86f645b905fea4aa2adc9589d0f773ef9e6a2a124486d556563401e6240bb1b744efefc3bac397b5df44028befa62cde";
    // SHA-384 of 0070_first_bind_bound_secrets.sql (#4003).
    const APPLIED_FIRST_BIND_BOUND_SECRETS_CHECKSUM: &str = "9ef6aa847a02c3c3cb1a11433348aa38d5a81362df7918af72912fdf763a8f45c0152032dbcac88df17c22a69224f9ed";
    // SHA-384 of 0071_organization_automations.sql (#6750).
    const APPLIED_ORGANIZATION_AUTOMATIONS_CHECKSUM: &str = "18391863e78c444368a772b9c34e7a29129a4cca9163fc70751ac8a9bfecaf8fec1db0933031202e1d87083e3b21fc1f";
    // SHA-384 of 0072_workspace_binding_live_hotsync.sql (#6736).
    const APPLIED_WORKSPACE_BINDING_LIVE_HOTSYNC_CHECKSUM: &str = "de4c9b8d4d9cd87ee419141aa42878557c0d85a6ef4d67f88b83057a844132f1e3c095ffa5a8ebd67c29f52d249be147";
    // SHA-384 of 0073_automations.sql (#6750).
    const APPLIED_AUTOMATIONS_CHECKSUM: &str = "d346436f70e8346e3ff822d4926f179eebf7d6732f3d975f34c8f253d2ebdf2826f67cca94e30992da7d32bb721e9c0f";
    // SHA-384 of 0074_secret_project_environments.sql (#6314).
    const APPLIED_SECRET_PROJECT_ENVIRONMENTS_CHECKSUM: &str = "df0ed54d95951f694e2416f760abaf8ad05c896122617785ff23baad4bed75dbe65e2cabbd902357925e06c7391bd98c";
    // SHA-384 of 0075_nullable_environment_preset_id.sql (#6815).
    const APPLIED_NULLABLE_ENVIRONMENT_PRESET_ID_CHECKSUM: &str = "cc4c771d0b576670fe97205abeccd4567e6b9b9d6f18862e3e3c4a5c63340a3777684d8ce82ed0d3381d6de23cd6ab96";
    // SHA-384 of 0076_environment_restart_pending_cause.sql (#5997).
    const APPLIED_ENVIRONMENT_RESTART_PENDING_CAUSE_CHECKSUM: &str = "1d39104990527a2c6c25302bd8a757940fc131c2fb8d62f9fef1dea4652ebc7b84fcb622f5af3f98e63c488800616820";
    // SHA-384 of 0077_node_maintenance_hibernate.sql.
    const APPLIED_NODE_MAINTENANCE_HIBERNATE_CHECKSUM: &str = "12cd3d095beefc68e88375e8382abf188579b8a3d05e2cbcf22a6bbc95cbbe48fc42e6561ab1172a23166e2cddd87413";
    // SHA-384 of 0078_setup_owner_workflow_run.sql (#6153).
    const APPLIED_SETUP_OWNER_WORKFLOW_RUN_CHECKSUM: &str = "ae7967fcbad2606612c84ecda09f5e98c34d1e7d9375e3c5f333efd98639290bbdec9d45529217de2148c5e16f815731";
    // SHA-384 of 0079_cloud_activation.sql (open sign-up + capacity-gated activation).
    const APPLIED_CLOUD_ACTIVATION_CHECKSUM: &str = "6fb7ea7b3432f2104166b13d3419504de87366956f886c07e249ec73ba8238b5066c28e425f36df76f27d2a05c6b1690";
    // SHA-384 of 0080_environment_labels.sql (#5804).
    const APPLIED_ENVIRONMENT_LABELS_CHECKSUM: &str = "b6439a8ce1e353ff5d77088459e39f0833401a3303d4afb379a946ac1a16279a0ce674207e0e606f6cee21c62b013575";
    // SHA-384 of 0081_api_key_permissions.sql (#5688).
    const APPLIED_API_KEY_PERMISSIONS_CHECKSUM: &str = "8bf9ad490cbd46d1dc9e353b0c30bf209910f4020dbd68f5662c37fe58caf5abf4732b3a3c118952182a6361c4e98d52";
    // SHA-384 of 0082_organization_gvisor_environments.sql (#6935).
    const APPLIED_ORGANIZATION_GVISOR_CHECKSUM: &str = "0f0540de8497459fec41a2d19b9f3285449037115bfd69b7c190b459cc48f1c1e324250a7ee70358389aa59e6495c488";
    // SHA-384 of 0083_tailscale_connections.sql (#5741).
    const APPLIED_TAILSCALE_CONNECTIONS_CHECKSUM: &str = "daaefe456cd0485fe3fa8ddf3c2cb0afcb4fd928ed0fb351340d21b45de3cbc2d491a7caa72973b05a3beb6614df60c9";
    // SHA-384 of 0084_platform_agent_pi.sql (#6882).
    const APPLIED_PLATFORM_AGENT_PI_CHECKSUM: &str = "4f86d2df950b3f1f2217271fc1940c1525a944b21c73e6a02ac639753820e561de8a5e8242c688cc311dfc99106e8456";
    // SHA-384 of 0085_organization_assistant_channels.sql (#6875).
    const APPLIED_ORGANIZATION_ASSISTANT_CHANNELS_CHECKSUM: &str = "7a9f78e6f7fbe6dff20711362661c3fc0980c7ee13b7ab2c6399a53495456d32c29d7e15c0baa96996165d6010605474";
    // SHA-384 of 0086_hibernate_interception_ca.sql (#7009).
    const APPLIED_HIBERNATE_INTERCEPTION_CA_CHECKSUM: &str = "97ade9ed5ab0048d77b1228e84b8d6c0ed37b39227257ccd770bc556d4eaa872d9ca661e8eb50d17c9061473a359aa32";
    // SHA-384 of 0087_organization_tailscale.sql (#5741).
    const APPLIED_ORGANIZATION_TAILSCALE_CHECKSUM: &str = "00deaf2d19b99c11fe8fa3334950915cabbff5837d8388410eba8d69e7c81afac46a0d35b845439a37189f93773594e0";
    // SHA-384 of 0088_live_sleep_changes.sql (#7010).
    const APPLIED_LIVE_SLEEP_CHANGES_CHECKSUM: &str = "0c7b9165a4f2e7cb93b9d3494b73207f05eaae284e7bbfd0f4fcac3eccb8116d44882c4a902b6fb78e38d1aeb1152745";
    // SHA-384 of 0089_environment_inbound_channels.sql (#6875).
    const APPLIED_ENVIRONMENT_INBOUND_CHANNELS_CHECKSUM: &str = "c213bfa3ea359c2bebcf3a341e09f42289010344112ea61f4cfce8b95eca6b32aed776481e89c5991189fb73e97b46d9";
    // SHA-384 of 0090_interception_ca_kek_rewrap.sql (#7042).
    const APPLIED_INTERCEPTION_CA_KEK_REWRAP_CHECKSUM: &str = "3f131d38c4696dc8304c89c1f592344199950fad09789f0a4005ffce7bb84acc2581bd2e67fb411106d91f3c7fda1a00";
    // SHA-384 of 0091_registry_credentials.sql (#5967).
    const APPLIED_REGISTRY_CREDENTIALS_CHECKSUM: &str = "ce8cf67fe958f9dd63ef7de728dbb1dc4b23cbb516ff440a5a7467f33de556b50f6533fa7c22f6222a47b6b582555411";
    // SHA-384 of 0092_direct_warm_pool_slots.sql (#7060).
    const APPLIED_DIRECT_WARM_POOL_SLOTS_CHECKSUM: &str = "45bd1b40b31f30b3a6c44cd2fcad304a752b99604ee478f779f6e9a4f9a5a314d96ee629e7f7fa5f7f1816eb6be8e86c";
    // SHA-384 of 0093_enable_agent_chat_default.sql.
    const APPLIED_ENABLE_AGENT_CHAT_DEFAULT_CHECKSUM: &str = "4245f428aeae586ac9a85d3661778b698249dcf421c11dd268a8fa4ea6afb6e18edbd8281d298c37de9f23e4d909c01a";
    // SHA-384 of 0094_environment_visibility.sql (sandbox visibility private/organization).
    const APPLIED_ENVIRONMENT_VISIBILITY_CHECKSUM: &str = "8bf00e602a6e686cbfa82cc697fd1c990c97f349d20c30f474243b69a052bbef87444da22a4bc26392b02a1ccac536b3";
    // SHA-384 of 0095_bound_credentials.sql (#5043).
    const APPLIED_BOUND_CREDENTIALS_CHECKSUM: &str = "9735ede88177d8d79ab587b2283a796c9df40ac6e5c781a68cc614ff9f7b1e198daa63f4f55725d280e560c1b238ec8b";
    // SHA-384 of 0096_sandbox_restart_notices.sql (#5997).
    const APPLIED_SANDBOX_RESTART_NOTICES_CHECKSUM: &str = "f572f5d7b2fc8befdea64b424bda4ef0e0d023df9d66bef8ecc6577dab97432edb17cae36c18ae31a4808c87d793acf1";
    // SHA-384 of 0097_hosted_snapshot_live_checkpoint.sql (#7242).
    const APPLIED_HOSTED_SNAPSHOT_LIVE_CHECKPOINT_CHECKSUM: &str = "bc296ecbededc9a6f93af4443000172eb4a5b5560551ddca06a435fd212ece7f3399546e717591e727fb318d2f8811cb";
    // SHA-384 of 0098_detach_deleted_credential_from_profiles.sql (#7263).
    const APPLIED_DETACH_DELETED_CREDENTIAL_FROM_PROFILES_CHECKSUM: &str = "11dd86170735fc4e3eb919855ce44f7ce3335699d254c6b58d56a9d7ec4b49022e47edccb170174d2e69a932831ec6d6";
    // SHA-384 of 0099_hosted_checkpoints_and_restores.sql (#6819).
    const APPLIED_HOSTED_CHECKPOINTS_AND_RESTORES_CHECKSUM: &str = "e39b833b5442a34b8ee4fc29becc584ac2e910272f89b1ed9f78982332e9de18437ae5268e691685ba1c01658b329f9e";
    // SHA-384 of 0100_sendblue_phone_pairing.sql (#6875).
    const APPLIED_SENDBLUE_PHONE_PAIRING_CHECKSUM: &str = "5fed7f8bd4eaa7fcd156678288b7662a783944e9114aaebb48da0fafb8205b3c5d2448cb63a5c17ba08a202a45628545";
    // SHA-384 of 0101_checkpoint_restore_interception_ca.sql (#6819).
    const APPLIED_CHECKPOINT_RESTORE_INTERCEPTION_CA_CHECKSUM: &str = "aeb1cc69b7cd0459d31e8e995d0d8c15618f7c609eba8b8f335017f1ab77d6e58c5b697e891c561c4480d6b3c0a0d1a8";
    // SHA-384 of 0102_fix_sendblue_lock_owner_org_id.sql (#6875).
    const APPLIED_FIX_SENDBLUE_LOCK_OWNER_ORG_ID_CHECKSUM: &str = "2416ed0050fe8a8d436adebd7537f94cbe775e54668d3135d05587a2d373e5b60dda0c8ce8cabb2836de0b30a4ecf3a3";
    // SHA-384 of 0103_organization_has_payment_method.sql (#7338).
    const APPLIED_ORGANIZATION_HAS_PAYMENT_METHOD_CHECKSUM: &str = "909762760f3fa560139223b1da0b96d1d761917c7be8a6a90f31f9c23ad786a19dd1acc5b0cf64dfb303441c8718ddf9";
    // SHA-384 of 0104_sendblue_confirmation_and_default_routing.sql (#6875).
    const APPLIED_SENDBLUE_CONFIRMATION_CHECKSUM: &str = "2fb748f1ad3f0d52565f8890d2abb37ded43a15f42b386c039e0db6aa90400cc55f9729a3264b3ebb8dc17d65f3358fe";
    // SHA-384 of 0105_billing_plan_ultra_and_concurrency.sql (#7412).
    const APPLIED_BILLING_PLAN_ULTRA_CHECKSUM: &str = "35467d356843a04504a7420e0ca7f458c7d4fc26c2e926beee236d8badc1c8b3bade19660f65a0420bb29822298b074a";
    // SHA-384 of 0106_signup_credit_default_20_usd.sql (#7411).
    const APPLIED_SIGNUP_CREDIT_DEFAULT_20_USD_CHECKSUM: &str = "9aa4c96db7b0f0e6f3ac0f1da36f4645a39927dc9607f613504a05353c0411bf489b975b09acbfa2f49595d732419434";
    // SHA-384 of 0107_billing_plan_payg_pro_disk_120.sql.
    const APPLIED_BILLING_PLAN_PAYG_PRO_DISK_120_CHECKSUM: &str = "d290ac3bae8a3473bc8f6123d758c36d934b68f3980fdcc400f6172ce109273a4661fa89fbb5beafe10bcc234532f77f";
    // SHA-384 of 0108_mesh_peer_messaging.sql (#7478).
    const APPLIED_MESH_PEER_MESSAGING_CHECKSUM: &str = "96f6990e0283f5aa48c195b412b4ee136974a8c26e484341dfb38eb603adffc46e0e4c1c0afb3a583a68bb755edf3594";
    // SHA-384 of 0109_billing_rate_card_gvisor_multiplier.sql.
    const APPLIED_BILLING_RATE_CARD_GVISOR_MULTIPLIER_CHECKSUM: &str = "09af43a442c68c5d12381d413dc0d02dfdb1cb93297e7348bfee0389c3bfac0771b291392864c8af066769018176fca1";
    // SHA-384 of 0110_host_credential_bridge_admission.sql (#3609).
    const APPLIED_HOST_CREDENTIAL_BRIDGE_ADMISSION_CHECKSUM: &str = "37370da273a2e4bad272d40bf179b67394ea4cb7342ea6ec630a777442d3f15ed6c3ef7254028c3caa993cb34aead944";
    // SHA-384 of 0111_blank_pvc_slots.sql (#7414).
    const APPLIED_BLANK_PVC_SLOTS_CHECKSUM: &str = "e0af33991caa25e77cb880e13ae8a3a2b62dbab62165882de0c6b2f55112867412ad1cd5bf82d64200dd848887c55b6d";
    // SHA-384 of 0112_browser_sessions.sql (#7566).
    const APPLIED_BROWSER_SESSIONS_CHECKSUM: &str = "d2398ebf2abbe514c32e53cd384ac1bb926ca21eb12bcbdd87b7df8a034d78a017f3abb92093dbeb98f7157c8a667801";
    // SHA-384 of 0113_google_ads_conversions.sql.
    const APPLIED_GOOGLE_ADS_CONVERSIONS_CHECKSUM: &str = "3549563c4112b9a6d85592820ab80d7eaa58f1cf32e7ebf38e3a3aa5256d264993fb1ada9030b7ec245cd5d80eb019f8";
    // SHA-384 of 0114_oci_image_cache_entries.sql (#7140).
    const APPLIED_OCI_IMAGE_CACHE_ENTRIES_CHECKSUM: &str = "4b2d8b76923d35768bc1e424d4353469119e411abb7a91216a71fdb29a56afdabfaf5cb474ab65d1bf9ccee8334b2086";
    // SHA-384 of 0115_billing_plan_rate_limits.sql (#7536).
    const APPLIED_BILLING_PLAN_RATE_LIMITS_CHECKSUM: &str = "6224cf1d51070f3e036852b5892687dcf02d3b8f99206f66bae6acb48e094bb467136bab89da79958a3983a6209c9e9b";
    // SHA-384 of 0116_user_preferred_locale.sql.
    const APPLIED_USER_PREFERRED_LOCALE_CHECKSUM: &str = "1110b56305b0b2c8e280fc9154ab913c5c7396ee3326c0c7a6280d65154dfa11accb479173bfe88767e9878a9ee1ba9e";
    // SHA-384 of 0117_orchestration_multi_replica.sql.
    const APPLIED_ORCHESTRATION_MULTI_REPLICA_CHECKSUM: &str = "15a2a46715fe96c7db5fafdd3e1ab3f5dbd9c702e8904cb014765eeac73869cb33be1bddd5ac14b8eb1162e5b18327b6";
    // SHA-384 of 0118_sandbox_spawn_ancestry.sql (#7192).
    const APPLIED_SANDBOX_SPAWN_ANCESTRY_CHECKSUM: &str = "c1bb983fda0801d68a01338122a2247bf6210ad227587e2f0ca85a84a1f6f630aeb87dede088eda47ecdb3e1fc7e1316";
    // SHA-384 of 0119_host_credential_bridge_starting_admission.sql (#3609).
    const APPLIED_HOST_BRIDGE_STARTING_CHECKSUM: &str = "b7ee169f05c269b521eb1c403ea65f456939df203b21af637fb030360c001e02cab63090f545da70791b18f52ba3afdd";
    // SHA-384 of 0120_confidential_pod_attestations.sql (#76, #2321).
    const APPLIED_CONFIDENTIAL_POD_ATTESTATIONS_CHECKSUM: &str = "8b0d91e5af78f0be2db5cc7bbe2450af58ce9779ee04f8cbde70cf7ad31e66a47c670d44f26db31066b91db83f4a0485";
    // SHA-384 of 0121_identity_group_grants.sql (#7467).
    const APPLIED_IDENTITY_GROUP_GRANTS_CHECKSUM: &str = "cc9115a26c401215e10079ef90cab2674eb3fecc4d4cd1cad5a26b271e14f9f313afabf472b8fe27d28f02f9cc00deb8";
    // SHA-384 of 0122_snapshot_standby_pvcs.sql (#7140).
    const APPLIED_SNAPSHOT_STANDBY_PVCS_CHECKSUM: &str = "f05c1c3a8b747cb87546b7a38f4f8df826f00abce38f545bca786436f520378fa718cb28f55cc55296bab75c893b1041";
    // SHA-384 of 0123_environment_region_cell.sql (#7668).
    const APPLIED_ENVIRONMENT_REGION_CELL_CHECKSUM: &str = "d154691f1646a9a44518dc3984e0512e253ad270d8675be9e2587d5f318bff3663ed4784577aa30af1682f92c864dda9";
    // SHA-384 of 0124_build_cache.sql (#5935).
    const APPLIED_BUILD_CACHE_CHECKSUM: &str = "89acc31525186cba317b94a1d4e1acd1188baeb9710a4898b42d5d77cb7eac631f153c5d3adfb120852fb623925ce988";
    // SHA-384 of 0125_allow_delete_bound_credential.sql (#7819).
    const APPLIED_ALLOW_DELETE_BOUND_CREDENTIAL_CHECKSUM: &str = "d5263ae60618fb4c8b9b279760d487e6d0275698222a70cf42584a798b11091c50c81dc03582d8075706c97bc20e1f79";
    // SHA-384 of 0126_mesh_orchestration_mailbox_cursors.sql (#7785).
    const APPLIED_MESH_ORCHESTRATION_MAILBOX_CURSORS_CHECKSUM: &str = "33626e569813fc2e7a8b8426307969e421186bc4d8bf5ff9e539a74ce80289c6bbd32337a501a0b489ca5a23ba8452d8";
    // SHA-384 of 0127_environment_restart_cause_variants.sql (#6105).
    const APPLIED_ENVIRONMENT_RESTART_CAUSE_VARIANTS_CHECKSUM: &str = "ba0e0cc8daaeb76e34c3145baf2ae35d91d74ff8f8437c35807d5f6d44ffcf0252f91603d60937591ebbc61c1f098769";
    // SHA-384 of 0128_warm_pool_slots_rollout_family.sql (#7979).
    const APPLIED_WARM_POOL_SLOTS_ROLLOUT_FAMILY_CHECKSUM: &str = "eeefbe3b81db1b9dce4a567839b6086f7bbc68dde59c99e993865f581a050d5894b6a9bb036dc880603a9cddc7f76649";
    // SHA-384 of 0129_sandbox_suspension_notices.sql (#6107).
    const APPLIED_SANDBOX_SUSPENSION_NOTICES_CHECKSUM: &str = "c8adb2f99e11e3c4138ba935dcd855526e88acf92ee0b64e26e305bbcd71b83a896f97312d314d852e85a0aa34e8b6a5";
    // SHA-384 of 0130_environment_idle_stop_warning.sql (#6109).
    const APPLIED_ENVIRONMENT_IDLE_STOP_WARNING_CHECKSUM: &str = "1d5ebc6c9482c4262c894e7ccaf313d374d08a8d277d3f38211d110477c15c490fdb7d2fb4abd4e1ccf80d9d9fa4a75a";
    // SHA-384 of 0131_migrate_hibernate_reason.sql (#8021).
    const APPLIED_MIGRATE_HIBERNATE_REASON_CHECKSUM: &str = "be4812b8895fbe62ba1d8279a256edee19e62dce3f2746076ddde66c49284cb5526676ea054b7735ee42e659b48bac3b";
    // SHA-384 of 0132_node_maintenance_evacuation.sql (#8022).
    const APPLIED_NODE_MAINTENANCE_EVACUATION_CHECKSUM: &str = "e798eba3814e0e52e7457ca245a555919e9e9384388a79d35ca3162f2f125357f1e65c5cd86909969885acbe4c2f3fce";
    // SHA-384 of 0133_reserved_cpu_and_tier_pricing.sql (#7982).
    const APPLIED_RESERVED_CPU_AND_TIER_PRICING_CHECKSUM: &str = "27431b80a8df25be1e769f538bf4cd0d1cb362fbc1424b7308fd50f8a1fffc0fa3b1612ac657b24733d91c1226cadf4a";
    // SHA-384 of 0134_standard_block_storage_layout.sql (#8023).
    const APPLIED_STANDARD_BLOCK_STORAGE_LAYOUT_CHECKSUM: &str = "d7720eea243ac35fe6c3ba50f5a2b3c0a98c764098b7783ad8fc1d313c961a6deb7b6da8c79129ba5718698834832a2d";
    // SHA-384 of 0135_artifacts.sql (#8074).
    const APPLIED_ARTIFACTS_CHECKSUM: &str = "1f49345739b64b867ad20c6ce5ec991515860de74d6f4d7882a83ba8421df9e0eb972a7be21b66854a32a361e5956c28";
    // SHA-384 of 0136_mesh_rex_hub.sql.
    const APPLIED_MESH_REX_HUB_CHECKSUM: &str = "3bce019e2ac12256f0bd53b85c35848ef194a3a75abfccf208d21feb7e83a1a7c89efc78786e0a81ef0dc02b601d6c45";
    // SHA-384 of 0137_confidential_attested_binding.sql.
    const APPLIED_CONFIDENTIAL_ATTESTED_BINDING_CHECKSUM: &str = "78b29fc95b7898c14d3a402d765b4bd74fe9a52bedb9cea7ef3eb378f596d0f0b2facfa24f8478d9de03a9374feb15ff";
    // SHA-384 of 0138_org_otel_export.sql (#7761).
    const APPLIED_ORG_OTEL_EXPORT_CHECKSUM: &str = "9b3d2865cba25d5cddcd22b594a1d2ccdb347d9c682777a47867cef03cd91ec141ca01dbd69209a780256893978cd958";
    // SHA-384 of 0139_oci_image_cache_blue_green.sql (#7979).
    const APPLIED_OCI_IMAGE_CACHE_BLUE_GREEN_CHECKSUM: &str = "fade7b7ddcf49af9bffba19e232142fff385aea9f652d951eb5daa71376d4d5b6b5446db4a22ada286317ba767f6dfea";
    // SHA-384 of 0140_warm_pool_slot_storage_layout.sql (#8177).
    const APPLIED_WARM_POOL_SLOT_STORAGE_LAYOUT_CHECKSUM: &str = "8d7ccaace402974dfeb680b67a2616a2418bf3ebc0089d6bc6518606259be51d2dd486763e39acc9b1fe9b129a08848a";
    // SHA-384 of 0141_checkpoint_ram_blobs_purpose.sql (#7979).
    const APPLIED_CHECKPOINT_RAM_BLOBS_PURPOSE_CHECKSUM: &str = "583397de49d5263cae928ef68696d899a1ada06dedf12805398dbb417f3ea559c5fd22f1ded7ed517324acd9e4a70491";
    // SHA-384 of 0142_billing_top_up_claim_lease.sql (#7979).
    const APPLIED_BILLING_TOP_UP_CLAIM_LEASE_CHECKSUM: &str = "d2c33f0549df4cd024c5fb4a35b94eb71664effc3997e40f30306de89fff71781f5daa812d4b1bcdeec8c8054934fc87";
    // SHA-384 of 0143_environment_imports.sql.
    const APPLIED_ENVIRONMENT_IMPORTS_CHECKSUM: &str = "c6fbbd6939bcf20ae234abf76bc8cee09256c3637b81fa69a261e1e97c0ba497dbf81e4c99f32e255c49c63a1f5256a2";
    // SHA-384 of 0144_stripe_webhook_event_lease.sql (#7979).
    const APPLIED_STRIPE_WEBHOOK_EVENT_LEASE_CHECKSUM: &str = "fb213ad4559dfec8e42001527a8ff456196b3a44e3279d51697ce26ed21866fde764372aeab498ed306f7f9cad0c4215";
    // SHA-384 of 0145_hosted_snapshot_storage_layout.sql (#8023).
    const APPLIED_HOSTED_SNAPSHOT_STORAGE_LAYOUT_CHECKSUM: &str = "185049869fce461c7262b14e70d8ab94402ef66781162c229f517b7edd85d463a07d8d959fea480264f62abc5c0db99c";
    // SHA-384 of 0146_oci_cache_and_checkpoint_storage_node.sql (#7979).
    const APPLIED_OCI_CACHE_AND_CHECKPOINT_STORAGE_NODE_CHECKSUM: &str = "8d590fc64d5b538f3041b41bc5d2369c4e79faefc86a99f97158f9e6e460f7457f9838730e56743994de36359fcdbbf8";
    // SHA-384 of 0147_checkpoint_ram_blobs_gc_backoff.sql (#7979).
    const APPLIED_CHECKPOINT_RAM_BLOBS_GC_BACKOFF_CHECKSUM: &str = "8a4c5c356aafbbd230764fa755be6babfdc4a57716822e45422af438fcd43480f5b02a1c63bd9e7f1a788f6308eaa658";
    // SHA-384 of 0148_blank_pvc_warm_pool_slot_claim.sql.
    const APPLIED_BLANK_PVC_WARM_POOL_SLOT_CLAIM_CHECKSUM: &str = "7da10a0ac5b0504e02afd5c8603810e0a4fab47d8955f0f8bb5312688fd6d4a35eaf301d5986e834fa032af736f979fb";
    // SHA-384 of 0149_org_quota_usage_buckets.sql.
    const APPLIED_ORG_QUOTA_USAGE_BUCKETS_CHECKSUM: &str = "379bd0cb8a78f3c687a11456622b27f8c523165bf7147f2220b955b5fec810bf61b6d81c1538bed03dc764a42e05f0b7";
    // SHA-384 of 0150_metal_v2_runtime_profile.sql (#8109).
    const APPLIED_METAL_V2_RUNTIME_PROFILE_CHECKSUM: &str = "73cbf644d63d199c13e3840fbe6c4ef0161ac1adf9abd8ea87b866a6c6aa8ec72c6340b915de04614aa53c89693c2c46";
    // SHA-384 of 0151_defer_org_quota_usage_buckets_trigger.sql.
    const APPLIED_DEFER_ORG_QUOTA_USAGE_BUCKETS_TRIGGER_CHECKSUM: &str = "f1d369028772f0284bae7bd200994274e36ee137f8d6d19d4737ad1d292c1717b772487f2f7fa8350b91778b557115a8";
    // SHA-384 of 0152_org_mesh_inbox.sql.
    const APPLIED_ORG_MESH_INBOX_CHECKSUM: &str = "b9ec29e568b0c6738b83b5ce579e1a9365be6e53b0ea69ee102a90bc64b4443b5e1bfbac373867eb7868e9da1a730ea5";
    // SHA-384 of 0153_marketing_opt_in_and_audience_sync.sql.
    const APPLIED_MARKETING_OPT_IN_AND_AUDIENCE_SYNC_CHECKSUM: &str = "69efca7aac02bb88b52b604c16c1a841a288a534beabbcd02de735fdd13562413b33a4cd5707d9663595c4a320637e9c";
    // SHA-384 of 0154_admin_operational_notices.sql.
    const APPLIED_ADMIN_OPERATIONAL_NOTICES_CHECKSUM: &str = "fa82350a3a1a50dde80b5bc56a640d112a7b06a2e5c02554f76752315aeb4d1496d0b6333900eadf4fd4655792312fc4";
    // SHA-384 of 0155_environment_desktop_wallpaper.sql.
    const APPLIED_ENVIRONMENT_DESKTOP_WALLPAPER_CHECKSUM: &str = "2dd8f2849709d8f18e77d3c399c3ba081179b345feb5cbd58b7dbcf0b77c28f8efe4577efa8c7f094c307758a989d50e";
    // SHA-384 of 0156_signup_credit_3_usd_and_card_bonus.sql (#8386).
    const APPLIED_SIGNUP_CREDIT_3_USD_AND_CARD_BONUS_CHECKSUM: &str = "e067bc2dc470df09e882a397c013639fbb54ceecdbe21946f4fcd108b7aec3185a47eff70681cc1e105e48eaf94b9348";
    // SHA-384 of 0157_environment_cache_scope.sql (#8387).
    const APPLIED_ENVIRONMENT_CACHE_SCOPE_CHECKSUM: &str = "85914b293f22f39bc0c0256242bcd08cf41937bd1fb616b3afc65a589d9b5bc8ed4fcb6f330cf5281a66c783c10ea0db";
    // SHA-384 of 0158_cache_storage_billing.sql.
    const APPLIED_CACHE_STORAGE_BILLING_CHECKSUM: &str = "4de36f5d38a38177639a3012acf81819e724baa782f0c72c9a4055db406386f683c3545da9f0b5f38221e8b1d48581b6";
    // SHA-384 of 0159_org_otel_export_feature_gate.sql (#8418).
    const APPLIED_ORG_OTEL_EXPORT_FEATURE_GATE_CHECKSUM: &str = "2c5a27936e5a9316f1a168058986faeebdb716c8027cccbdc97ed8142a641490445786b5b6ecee6ffb6dbf19b0deee2b";
    // SHA-384 of 0160_metal_v2_confidential_runtime_profile.sql (#8399).
    const APPLIED_METAL_V2_CONFIDENTIAL_RUNTIME_PROFILE_CHECKSUM: &str = "304d0fb6ff3bc96d300adc871760af19753d67e0149ffb7199f10a79fc50b13db34078fe5507584ed2e9464e2be7154b";
    // SHA-384 of 0161_org_usage_discount.sql.
    const APPLIED_ORG_USAGE_DISCOUNT_CHECKSUM: &str = "def9403115d66065aa5e0589a1a96a8ebc7343c676ef98c461307f108a1dc9b678fa768c48d86eb7ecba0969feb399cd";
    // SHA-384 of 0162_host_environments_ssh_host_key_check.sql (#8600).
    const APPLIED_HOST_ENVIRONMENTS_SSH_HOST_KEY_CHECK_CHECKSUM: &str = "bd2349e5405af080b76ea59c423c07dcb304a37caeaa0944751b410b28ee551afd81aadada4a20740db0bb941850a8a0";
    // SHA-384 of 0163_artifact_versions_expected_size_bytes.sql.
    const APPLIED_ARTIFACT_VERSIONS_EXPECTED_SIZE_BYTES_CHECKSUM: &str = "3060b927cf9f057a1e956e0626dd2550858c97e735e4f7a594af46fb0214dd82ae409f291717f53113913cd5acb56744";
    // SHA-384 of 0164_organization_suspension_reason.sql.
    const APPLIED_ORGANIZATION_SUSPENSION_REASON_CHECKSUM: &str = "1f9712f593b258b2af9de4761c4b3c427cda7279a25a1e555551d939fbe68f7d5a9ff43bba25e59147dc3f23f8d2f305";
    // SHA-384 of 0165_org_host_spread_node_name.sql (#8536).
    const APPLIED_ORG_HOST_SPREAD_NODE_NAME_CHECKSUM: &str = "d60ac96fe3a33179bad1a7020158a0225eef23ccf52efb8b8c1d148aaf8cd685d7e9a9d6af4f69f845df5038f501168f";
    // SHA-384 of 0166_snapshot_storage_billing.sql.
    const APPLIED_SNAPSHOT_STORAGE_BILLING_CHECKSUM: &str = "33f98b46e2488cefac0f1c96dc46d0978efb5d585f4f2137f4d0e17c51a791f45cc3721bd64cd27784586111821b99eb";
    // SHA-384 of 0167_org_rate_limit_overrides.sql.
    const APPLIED_ORG_RATE_LIMIT_OVERRIDES_CHECKSUM: &str = "5afb35a250f97cbaf4c8b59adc57e44b97e5d09014638ea8cdfab5520c117fdf1852ffa6c9ec20b68e32ad08943e3aac";
    // SHA-384 of 0168_aws_kms_kek_provider.sql (#6706).
    const APPLIED_AWS_KMS_KEK_PROVIDER_CHECKSUM: &str = "1ce7344934c92672aa9176962491e48f89ebcdb6164d7a6482c2b82c40acb3b952593ac563b83d9c9b45fec6cfb1f9c5";
    // SHA-384 of 0169_org_nested_kvm_opt_in.sql.
    const APPLIED_ORG_NESTED_KVM_OPT_IN_CHECKSUM: &str = "e684a94ccf39d596a9f6cd5cbf732a1c706d7b71734e6398a17a319e0cf34625d316f6147e1ed05613dbaa7c945907d2";
    // SHA-384 of 0170_persistent_volumes.sql.
    const APPLIED_PERSISTENT_VOLUMES_CHECKSUM: &str = "89fc32508a0566dd6b1378e29a95de6556e1595e0f0ea72a8a5a7549641361e876b22cb074129343b27db662a48065cd";
    // SHA-384 of 0171_orchestration_jobs.sql.
    const APPLIED_ORCHESTRATION_JOBS_CHECKSUM: &str = "30339dc6f37016a391e149390e9b534c64cbc4cd80ca48b14ab4994d3e744d4cba2dd0cc736451e35c7abbf0cb6a9a13";
    // SHA-384 of 0172_snapshot_storage_rate_default.sql.
    const APPLIED_SNAPSHOT_STORAGE_RATE_DEFAULT_CHECKSUM: &str = "51445eefd6eda6f6be8257598fcca5c65bc789fbc2ca4408734df65dbec6fcd532c2a69fb3c045f2c16a722f97ed01e9";
    // SHA-384 of 0173_hosted_snapshots_r2_disk_backup.sql (#8109).
    const APPLIED_HOSTED_SNAPSHOTS_R2_DISK_BACKUP_CHECKSUM: &str = "c9d3e1ea4222c389cbb32c7c3fdafb27901c685d8f85ba6edaefbcd384323e62e60b17dfb4a3491a72a0ee25092f3005";
    // SHA-384 of 0174_orchestration_jobs_phase4_kinds.sql (#8840).
    const APPLIED_ORCHESTRATION_JOBS_PHASE4_KINDS_CHECKSUM: &str = "8dfee7836b7eb966cd744240212000af5151fa27891d1268a7da52b2ce21a6bec824765704873fb1eb739a756a2138e7";
    // SHA-384 of 0175_nested_kvm_access_requests.sql.
    const APPLIED_NESTED_KVM_ACCESS_REQUESTS_CHECKSUM: &str = "f5e2343e15286d8b4e4fdec3e3363e5ed8dae53fd17b1acce025b104a382c8fc84f07db795294c6226e33b7b4f8dedb8";
    // SHA-384 of 0176_hosted_snapshot_source_image.sql (#9028).
    const APPLIED_HOSTED_SNAPSHOT_SOURCE_IMAGE_CHECKSUM: &str = "d128207b3cd6293efdf5e55905b9d831fb10757f965373fc3bee0ec56578e104a1775421e6613822ee61c1e34874bec8";
    // SHA-384 of 0177_environment_spend_ceiling.sql (#9014).
    const APPLIED_ENVIRONMENT_SPEND_CEILING_CHECKSUM: &str = "57139005b545a2a686bfdf74f1dd291adb147ea384c5d0e41d2d3b6c16bd5b7c79b32f510002d5b90a110ae4a738b6c3";
    // SHA-384 of 0178_aws_bedrock_credentials.sql.
    const APPLIED_AWS_BEDROCK_CREDENTIALS_CHECKSUM: &str = "e986a61d4e8e7e674c0bd850ad73226fbcca230189c106b5bb571b4fc19298c972e3f85aa2e71d325159c5e284e83dbf";
    // SHA-384 of 0179_aws_bedrock_web_identity.sql.
    const APPLIED_AWS_BEDROCK_WEB_IDENTITY_CHECKSUM: &str = "c492e735cf4fba652968ddaad95b7d21fd417e5063ad3abb5537770aa8d1ded95ffb2f1f1086cacdcb95f35477b83cd8";

    // Applying the full embedded migration history from an empty database can
    // exceed the 5s production `MIGRATION_LOCK_TIMEOUT` on loaded CI runners,
    // canceling waiting connections on `pg_advisory_lock` before the first
    // finishes. Keep a bounded timeout here so concurrent startup tests verify
    // advisory-lock serialization; the 5s fast-fail budget is tested below.
    async fn startup(database_url: String) -> anyhow::Result<()> {
        ensure_schema_with_lock_timeout(&database_url, Duration::from_secs(60)).await
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn account_access_disable_and_predecessor_issuance_serialize_in_both_orders()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .connect(&test_db.url)
                .await?;

            for (label, disable_first) in [("issuer-first", false), ("disable-first", true)] {
                let user_id = format!("account-access-concurrent-{label}");
                let session_id = format!("account-access-concurrent-session-{label}");
                let token_hash = if disable_first {
                    "a".repeat(64)
                } else {
                    "b".repeat(64)
                };
                sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                    .bind(&user_id)
                    .bind(format!("{user_id}@example.test"))
                    .execute(&pool)
                    .await?;

                if disable_first {
                    let mut disable = pool.begin().await?;
                    let disable_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                        .fetch_one(&mut *disable)
                        .await?;
                    sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                        .bind(&user_id)
                        .execute(&mut *disable)
                        .await?;

                    let issuer_pool = pool.clone();
                    let issuer_user = user_id.clone();
                    let issuer_session = session_id.clone();
                    let issuer_hash = token_hash.clone();
                    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
                    let issuer = tokio::spawn(async move {
                        let mut tx = issuer_pool.begin().await?;
                        let issuer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut *tx)
                            .await?;
                        let _ = pid_tx.send(issuer_pid);
                        let insert = sqlx::query(
                            "INSERT INTO sessions (id, user_id, token_hash, expires_at) \
                             VALUES ($1, $2, $3, NOW() + interval '1 hour')",
                        )
                        .bind(issuer_session)
                        .bind(issuer_user)
                        .bind(issuer_hash)
                        .execute(&mut *tx)
                        .await;
                        let error_code = insert
                            .as_ref()
                            .err()
                            .and_then(|error| error.as_database_error())
                            .and_then(|error| error.code())
                            .map(|code| code.into_owned());
                        tx.rollback().await?;
                        anyhow::Ok(error_code)
                    });
                    wait_for_lock_blocker(&pool, pid_rx.await?, disable_pid).await?;
                    disable.commit().await?;
                    anyhow::ensure!(
                        issuer.await??.as_deref() == Some("28000"),
                        "predecessor issuer succeeded after disable in {label}"
                    );
                } else {
                    let mut issuer = pool.begin().await?;
                    let issuer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                        .fetch_one(&mut *issuer)
                        .await?;
                    sqlx::query(
                        "INSERT INTO sessions (id, user_id, token_hash, expires_at) \
                         VALUES ($1, $2, $3, NOW() + interval '1 hour')",
                    )
                    .bind(&session_id)
                    .bind(&user_id)
                    .bind(&token_hash)
                    .execute(&mut *issuer)
                    .await?;

                    let disable_pool = pool.clone();
                    let disable_user = user_id.clone();
                    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
                    let disable = tokio::spawn(async move {
                        let mut tx = disable_pool.begin().await?;
                        let disable_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut *tx)
                            .await?;
                        let _ = pid_tx.send(disable_pid);
                        sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                            .bind(disable_user)
                            .execute(&mut *tx)
                            .await?;
                        tx.commit().await?;
                        anyhow::Ok(())
                    });
                    wait_for_lock_blocker(&pool, pid_rx.await?, issuer_pid).await?;
                    issuer.commit().await?;
                    disable.await??;
                }

                let sessions: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
                        .bind(&user_id)
                        .fetch_one(&pool)
                        .await?;
                anyhow::ensure!(
                    sessions == 0,
                    "disable/issuer order retained a session in {label}"
                );
            }
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn account_access_disable_serializes_existing_capability_updates_in_both_orders()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(6)
                .connect(&test_db.url)
                .await?;

            for (capability_index, (capability, update_sql)) in [
                (
                    "session",
                    "UPDATE sessions SET updated_at = NOW() WHERE id = $1",
                ),
                (
                    "api-key-touch",
                    "UPDATE api_keys SET last_used_at = NOW() WHERE id = $1",
                ),
            ]
            .into_iter()
            .enumerate()
            {
                for (order_index, (order, update_first)) in
                    [("update-first", true), ("disable-first", false)]
                        .into_iter()
                        .enumerate()
                {
                    let suffix = format!("{capability_index}-{order_index}");
                    let user_id = format!("account-access-existing-update-user-{suffix}");
                    let organization_id = format!("account-access-update-org-{suffix}");
                    let session_id = format!("account-access-existing-update-session-{suffix}");
                    let api_key_id = format!("account-access-existing-update-api-key-{suffix}");
                    let update_id = if capability == "session" {
                        session_id.clone()
                    } else {
                        api_key_id.clone()
                    };
                    let token_hash = format!("{:064x}", suffix.len());
                    let key_hash = format!("{:064x}", suffix.len() + 1);
                    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                        .bind(&user_id)
                        .bind(format!("{user_id}@example.test"))
                        .execute(&pool)
                        .await?;
                    sqlx::query(
                        "INSERT INTO organizations (id, name, slug, created_by) \
                         VALUES ($1, $2, $3, $4)",
                    )
                    .bind(&organization_id)
                    .bind(format!("Account Access Existing Update {suffix}"))
                    .bind(&organization_id)
                    .bind(&user_id)
                    .execute(&pool)
                    .await?;
                    sqlx::query(
                        "INSERT INTO sessions (id, user_id, token_hash, expires_at) \
                         VALUES ($1, $2, $3, NOW() + interval '1 hour')",
                    )
                    .bind(&session_id)
                    .bind(&user_id)
                    .bind(&token_hash)
                    .execute(&pool)
                    .await?;
                    sqlx::query(
                        "INSERT INTO api_keys (id, user_id, org_id, name, key_hash, key_prefix, scopes) \
                         VALUES ($1, $2, $3, 'Existing update key', $4, $5, ARRAY[]::text[])",
                    )
                    .bind(&api_key_id)
                    .bind(&user_id)
                    .bind(&organization_id)
                    .bind(&key_hash)
                    .bind(format!("update-{suffix}"))
                    .execute(&pool)
                    .await?;

                    if update_first {
                        let mut update = pool.begin().await?;
                        let update_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut *update)
                            .await?;
                        sqlx::query(update_sql)
                            .bind(&update_id)
                            .execute(&mut *update)
                            .await?;

                        let disable_pool = pool.clone();
                        let disable_user = user_id.clone();
                        let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
                        let disable = tokio::spawn(async move {
                            let mut tx = disable_pool.begin().await?;
                            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                                .fetch_one(&mut *tx)
                                .await?;
                            let _ = pid_tx.send(pid);
                            sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                                .bind(disable_user)
                                .execute(&mut *tx)
                                .await?;
                            tx.commit().await?;
                            anyhow::Ok(())
                        });
                        wait_for_lock_blocker(&pool, pid_rx.await?, update_pid).await?;
                        update.commit().await?;
                        disable.await??;
                    } else {
                        let mut disable = pool.begin().await?;
                        let disable_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut *disable)
                            .await?;
                        sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                            .bind(&user_id)
                            .fetch_one(&mut *disable)
                            .await?;
                        if update_waits_on(&pool, update_sql, &update_id, disable_pid).await? {
                            disable.rollback().await?;
                            anyhow::bail!(
                                "ordinary {capability} update waited on the account lock in {order}"
                            );
                        }
                        sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                            .bind(&user_id)
                            .execute(&mut *disable)
                            .await?;
                        disable.commit().await?;
                    }

                    let sessions: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM sessions WHERE user_id = $1",
                    )
                    .bind(&user_id)
                    .fetch_one(&pool)
                    .await?;
                    let api_key_disabled: bool = sqlx::query_scalar(
                        "SELECT disabled_at IS NOT NULL FROM api_keys WHERE id = $1",
                    )
                    .bind(&api_key_id)
                    .fetch_one(&pool)
                    .await?;
                    anyhow::ensure!(
                        sessions == 0 && api_key_disabled,
                        "disablement did not revoke existing {capability} update state in {order}"
                    );
                }
            }

            // Control: a statement that does take the account lock is reported
            // as waiting on it, so the check above cannot pass vacuously.
            let user_id = "account-access-existing-update-user-control";
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, $1 || '@example.test')")
                .bind(user_id)
                .execute(&pool)
                .await?;
            let mut disable = pool.begin().await?;
            let disable_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *disable)
                .await?;
            sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_one(&mut *disable)
                .await?;
            let waited = update_waits_on(
                &pool,
                "SELECT id FROM users WHERE id = $1 FOR KEY SHARE",
                user_id,
                disable_pid,
            )
            .await;
            disable.rollback().await?;
            anyhow::ensure!(waited?, "an account-lock wait was not reported");
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn account_access_transition_guards_avoid_predecessor_deadlocks_in_both_orders()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(8)
                .connect(&test_db.url)
                .await?;
            let client_id = "account-access-transition-client";
            sqlx::query(
                "INSERT INTO oidc_clients (id, name, application_type, auth_method, redirect_uris) \
                 VALUES ($1, 'Account transition guard', 'native', 'none', \
                         ARRAY['https://account-access.example.test/callback'])",
            )
            .bind(client_id)
            .execute(&pool)
            .await?;

            for (label, transition_first) in [
                ("authorization-request-transition-first", true),
                ("authorization-request-disable-first", false),
            ] {
                let user_id = format!("account-access-transition-user-{label}");
                let request_id = format!("account-access-transition-request-{label}");
                sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                    .bind(&user_id)
                    .bind(format!("{user_id}@example.test"))
                    .execute(&pool)
                    .await?;
                sqlx::query(
                    "INSERT INTO oidc_auth_requests (id, client_id, scopes, redirect_uri, expires_at) \
                     VALUES ($1, $2, ARRAY['openid'], \
                             'https://account-access.example.test/callback', \
                             NOW() + interval '10 minutes')",
                )
                .bind(&request_id)
                .bind(client_id)
                .execute(&pool)
                .await?;

                if transition_first {
                    let mut transition = pool.begin().await?;
                    let transition_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                        .fetch_one(&mut *transition)
                        .await?;
                    sqlx::query(
                        "UPDATE oidc_auth_requests \
                         SET user_id = $1, auth_time = NOW(), done = true WHERE id = $2",
                    )
                    .bind(&user_id)
                    .bind(&request_id)
                    .execute(&mut *transition)
                    .await?;

                    let disable_pool = pool.clone();
                    let disable_user = user_id.clone();
                    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
                    let disable = tokio::spawn(async move {
                        let mut tx = disable_pool.begin().await?;
                        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut *tx)
                            .await?;
                        let _ = pid_tx.send(pid);
                        sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                            .bind(disable_user)
                            .execute(&mut *tx)
                            .await?;
                        tx.commit().await?;
                        anyhow::Ok(())
                    });
                    wait_for_lock_blocker(&pool, pid_rx.await?, transition_pid).await?;
                    transition.commit().await?;
                    disable.await??;
                    let retained: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM oidc_auth_requests WHERE user_id = $1",
                    )
                    .bind(&user_id)
                    .fetch_one(&pool)
                    .await?;
                    anyhow::ensure!(
                        retained == 0,
                        "disablement retained predecessor authorization-request state in {label}"
                    );
                } else {
                    let mut disable = pool.begin().await?;
                    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                        .bind(&user_id)
                        .fetch_one(&mut *disable)
                        .await?;
                    let transition_pool = pool.clone();
                    let transition_user = user_id.clone();
                    let transition_request = request_id.clone();
                    let transition = tokio::spawn(async move {
                        let mut tx = transition_pool.begin().await?;
                        let result = sqlx::query(
                            "UPDATE oidc_auth_requests \
                             SET user_id = $1, auth_time = NOW(), done = true WHERE id = $2",
                        )
                        .bind(transition_user)
                        .bind(transition_request)
                        .execute(&mut *tx)
                        .await;
                        let code = result
                            .as_ref()
                            .err()
                            .and_then(|error| error.as_database_error())
                            .and_then(|error| error.code())
                            .map(|code| code.into_owned());
                        tx.rollback().await?;
                        anyhow::Ok(code)
                    });
                    let code = tokio::time::timeout(Duration::from_millis(500), transition)
                        .await
                        .context("predecessor authorization-request transition waited on disablement")???;
                    anyhow::ensure!(
                        code.as_deref() == Some("55P03"),
                        "predecessor authorization-request transition returned {code:?} instead of 55P03"
                    );
                    sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                        .bind(&user_id)
                        .execute(&mut *disable)
                        .await?;
                    disable.commit().await?;
                    let state: (Option<String>, bool) = sqlx::query_as(
                        "SELECT user_id, done FROM oidc_auth_requests WHERE id = $1",
                    )
                    .bind(&request_id)
                    .fetch_one(&pool)
                    .await?;
                    anyhow::ensure!(
                        state == (None, false),
                        "disablement-first authorization-request transition changed state: {state:?}"
                    );
                }

                sqlx::query("DELETE FROM oidc_auth_requests WHERE id = $1")
                    .bind(&request_id)
                    .execute(&pool)
                    .await?;
                sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(&user_id)
                    .execute(&pool)
                    .await?;
            }

            for (label, transition_first) in [
                ("api-key-transition-first", true),
                ("api-key-disable-first", false),
            ] {
                let user_id = format!("account-access-api-key-transition-user-{label}");
                let organization_id = format!("account-access-api-key-transition-org-{label}");
                let organization_slug = format!("account-access-key-{label}");
                let key_id = format!("account-access-api-key-transition-key-{label}");
                let key_hash = if transition_first {
                    "f".repeat(64)
                } else {
                    "e".repeat(64)
                };
                sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                    .bind(&user_id)
                    .bind(format!("{user_id}@example.test"))
                    .execute(&pool)
                    .await?;
                sqlx::query(
                    "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
                )
                .bind(&organization_id)
                .bind(format!("Account access API key transition {label}"))
                .bind(&organization_slug)
                .bind(&user_id)
                .execute(&pool)
                .await?;
                sqlx::query(
                    "INSERT INTO api_keys \
                     (id, user_id, org_id, name, key_hash, key_prefix, scopes, disabled_at) \
                     VALUES ($1, $2, $3, 'Transition key', $4, $5, ARRAY[]::text[], NOW())",
                )
                .bind(&key_id)
                .bind(&user_id)
                .bind(&organization_id)
                .bind(&key_hash)
                .bind(format!("transition-{label}"))
                .execute(&pool)
                .await?;

                if transition_first {
                    let mut transition = pool.begin().await?;
                    let transition_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                        .fetch_one(&mut *transition)
                        .await?;
                    sqlx::query("UPDATE api_keys SET disabled_at = NULL WHERE id = $1")
                        .bind(&key_id)
                        .execute(&mut *transition)
                        .await?;

                    let disable_pool = pool.clone();
                    let disable_user = user_id.clone();
                    let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
                    let disable = tokio::spawn(async move {
                        let mut tx = disable_pool.begin().await?;
                        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                            .fetch_one(&mut *tx)
                            .await?;
                        let _ = pid_tx.send(pid);
                        sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                            .bind(disable_user)
                            .execute(&mut *tx)
                            .await?;
                        tx.commit().await?;
                        anyhow::Ok(())
                    });
                    wait_for_lock_blocker(&pool, pid_rx.await?, transition_pid).await?;
                    transition.commit().await?;
                    disable.await??;
                } else {
                    let mut disable = pool.begin().await?;
                    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                        .bind(&user_id)
                        .fetch_one(&mut *disable)
                        .await?;
                    let transition_pool = pool.clone();
                    let transition_key = key_id.clone();
                    let transition = tokio::spawn(async move {
                        let mut tx = transition_pool.begin().await?;
                        let result = sqlx::query("UPDATE api_keys SET disabled_at = NULL WHERE id = $1")
                            .bind(transition_key)
                            .execute(&mut *tx)
                            .await;
                        let code = result
                            .as_ref()
                            .err()
                            .and_then(|error| error.as_database_error())
                            .and_then(|error| error.code())
                            .map(|code| code.into_owned());
                        tx.rollback().await?;
                        anyhow::Ok(code)
                    });
                    let code = tokio::time::timeout(Duration::from_millis(500), transition)
                        .await
                        .context("predecessor API-key reactivation waited on disablement")???;
                    anyhow::ensure!(
                        code.as_deref() == Some("55P03"),
                        "predecessor API-key reactivation returned {code:?} instead of 55P03"
                    );
                    sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
                        .bind(&user_id)
                        .execute(&mut *disable)
                        .await?;
                    disable.commit().await?;
                }

                let retired: (bool, bool) = sqlx::query_as(
                    "SELECT disabled_at IS NOT NULL, \
                            expires_at IS NOT NULL AND expires_at <= clock_timestamp() \
                     FROM api_keys WHERE id = $1",
                )
                .bind(&key_id)
                .fetch_one(&pool)
                .await?;
                anyhow::ensure!(
                    retired == (true, true),
                    "disablement did not permanently retire predecessor API key in {label}"
                );
                sqlx::query("DELETE FROM api_keys WHERE id = $1")
                    .bind(&key_id)
                    .execute(&pool)
                    .await?;
                sqlx::query("DELETE FROM organizations WHERE id = $1")
                    .bind(&organization_id)
                    .execute(&pool)
                    .await?;
                sqlx::query("DELETE FROM users WHERE id = $1")
                    .bind(&user_id)
                    .execute(&pool)
                    .await?;
            }

            sqlx::query("DELETE FROM oidc_clients WHERE id = $1")
                .bind(client_id)
                .execute(&pool)
                .await?;
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn platform_credentials_schema_fences_owners_names_envelopes_and_generations()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            assert_platform_credential_schema(&pool).await?;
            seed_platform_credential_owners(&pool).await?;
            for (id, user_id, organization_id) in [
                ("user-a", Some("credential-user-a"), None),
                ("user-b", Some("credential-user-b"), None),
                ("org-a", None, Some("credential-org-a")),
                ("org-b", None, Some("credential-org-b")),
            ] {
                // Identical names are valid in different user/org scopes.
                seed_platform_credential(&pool, id, user_id, organization_id, "Work").await?;
                seed_platform_credential_material(&pool, id, 1).await?;
            }
            seed_platform_credential(&pool, "user-extra", Some("credential-user-a"), None, "Other").await?;
            seed_platform_credential(&pool, "org-extra", None, Some("credential-org-a"), "Other").await?;
            for query in [
                "UPDATE platform_credentials SET display_name = 'wOrK' WHERE id = 'user-extra'",
                "UPDATE platform_credentials SET display_name = 'wOrK' WHERE id = 'org-extra'",
            ] {
                assert_platform_credential_rejected(&pool, query, "23505").await?;
            }
            for assignment in [
                "user_id = NULL",
                "organization_id = 'credential-org-a'",
                "authentication_kind = 'unsupported'",
                "status = 'unsupported'",
                "display_name = ''",
                "display_name = repeat('x', 257)",
                "display_name = repeat('é', 129)",
                "account_hint = ''",
                "account_hint = repeat('x', 257)",
                "account_hint = repeat('é', 129)",
                "expires_at_unix = -1",
                "revocation_generation = 0",
                "revocation_generation = -1",
                "material_generation = 0",
                "material_generation = -1",
            ] {
                assert_platform_credential_rejected(
                    &pool,
                    &format!("UPDATE platform_credentials SET {assignment} WHERE id = 'user-a'"),
                    "23514",
                ).await?;
            }
            for assignment in ["user_id = 'absent-user'", "material_generation = 2"] {
                assert_platform_credential_rejected(
                    &pool,
                    &format!("UPDATE platform_credentials SET {assignment} WHERE id = 'user-a'"),
                    "23503",
                ).await?;
            }
            for column in [
                "id", "provider", "authentication_kind", "display_name", "status",
                "revocation_generation", "material_generation", "created_at", "updated_at",
            ] {
                assert_platform_credential_rejected(
                    &pool,
                    &format!("UPDATE platform_credentials SET {column} = NULL WHERE id = 'user-a'"),
                    "23502",
                ).await?;
            }
            assert_platform_credential_rejected(
                &pool,
                "UPDATE platform_credentials SET organization_id = 'absent-org' WHERE id = 'org-a'",
                "23503",
            ).await?;
            for kind in ["oauth", "api_key", "access_token", "github_app"] {
                sqlx::query("UPDATE platform_credentials SET authentication_kind = $1 WHERE id = 'user-a'")
                    .bind(kind).execute(&pool).await?;
            }
            for status in ["active", "expired", "refresh_failed", "revoked"] {
                sqlx::query("UPDATE platform_credentials SET status = $1 WHERE id = 'user-a'")
                    .bind(status).execute(&pool).await?;
            }
            sqlx::query("UPDATE platform_credentials SET expires_at_unix = 0 WHERE id = 'user-a'")
                .execute(&pool).await?;
            sqlx::query("UPDATE platform_credentials SET expires_at_unix = NULL WHERE id = 'user-a'")
                .execute(&pool).await?;
            sqlx::query(
                "UPDATE platform_credentials SET display_name = repeat('é', 128), \
                 account_hint = repeat('é', 128) WHERE id = 'user-a'",
            ).execute(&pool).await?;

            for assignment in [
                "material_generation = 0",
                "kek_provider = 'unsupported'",
                "key_version = 0",
                "key_version = -1",
                "key_version = 4294967296",
                "wrapped_dek = decode('', 'hex')",
                "wrapped_dek = decode(repeat('00', 65537), 'hex')",
                "wrapped_format = 0",
                "wrapped_format = 2",
                "ciphertext = decode(repeat('00', 15), 'hex')",
                "ciphertext = decode(repeat('00', 1048593), 'hex')",
                "nonce = decode(repeat('00', 11), 'hex')",
                "nonce = decode(repeat('00', 13), 'hex')",
                "format = 0",
                "format = 2",
            ] {
                assert_platform_credential_rejected(
                    &pool,
                    &format!("UPDATE platform_credential_material SET {assignment} WHERE credential_id = 'user-a'"),
                    "23514",
                ).await?;
            }
            for assignment in ["material_generation = 2", "credential_id = 'absent-credential'"] {
                assert_platform_credential_rejected(
                    &pool,
                    &format!("UPDATE platform_credential_material SET {assignment} WHERE credential_id = 'user-a'"),
                    "23503",
                ).await?;
            }
            for column in [
                "credential_id", "material_generation", "kek_provider", "key_name", "key_version",
                "wrapped_dek", "wrapped_format", "ciphertext", "nonce", "format",
            ] {
                assert_platform_credential_rejected(
                    &pool,
                    &format!("UPDATE platform_credential_material SET {column} = NULL WHERE credential_id = 'user-a'"),
                    "23502",
                ).await?;
            }
            assert_platform_credential_rejected(
                &pool,
                "INSERT INTO platform_credential_material SELECT * \
                 FROM platform_credential_material WHERE credential_id = 'user-a'",
                "23505",
            ).await?;
            sqlx::query(
                "UPDATE platform_credential_material SET key_version = 4294967295, \
                 wrapped_dek = decode(repeat('00', 65536), 'hex'), \
                 ciphertext = decode(repeat('00', 1048592), 'hex') WHERE credential_id = 'user-a'",
            ).execute(&pool).await?;

            // A failed or cancelled replacement must retain the old complete
            // pair; the successful sequence needs no deferred FK or trigger.
            let mut replacement = pool.begin().await?;
            sqlx::query("DELETE FROM platform_credential_material WHERE credential_id = 'user-b'")
                .execute(&mut *replacement).await?;
            sqlx::query("UPDATE platform_credentials SET material_generation = 2 WHERE id = 'user-b'")
                .execute(&mut *replacement).await?;
            replacement.rollback().await?;
            let generations: (i64, i64) = sqlx::query_as(
                "SELECT c.material_generation, m.material_generation FROM platform_credentials c \
                 JOIN platform_credential_material m ON m.credential_id = c.id WHERE c.id = 'user-b'",
            ).fetch_one(&pool).await?;
            anyhow::ensure!(generations == (1, 1), "rolled-back replacement changed stored generations");
            let mut replacement = pool.begin().await?;
            sqlx::query("DELETE FROM platform_credential_material WHERE credential_id = 'user-b'")
                .execute(&mut *replacement).await?;
            sqlx::query("UPDATE platform_credentials SET material_generation = 2 WHERE id = 'user-b'")
                .execute(&mut *replacement).await?;
            sqlx::query(
                "INSERT INTO platform_credential_material \
                 (credential_id, material_generation, kek_provider, key_name, key_version, \
                  wrapped_dek, wrapped_format, ciphertext, nonce, format) \
                 VALUES ('user-b', 2, 'openbao-transit', 'credential-key', 1, \
                         decode('01', 'hex'), 1, decode(repeat('00', 16), 'hex'), \
                         decode(repeat('00', 12), 'hex'), 1)",
            ).execute(&mut *replacement).await?;
            replacement.commit().await?;
            let generations: (i64, i64) = sqlx::query_as(
                "SELECT c.material_generation, m.material_generation FROM platform_credentials c \
                 JOIN platform_credential_material m ON m.credential_id = c.id WHERE c.id = 'user-b'",
            ).fetch_one(&pool).await?;
            anyhow::ensure!(generations == (2, 2));

            // Explicit credential deletion and both owner cascades remove
            // ciphertext without touching another owner's records.
            sqlx::query("DELETE FROM platform_credentials WHERE id = 'user-a'").execute(&pool).await?;
            sqlx::query("DELETE FROM organizations WHERE id = 'credential-org-a'").execute(&pool).await?;
            sqlx::query("DELETE FROM users WHERE id = 'credential-user-b'").execute(&pool).await?;
            let remaining: Vec<String> = sqlx::query_scalar("SELECT id FROM platform_credentials ORDER BY id")
                .fetch_all(&pool).await?;
            let remaining_material: Vec<String> = sqlx::query_scalar(
                "SELECT credential_id FROM platform_credential_material ORDER BY credential_id",
            ).fetch_all(&pool).await?;
            anyhow::ensure!(remaining == ["org-b", "user-extra"]);
            anyhow::ensure!(remaining_material == ["org-b"]);
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn tenant_secret_writer_fence_rejects_omitted_version_before_on_conflict()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            seed_test_tenant_secret_dek(&pool, "current-user-dek", "user", "current-user").await?;

            sqlx::query(
                "INSERT INTO tenant_secrets \
                 (path, key, dek_id, scope, scope_id, ciphertext, nonce, format, \
                  storage_contract_version) \
                 VALUES ('/users/current-user', 'SSH_PRIVATE_KEY', 'current-user-dek', \
                         'user', 'current-user', decode(repeat('11', 16), 'hex'), \
                         decode(repeat('22', 12), 'hex'), 1, 1)",
            )
            .execute(&pool)
            .await?;

            let old_upsert = sqlx::query(
                "INSERT INTO tenant_secrets \
                 (path, key, dek_id, scope, scope_id, ciphertext, nonce, format) \
                 VALUES ('/users/current-user', 'SSH_PRIVATE_KEY', 'current-user-dek', \
                         'user', 'current-user', decode(repeat('33', 16), 'hex'), \
                         decode(repeat('44', 12), 'hex'), 1) \
                 ON CONFLICT (path, key) DO UPDATE SET \
                   dek_id = EXCLUDED.dek_id, scope = EXCLUDED.scope, \
                   scope_id = EXCLUDED.scope_id, ciphertext = EXCLUDED.ciphertext, \
                   nonce = EXCLUDED.nonce, format = EXCLUDED.format, updated_at = now()",
            )
            .execute(&pool)
            .await
            .expect_err("an omitted-version ON CONFLICT candidate must fail its check first");
            assert_storage_contract_violation(&old_upsert)?;

            let unchanged: (Vec<u8>, i16) = sqlx::query_as(
                "SELECT ciphertext, storage_contract_version FROM tenant_secrets \
                 WHERE path = '/users/current-user' AND key = 'SSH_PRIVATE_KEY'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                unchanged == (vec![0x11; 16], 1),
                "rejected omitted-version upsert changed stored ciphertext or version"
            );

            sqlx::query(
                "INSERT INTO tenant_secrets \
                 (path, key, dek_id, scope, scope_id, ciphertext, nonce, format, \
                  storage_contract_version) \
                 VALUES ('/users/current-user', 'SSH_PRIVATE_KEY', 'current-user-dek', \
                         'user', 'current-user', decode(repeat('55', 16), 'hex'), \
                         decode(repeat('66', 12), 'hex'), 1, 1) \
                 ON CONFLICT (path, key) DO UPDATE SET \
                   dek_id = EXCLUDED.dek_id, scope = EXCLUDED.scope, \
                   scope_id = EXCLUDED.scope_id, ciphertext = EXCLUDED.ciphertext, \
                   nonce = EXCLUDED.nonce, format = EXCLUDED.format, updated_at = now()",
            )
            .execute(&pool)
            .await?;
            let current: (Vec<u8>, i16) = sqlx::query_as(
                "SELECT ciphertext, storage_contract_version FROM tenant_secrets \
                 WHERE path = '/users/current-user' AND key = 'SSH_PRIVATE_KEY'",
            )
            .fetch_one(&pool)
            .await?;
            let current_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM tenant_secrets \
                 WHERE path = '/users/current-user' AND key = 'SSH_PRIVATE_KEY'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                current_count == 1 && current == (vec![0x55; 16], 1),
                "explicit current insert/upsert did not preserve the writer contract: {current:?}"
            );
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    async fn assert_platform_credential_schema(pool: &PgPool) -> anyhow::Result<()> {
        for (table, expected) in [
            (
                "platform_credentials",
                &[
                    "id",
                    "user_id",
                    "organization_id",
                    "provider",
                    "authentication_kind",
                    "display_name",
                    "account_hint",
                    "status",
                    "expires_at_unix",
                    "revocation_generation",
                    "material_generation",
                    "created_at",
                    "updated_at",
                    "ssh_public_key",
                    "ssh_fingerprint",
                    "registry_binding",
                    "bound_binding",
                ][..],
            ),
            (
                "platform_credential_material",
                &[
                    "credential_id",
                    "material_generation",
                    "kek_provider",
                    "key_name",
                    "key_version",
                    "wrapped_dek",
                    "wrapped_format",
                    "ciphertext",
                    "nonce",
                    "format",
                ][..],
            ),
        ] {
            let columns: Vec<String> = sqlx::query_scalar(
                "SELECT column_name FROM information_schema.columns \
                 WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
            )
            .bind(table)
            .fetch_all(pool)
            .await?;
            anyhow::ensure!(
                columns == expected,
                "{table} columns changed; metadata must contain neither envelope nor protected reference"
            );
        }
        let material_fk: (String, bool, bool) = sqlx::query_as(
            "SELECT pg_get_constraintdef(oid), condeferrable, condeferred \
             FROM pg_catalog.pg_constraint \
             WHERE conrelid = 'public.platform_credential_material'::regclass \
               AND conname = 'platform_credential_material_generation_fkey'",
        )
        .fetch_one(pool)
        .await?;
        anyhow::ensure!(
            material_fk == (
                "FOREIGN KEY (credential_id, material_generation) REFERENCES platform_credentials(id, material_generation) ON DELETE CASCADE".to_owned(),
                false,
                false,
            ),
            "protected material lost its immediate metadata-generation foreign key"
        );
        Ok(())
    }

    async fn seed_platform_credential_owners(pool: &PgPool) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO users (id, email) VALUES \
             ('credential-user-a', 'credential-a@example.test'), \
             ('credential-user-b', 'credential-b@example.test')",
        )
        .execute(pool)
        .await?;
        // Both organizations belong to user A so deletion of user B isolates
        // the user cascade from the independent organization-cascade proof.
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES \
             ('credential-org-a', 'Credential A', 'credential-a', 'credential-user-a'), \
             ('credential-org-b', 'Credential B', 'credential-b', 'credential-user-a')",
        )
        .execute(pool)
        .await?;
        Ok(())
    }

    async fn seed_platform_credential(
        pool: &PgPool,
        id: &str,
        user_id: Option<&str>,
        organization_id: Option<&str>,
        display_name: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO platform_credentials \
             (id, user_id, organization_id, provider, authentication_kind, display_name, \
              status, revocation_generation, material_generation) \
             VALUES ($1, $2, $3, 'openai', 'oauth', $4, 'active', 1, 1)",
        )
        .bind(id)
        .bind(user_id)
        .bind(organization_id)
        .bind(display_name)
        .execute(pool)
        .await?;
        Ok(())
    }

    async fn seed_platform_credential_material(
        pool: &PgPool,
        id: &str,
        generation: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO platform_credential_material \
             (credential_id, material_generation, kek_provider, key_name, key_version, \
              wrapped_dek, wrapped_format, ciphertext, nonce, format) \
             VALUES ($1, $2, 'openbao-transit', 'credential-key', 1, decode('01', 'hex'), \
                     1, decode(repeat('00', 16), 'hex'), decode(repeat('00', 12), 'hex'), 1)",
        )
        .bind(id)
        .bind(generation)
        .execute(pool)
        .await?;
        Ok(())
    }

    async fn assert_platform_credential_rejected(
        pool: &PgPool,
        query: &str,
        expected_code: &str,
    ) -> anyhow::Result<()> {
        let error = sqlx::query(sqlx::AssertSqlSafe(query))
            .execute(pool)
            .await
            .expect_err("invalid synthetic credential storage must be rejected");
        let code = error.as_database_error().and_then(|error| error.code());
        anyhow::ensure!(
            code.as_deref() == Some(expected_code),
            "credential constraint returned SQLSTATE {code:?}, expected {expected_code}"
        );
        Ok(())
    }

    async fn seed_test_tenant_secret_dek(
        pool: &PgPool,
        dek_id: &str,
        scope: &str,
        scope_id: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO tenant_secret_deks \
             (dek_id, scope, scope_id, provider, key_name, key_version, wrapped_dek) \
             VALUES ($1, $2, $3, 'openbao-transit', 'tenant-dek', 1, \
                     'vault:v1:generated')",
        )
        .bind(dek_id)
        .bind(scope)
        .bind(scope_id)
        .execute(pool)
        .await?;
        Ok(())
    }

    fn assert_storage_contract_violation(error: &sqlx::Error) -> anyhow::Result<()> {
        let constraint = error
            .as_database_error()
            .and_then(|database_error| database_error.constraint());
        anyhow::ensure!(
            constraint == Some("tenant_secrets_storage_contract_version_check"),
            "old tenant-secret writer failed for the wrong reason: {error}"
        );
        Ok(())
    }

    #[test]
    fn the_embedded_history_is_the_pinned_baseline_and_its_successors() -> anyhow::Result<()> {
        let migrations: Vec<_> = MIGRATOR.iter().collect();
        let pinned = [
            (1, APPLIED_BASELINE_CHECKSUM),
            (2, APPLIED_ENVIRONMENT_MESH_CHECKSUM),
            (3, APPLIED_DEFAULT_ACCESS_PROFILE_CHECKSUM),
            (4, APPLIED_ENVIRONMENT_QUOTA_DEFAULTS_CHECKSUM),
            (5, APPLIED_ORGANIZATION_CONFIDENTIAL_CHECKSUM),
            (6, APPLIED_BILLING_RATE_CARDS_CHECKSUM),
            (7, APPLIED_ACCOUNT_DELETION_CHECKSUM),
            (8, APPLIED_ORGANIZATION_DEDICATED_CPU_CHECKSUM),
            (9, APPLIED_HOSTED_SNAPSHOTS_CHECKSUM),
            (10, APPLIED_ENVIRONMENT_SOURCE_SNAPSHOT_CHECKSUM),
            (11, APPLIED_ENVIRONMENT_ERROR_CODE_CHECKSUM),
            (12, APPLIED_SIGNUP_CREDIT_SETTING_CHECKSUM),
            (13, APPLIED_FEEDBACK_CHECKSUM),
            (14, APPLIED_USER_CLI_SIGN_IN_CHECKSUM),
            (15, APPLIED_HOSTS_CHECKSUM),
            (16, APPLIED_OAUTH_SIGN_IN_CHECKSUM),
            (17, APPLIED_RESERVE_LEGAL_PAGE_SLUGS_CHECKSUM),
            (18, APPLIED_CONFIDENTIAL_ACTIVATION_SLOTS_CHECKSUM),
            (19, APPLIED_RESEND_VERIFICATION_PURPOSE_CHECKSUM),
            (20, APPLIED_OIDC_CONSUMED_REFRESH_TOKENS_CHECKSUM),
            (21, APPLIED_ORG_INVITATION_EMAILS_CHECKSUM),
            (22, APPLIED_RATE_LIMIT_SETTINGS_CHECKSUM),
            (23, APPLIED_INVITE_ONLY_SIGN_UP_CHECKSUM),
            (24, APPLIED_ACCOUNT_DELETION_INITIATOR_CHECKSUM),
            (25, APPLIED_NETWORK_POLICIES_CHECKSUM),
            (26, APPLIED_HOST_OPERATIONS_CHECKSUM),
            (27, APPLIED_ACCOUNT_SUSPENSION_CHECKSUM),
            (28, APPLIED_CW_RUNTIME_RESOLUTION_CHECKSUM),
            (29, APPLIED_CREDIT_CHANGES_CHECKSUM),
            (30, APPLIED_SANDBOX_EGRESS_CHECKSUM),
            (31, APPLIED_CREDIT_LEDGER_OUTLIVES_ORGANIZATION_CHECKSUM),
            (32, APPLIED_PLATFORM_INTERCEPTION_CAS_CHECKSUM),
            (33, APPLIED_EGRESS_LOCKDOWN_REFUSAL_CHECKSUM),
            (34, APPLIED_OIDC_AUTH_REQUEST_PROMPT_MAX_AGE_CHECKSUM),
            (35, APPLIED_CREDENTIAL_REVOCATIONS_CHECKSUM),
            (36, APPLIED_INVITATION_LINK_CHECKSUM),
            (37, APPLIED_REFRESH_RATE_LIMITED_CHECKSUM),
            (38, APPLIED_PLATFORM_PLACEHOLDER_KEYS_CHECKSUM),
            (39, APPLIED_FEEDBACK_NOTICES_CHECKSUM),
            (40, APPLIED_FEEDBACK_REPLY_EMAIL_CHECKSUM),
            (41, APPLIED_ENVIRONMENT_IDLE_STOP_CHECKSUM),
            (42, APPLIED_WORKSPACE_BINDING_INTERCEPTION_CHECKSUM),
            (43, APPLIED_CREDENTIAL_NAMES_PER_PROVIDER_CHECKSUM),
            (44, APPLIED_ORGANIZATION_SYSTEMD_ENVIRONMENTS_CHECKSUM),
            (45, APPLIED_LIVE_CHANGES_CHECKSUM),
            (46, APPLIED_BILLING_RATE_CARD_STORAGE_CHECKSUM),
            (47, APPLIED_ENVIRONMENT_SYSTEMD_RUNTIME_PROFILE_CHECKSUM),
            (48, APPLIED_ENVIRONMENT_UNPLANNED_RESTART_CHECKSUM),
            (49, APPLIED_LEASE_OWNER_INCARNATION_CHECKSUM),
            (50, APPLIED_SANDBOX_IDENTITY_CHECKSUM),
            (51, APPLIED_PLATFORM_LOCAL_PLACEHOLDER_ROOTS_CHECKSUM),
            (52, APPLIED_SANDBOX_POD_INTERCEPTION_TRUST_CHECKSUM),
            (53, APPLIED_NETWORK_POLICY_WEB_CHECKSUM),
            (54, APPLIED_MEMBERSHIP_REVOCATIONS_CHECKSUM),
            (55, APPLIED_SANDBOX_AUDIT_LOG_CHECKSUM),
            (56, APPLIED_ENVIRONMENT_RUNTIME_PROFILE_CHECKSUM),
            (57, APPLIED_OAUTH_SIGN_IN_ID_CHECKSUM),
            (58, APPLIED_OIDC_USER_TOKENS_CHECKSUM),
            (59, APPLIED_ENVIRONMENT_IDLE_SUSPEND_CHECKSUM),
            (60, APPLIED_BINDING_USER_TOKEN_CONFIRMATION_CHECKSUM),
            (61, APPLIED_BILLING_SESSION_PAUSE_CHECKSUM),
            (62, APPLIED_STANDARD_HIBERNATE_CHECKSUM),
            (63, APPLIED_BILLING_PLANS_AND_ONBOARDING_CHECKSUM),
            (64, APPLIED_ORGANIZATION_AGENT_CHAT_CHECKSUM),
            (65, APPLIED_PLATFORM_AGENT_AGY_CHECKSUM),
            (66, APPLIED_TENANT_SECRET_LOCAL_KEYRING_CHECKSUM),
            (67, APPLIED_SECRET_BINDINGS_CHECKSUM),
            (68, APPLIED_HOST_ENVIRONMENT_SSH_HOST_KEYS_CHECKSUM),
            (69, APPLIED_SANDBOX_POD_FRONT_DOOR_HOSTS_CHECKSUM),
            (70, APPLIED_FIRST_BIND_BOUND_SECRETS_CHECKSUM),
            (71, APPLIED_ORGANIZATION_AUTOMATIONS_CHECKSUM),
            (72, APPLIED_WORKSPACE_BINDING_LIVE_HOTSYNC_CHECKSUM),
            (73, APPLIED_AUTOMATIONS_CHECKSUM),
            (74, APPLIED_SECRET_PROJECT_ENVIRONMENTS_CHECKSUM),
            (75, APPLIED_NULLABLE_ENVIRONMENT_PRESET_ID_CHECKSUM),
            (76, APPLIED_ENVIRONMENT_RESTART_PENDING_CAUSE_CHECKSUM),
            (77, APPLIED_NODE_MAINTENANCE_HIBERNATE_CHECKSUM),
            (78, APPLIED_SETUP_OWNER_WORKFLOW_RUN_CHECKSUM),
            (79, APPLIED_CLOUD_ACTIVATION_CHECKSUM),
            (80, APPLIED_ENVIRONMENT_LABELS_CHECKSUM),
            (81, APPLIED_API_KEY_PERMISSIONS_CHECKSUM),
            (82, APPLIED_ORGANIZATION_GVISOR_CHECKSUM),
            (83, APPLIED_TAILSCALE_CONNECTIONS_CHECKSUM),
            (84, APPLIED_PLATFORM_AGENT_PI_CHECKSUM),
            (85, APPLIED_ORGANIZATION_ASSISTANT_CHANNELS_CHECKSUM),
            (86, APPLIED_HIBERNATE_INTERCEPTION_CA_CHECKSUM),
            (87, APPLIED_ORGANIZATION_TAILSCALE_CHECKSUM),
            (88, APPLIED_LIVE_SLEEP_CHANGES_CHECKSUM),
            (89, APPLIED_ENVIRONMENT_INBOUND_CHANNELS_CHECKSUM),
            (90, APPLIED_INTERCEPTION_CA_KEK_REWRAP_CHECKSUM),
            (91, APPLIED_REGISTRY_CREDENTIALS_CHECKSUM),
            (92, APPLIED_DIRECT_WARM_POOL_SLOTS_CHECKSUM),
            (93, APPLIED_ENABLE_AGENT_CHAT_DEFAULT_CHECKSUM),
            (94, APPLIED_ENVIRONMENT_VISIBILITY_CHECKSUM),
            (95, APPLIED_BOUND_CREDENTIALS_CHECKSUM),
            (96, APPLIED_SANDBOX_RESTART_NOTICES_CHECKSUM),
            (97, APPLIED_HOSTED_SNAPSHOT_LIVE_CHECKPOINT_CHECKSUM),
            (98, APPLIED_DETACH_DELETED_CREDENTIAL_FROM_PROFILES_CHECKSUM),
            (99, APPLIED_HOSTED_CHECKPOINTS_AND_RESTORES_CHECKSUM),
            (100, APPLIED_SENDBLUE_PHONE_PAIRING_CHECKSUM),
            (101, APPLIED_CHECKPOINT_RESTORE_INTERCEPTION_CA_CHECKSUM),
            (102, APPLIED_FIX_SENDBLUE_LOCK_OWNER_ORG_ID_CHECKSUM),
            (103, APPLIED_ORGANIZATION_HAS_PAYMENT_METHOD_CHECKSUM),
            (104, APPLIED_SENDBLUE_CONFIRMATION_CHECKSUM),
            (105, APPLIED_BILLING_PLAN_ULTRA_CHECKSUM),
            (106, APPLIED_SIGNUP_CREDIT_DEFAULT_20_USD_CHECKSUM),
            (107, APPLIED_BILLING_PLAN_PAYG_PRO_DISK_120_CHECKSUM),
            (108, APPLIED_MESH_PEER_MESSAGING_CHECKSUM),
            (109, APPLIED_BILLING_RATE_CARD_GVISOR_MULTIPLIER_CHECKSUM),
            (110, APPLIED_HOST_CREDENTIAL_BRIDGE_ADMISSION_CHECKSUM),
            (111, APPLIED_BLANK_PVC_SLOTS_CHECKSUM),
            (112, APPLIED_BROWSER_SESSIONS_CHECKSUM),
            (113, APPLIED_GOOGLE_ADS_CONVERSIONS_CHECKSUM),
            (114, APPLIED_OCI_IMAGE_CACHE_ENTRIES_CHECKSUM),
            (115, APPLIED_BILLING_PLAN_RATE_LIMITS_CHECKSUM),
            (116, APPLIED_USER_PREFERRED_LOCALE_CHECKSUM),
            (117, APPLIED_ORCHESTRATION_MULTI_REPLICA_CHECKSUM),
            (118, APPLIED_SANDBOX_SPAWN_ANCESTRY_CHECKSUM),
            (119, APPLIED_HOST_BRIDGE_STARTING_CHECKSUM),
            (120, APPLIED_CONFIDENTIAL_POD_ATTESTATIONS_CHECKSUM),
            (121, APPLIED_IDENTITY_GROUP_GRANTS_CHECKSUM),
            (122, APPLIED_SNAPSHOT_STANDBY_PVCS_CHECKSUM),
            (123, APPLIED_ENVIRONMENT_REGION_CELL_CHECKSUM),
            (124, APPLIED_BUILD_CACHE_CHECKSUM),
            (125, APPLIED_ALLOW_DELETE_BOUND_CREDENTIAL_CHECKSUM),
            (126, APPLIED_MESH_ORCHESTRATION_MAILBOX_CURSORS_CHECKSUM),
            (127, APPLIED_ENVIRONMENT_RESTART_CAUSE_VARIANTS_CHECKSUM),
            (128, APPLIED_WARM_POOL_SLOTS_ROLLOUT_FAMILY_CHECKSUM),
            (129, APPLIED_SANDBOX_SUSPENSION_NOTICES_CHECKSUM),
            (130, APPLIED_ENVIRONMENT_IDLE_STOP_WARNING_CHECKSUM),
            (131, APPLIED_MIGRATE_HIBERNATE_REASON_CHECKSUM),
            (132, APPLIED_NODE_MAINTENANCE_EVACUATION_CHECKSUM),
            (133, APPLIED_RESERVED_CPU_AND_TIER_PRICING_CHECKSUM),
            (134, APPLIED_STANDARD_BLOCK_STORAGE_LAYOUT_CHECKSUM),
            (135, APPLIED_ARTIFACTS_CHECKSUM),
            (136, APPLIED_MESH_REX_HUB_CHECKSUM),
            (137, APPLIED_CONFIDENTIAL_ATTESTED_BINDING_CHECKSUM),
            (138, APPLIED_ORG_OTEL_EXPORT_CHECKSUM),
            (139, APPLIED_OCI_IMAGE_CACHE_BLUE_GREEN_CHECKSUM),
            (140, APPLIED_WARM_POOL_SLOT_STORAGE_LAYOUT_CHECKSUM),
            (141, APPLIED_CHECKPOINT_RAM_BLOBS_PURPOSE_CHECKSUM),
            (142, APPLIED_BILLING_TOP_UP_CLAIM_LEASE_CHECKSUM),
            (143, APPLIED_ENVIRONMENT_IMPORTS_CHECKSUM),
            (144, APPLIED_STRIPE_WEBHOOK_EVENT_LEASE_CHECKSUM),
            (145, APPLIED_HOSTED_SNAPSHOT_STORAGE_LAYOUT_CHECKSUM),
            (146, APPLIED_OCI_CACHE_AND_CHECKPOINT_STORAGE_NODE_CHECKSUM),
            (147, APPLIED_CHECKPOINT_RAM_BLOBS_GC_BACKOFF_CHECKSUM),
            (148, APPLIED_BLANK_PVC_WARM_POOL_SLOT_CLAIM_CHECKSUM),
            (149, APPLIED_ORG_QUOTA_USAGE_BUCKETS_CHECKSUM),
            (150, APPLIED_METAL_V2_RUNTIME_PROFILE_CHECKSUM),
            (151, APPLIED_DEFER_ORG_QUOTA_USAGE_BUCKETS_TRIGGER_CHECKSUM),
            (152, APPLIED_ORG_MESH_INBOX_CHECKSUM),
            (153, APPLIED_MARKETING_OPT_IN_AND_AUDIENCE_SYNC_CHECKSUM),
            (154, APPLIED_ADMIN_OPERATIONAL_NOTICES_CHECKSUM),
            (155, APPLIED_ENVIRONMENT_DESKTOP_WALLPAPER_CHECKSUM),
            (156, APPLIED_SIGNUP_CREDIT_3_USD_AND_CARD_BONUS_CHECKSUM),
            (157, APPLIED_ENVIRONMENT_CACHE_SCOPE_CHECKSUM),
            (158, APPLIED_CACHE_STORAGE_BILLING_CHECKSUM),
            (159, APPLIED_ORG_OTEL_EXPORT_FEATURE_GATE_CHECKSUM),
            (160, APPLIED_METAL_V2_CONFIDENTIAL_RUNTIME_PROFILE_CHECKSUM),
            (161, APPLIED_ORG_USAGE_DISCOUNT_CHECKSUM),
            (162, APPLIED_HOST_ENVIRONMENTS_SSH_HOST_KEY_CHECK_CHECKSUM),
            (163, APPLIED_ARTIFACT_VERSIONS_EXPECTED_SIZE_BYTES_CHECKSUM),
            (164, APPLIED_ORGANIZATION_SUSPENSION_REASON_CHECKSUM),
            (165, APPLIED_ORG_HOST_SPREAD_NODE_NAME_CHECKSUM),
            (166, APPLIED_SNAPSHOT_STORAGE_BILLING_CHECKSUM),
            (167, APPLIED_ORG_RATE_LIMIT_OVERRIDES_CHECKSUM),
            (168, APPLIED_AWS_KMS_KEK_PROVIDER_CHECKSUM),
            (169, APPLIED_ORG_NESTED_KVM_OPT_IN_CHECKSUM),
            (170, APPLIED_PERSISTENT_VOLUMES_CHECKSUM),
            (171, APPLIED_ORCHESTRATION_JOBS_CHECKSUM),
            (172, APPLIED_SNAPSHOT_STORAGE_RATE_DEFAULT_CHECKSUM),
            (173, APPLIED_HOSTED_SNAPSHOTS_R2_DISK_BACKUP_CHECKSUM),
            (174, APPLIED_ORCHESTRATION_JOBS_PHASE4_KINDS_CHECKSUM),
            (175, APPLIED_NESTED_KVM_ACCESS_REQUESTS_CHECKSUM),
            (176, APPLIED_HOSTED_SNAPSHOT_SOURCE_IMAGE_CHECKSUM),
            (177, APPLIED_ENVIRONMENT_SPEND_CEILING_CHECKSUM),
            (178, APPLIED_AWS_BEDROCK_CREDENTIALS_CHECKSUM),
            (179, APPLIED_AWS_BEDROCK_WEB_IDENTITY_CHECKSUM),
        ];
        anyhow::ensure!(
            migrations.len() == pinned.len(),
            "every accepted migration is pinned"
        );
        for (migration, (version, checksum)) in migrations.iter().zip(pinned) {
            anyhow::ensure!(migration.version == version);
            anyhow::ensure!(
                format!("{:x}", Sha384::digest(migration.sql.as_str().as_bytes())) == checksum,
                "migration {version} changed after it was accepted"
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn sendblue_platform_lock_owner_checks_pending_and_verified_membership()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(4)
                .connect(&test_db.url)
                .await?;

            sqlx::query("INSERT INTO users (id, email) VALUES ('sb-user-1', 'sb1@example.test')")
                .execute(&pool)
                .await?;
            sqlx::query("INSERT INTO users (id, email) VALUES ('sb-user-2', 'sb2@example.test')")
                .execute(&pool)
                .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by, assistant_channels_enabled) \
                 VALUES ('sb-org-on', 'SB On', 'sb-on', 'sb-user-1', TRUE)",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by, assistant_channels_enabled) \
                 VALUES ('sb-org-off', 'SB Off', 'sb-off', 'sb-user-1', FALSE)",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO org_members (id, org_id, user_id, role) \
                 VALUES ('sb-mem-1', 'sb-org-on', 'sb-user-1', 'owner'), \
                        ('sb-mem-2', 'sb-org-off', 'sb-user-1', 'owner')",
            )
            .execute(&pool)
            .await?;

            // Pending pairing in enabled org returns true for member, false for non-member.
            sqlx::query(
                "INSERT INTO sendblue_phone_pairings \
                    (id, user_id, organization_id, phone_number, code_hash, status, expires_at) \
                 VALUES ('sbp-1', 'sb-user-1', 'sb-org-on', '+15551234567', 'h1', 'pending', NOW() + interval '15 minutes'), \
                        ('sbp-2', 'sb-user-2', 'sb-org-on', '+15550000002', 'h2', 'pending', NOW() + interval '15 minutes'), \
                        ('sbp-3', 'sb-user-1', 'sb-org-off', '+15550000003', 'h3', 'pending', NOW() + interval '15 minutes')",
            )
            .execute(&pool)
            .await?;

            let pending_ok: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('user:sendblue_pending', 'sb-user-1|+15551234567')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(pending_ok, "active org member pending pairing must return true");

            let pending_non_member: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('user:sendblue_pending', 'sb-user-2|+15550000002')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!pending_non_member, "non-member pending pairing must return false");

            let pending_disabled_org: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('user:sendblue_pending', 'sb-user-1|+15550000003')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!pending_disabled_org, "disabled-org pending pairing must return false");

            // Verified phone ownership check follows the same org_members.org_id + feature gate.
            sqlx::query(
                "INSERT INTO verified_messaging_phones (organization_id, user_id, phone_number) \
                 VALUES ('sb-org-on', 'sb-user-1', '+15551234567'), \
                        ('sb-org-on', 'sb-user-2', '+15550000002'), \
                        ('sb-org-off', 'sb-user-1', '+15550000003')",
            )
            .execute(&pool)
            .await?;

            let verified_ok: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('user:sendblue_verified', 'sb-user-1|+15551234567')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(verified_ok, "active org member verified phone must return true");

            let verified_non_member: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('user:sendblue_verified', 'sb-user-2|+15550000002')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!verified_non_member, "non-member verified phone must return false");

            let verified_disabled_org: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('user:sendblue_verified', 'sb-user-1|+15550000003')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!verified_disabled_org, "disabled-org verified phone must return false");

            // Confirmation claim refuses pending pairings, succeeds once for
            // verified pairings, and returns false on replay (at-most-once).
            let claim_pending: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('sendblue:claim_confirmation', 'sbp-1|+15551234567')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!claim_pending, "pending pairing must not claim confirmation");

            sqlx::query(
                "UPDATE sendblue_phone_pairings SET status = 'verified', verified_at = NOW() WHERE id = 'sbp-1'",
            )
            .execute(&pool)
            .await?;

            let claim_first: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('sendblue:claim_confirmation', 'sbp-1|+15551234567')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(claim_first, "verified pairing must claim confirmation once");

            let claim_second: bool = sqlx::query_scalar(
                "SELECT public.codewire_platform_lock_owner('sendblue:claim_confirmation', 'sbp-1|+15551234567')",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(!claim_second, "second confirmation claim must return false");

            Ok(())
        }
        .await;
        test_db.drop().await?;
        result
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn the_baseline_builds_the_accepted_schema_and_a_second_run_is_a_noop()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            let first = applied_migrations(&pool).await?;
            anyhow::ensure!(
                first.len() == 179
                    && first.iter().map(|migration| migration.0).eq(1..=179)
                    && first.iter().all(|migration| migration.2)
            );
            let fingerprint: String = sqlx::query_scalar(include_str!(
                "../tests/data/application_schema_fingerprint.sql"
            ))
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(
                fingerprint == ACCEPTED_APPLICATION_SCHEMA_FINGERPRINT,
                "application schema fingerprint changed: {fingerprint}"
            );
            let plans: i64 = sqlx::query_scalar("SELECT count(*) FROM billing_catalog_plans")
                .fetch_one(&pool)
                .await?;
            anyhow::ensure!(plans > 0, "the baseline must seed the billing catalog");
            pool.close().await;

            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            anyhow::ensure!(applied_migrations(&pool).await? == first);
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn standard_migrator_serializes_concurrent_startups() -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            let (first, second, third, fourth) = tokio::join!(
                startup(test_db.url.clone()),
                startup(test_db.url.clone()),
                startup(test_db.url.clone()),
                startup(test_db.url.clone()),
            );
            first?;
            second?;
            third?;
            fourth?;

            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            let applied = applied_migrations(&pool).await?;
            anyhow::ensure!(
                applied.len()
                    == MIGRATOR
                        .iter()
                        .filter(|m| !m.migration_type.is_down_migration())
                        .count()
            );
            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn standard_migrator_rejects_checksum_drift() -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let version = MIGRATOR
                .iter()
                .next()
                .context("embedded migration history is empty")?
                .version;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            sqlx::query(
                "UPDATE _sqlx_migrations SET checksum = decode('00', 'hex') WHERE version = $1",
            )
            .bind(version)
            .execute(&pool)
            .await?;
            pool.close().await;

            let error = ensure_schema(&test_db.url)
                .await
                .expect_err("modified migration checksum must fail closed");
            anyhow::ensure!(
                format!("{error:#}").contains("previously applied but has been modified")
            );
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn standard_migrator_rejects_dirty_ledger() -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let future = embedded_max_version()? + 1;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            sqlx::query(
                r#"
                INSERT INTO _sqlx_migrations
                    (version, description, success, checksum, execution_time)
                VALUES ($1, 'dirty migration', false, decode('00', 'hex'), 0)
                "#,
            )
            .bind(future)
            .execute(&pool)
            .await?;
            pool.close().await;

            let error = ensure_schema(&test_db.url)
                .await
                .expect_err("dirty migration ledger must fail closed");
            anyhow::ensure!(format!("{error:#}").contains("partially applied"));
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[test]
    fn application_migrator_ignores_newer_applied_migrations() {
        assert!(
            application_migrator().ignore_missing,
            "application migrator must allow N-1 pods and rollbacks against newer databases"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn standard_migrator_allows_n_minus_1_rollback_against_newer_database()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;

            // Simulate an N-1 binary whose embedded migration list stops before the
            // latest migration already applied in `_sqlx_migrations`.
            let all: Vec<_> = application_migrator().iter().cloned().collect();
            anyhow::ensure!(all.len() >= 2, "expected at least 2 migrations");
            let n_minus_1 = Migrator {
                migrations: std::borrow::Cow::Owned(all[..all.len() - 1].to_vec()),
                ignore_missing: application_migrator().ignore_missing,
                locking: application_migrator().locking,
                no_tx: application_migrator().no_tx,
                table_name: application_migrator().table_name.clone(),
                create_schemas: application_migrator().create_schemas.clone(),
            };

            let mut conn = PgConnection::connect(&test_db.url).await?;
            n_minus_1
                .run(&mut conn)
                .await
                .context("N-1 migrator must boot cleanly against an N database")?;
            conn.close().await?;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    #[test]
    fn migration_lock_timeout_defaults_to_five_seconds() {
        assert_eq!(MIGRATION_LOCK_TIMEOUT, Duration::from_secs(5));
        assert_eq!(
            migration_lock_timeout_sql(MIGRATION_LOCK_TIMEOUT),
            "SET lock_timeout = '5s'"
        );
        assert_eq!(
            migration_lock_timeout_sql(Duration::from_millis(200)),
            "SET lock_timeout = '200ms'"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn migration_session_sets_lock_timeout_and_fails_fast_when_blocked() -> anyhow::Result<()>
    {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;

            let mut conn = PgConnection::connect(&test_db.url).await?;
            set_migration_lock_timeout(&mut conn, MIGRATION_LOCK_TIMEOUT).await?;
            let configured: String = sqlx::query_scalar("SHOW lock_timeout")
                .fetch_one(&mut conn)
                .await?;
            anyhow::ensure!(
                configured == "5s",
                "expected migration session lock_timeout = 5s, got {configured}"
            );
            conn.close().await?;

            let pool = PgPoolOptions::new()
                .max_connections(2)
                .connect(&test_db.url)
                .await?;
            let mut blocker = pool.begin().await?;
            sqlx::query("LOCK TABLE _sqlx_migrations IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *blocker)
                .await?;

            let started = std::time::Instant::now();
            let err = ensure_schema_with_lock_timeout(&test_db.url, Duration::from_millis(200))
                .await
                .expect_err("blocked migration must fail fast on lock_timeout");
            let elapsed = started.elapsed();
            anyhow::ensure!(
                elapsed < Duration::from_secs(3),
                "blocked migration took too long to fail: {elapsed:?}"
            );
            let has_lock_timeout_code = err.chain().any(|cause| {
                cause
                    .downcast_ref::<sqlx::Error>()
                    .and_then(|db_err| db_err.as_database_error())
                    .and_then(|db_err| db_err.code())
                    .is_some_and(|code| code == "55P03")
            });
            anyhow::ensure!(
                has_lock_timeout_code || format!("{err:#}").contains("lock timeout"),
                "expected PostgreSQL lock_timeout error (55P03), got: {err:#}"
            );

            blocker.rollback().await?;
            pool.close().await;

            ensure_schema(&test_db.url).await?;
            anyhow::Ok(())
        }
        .await;
        let cleanup = test_db.drop().await;
        result.and(cleanup)
    }

    async fn applied_migrations(
        pool: &PgPool,
    ) -> anyhow::Result<Vec<(i64, String, bool, Vec<u8>)>> {
        Ok(sqlx::query_as(
            r#"
            SELECT version, description, success, checksum
            FROM _sqlx_migrations
            ORDER BY version
            "#,
        )
        .fetch_all(pool)
        .await?)
    }

    fn embedded_max_version() -> anyhow::Result<i64> {
        MIGRATOR
            .iter()
            .map(|migration| migration.version)
            .max()
            .context("embedded migration history is empty")
    }

    struct TestDatabase {
        admin_url: String,
        name: String,
        url: String,
    }

    impl TestDatabase {
        async fn create(admin_url: &str) -> anyhow::Result<Self> {
            static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!("cw_sqlx_migration_{}_{sequence}_{now}", std::process::id());
            let admin = PgPoolOptions::new()
                .max_connections(1)
                .connect(admin_url)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE DATABASE {}",
                quote_ident(&name)
            )))
            .execute(&admin)
            .await?;
            admin.close().await;

            let mut url = url::Url::parse(admin_url)?;
            url.set_path(&name);
            Ok(Self {
                admin_url: admin_url.to_string(),
                name,
                url: url.to_string(),
            })
        }

        async fn drop(self) -> anyhow::Result<()> {
            let admin = PgPoolOptions::new()
                .max_connections(1)
                .connect(&self.admin_url)
                .await?;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                quote_ident(&self.name)
            )))
            .execute(&admin)
            .await?;
            admin.close().await;
            Ok(())
        }
    }

    fn quote_ident(identifier: &str) -> String {
        format!(r#""{}""#, identifier.replace('"', r#""""#))
    }

    /// Bounds only a hang: every lock wait in these tests ends on its event.
    const LOCK_WAIT_HANG_GUARD: Duration = Duration::from_secs(60);

    /// Runs `sql` with `id` in its own transaction and commits it, unless
    /// Postgres reports it waiting on `holder`'s locks; then it returns true,
    /// leaving the statement waiting until `holder` ends. A slow connection,
    /// statement or commit is not a wait on `holder` (#3289).
    async fn update_waits_on(
        pool: &PgPool,
        sql: &'static str,
        id: &str,
        holder: i32,
    ) -> anyhow::Result<bool> {
        let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
        let update_pool = pool.clone();
        let id = id.to_owned();
        let mut update = tokio::spawn(async move {
            let mut tx = update_pool.begin().await?;
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await?;
            let _ = pid_tx.send(pid);
            sqlx::query(sql).bind(id).execute(&mut *tx).await?;
            tx.commit().await?;
            anyhow::Ok(())
        });
        tokio::time::timeout(LOCK_WAIT_HANG_GUARD, async {
            let waiter = tokio::select! {
                biased;
                finished = &mut update => {
                    finished??;
                    return anyhow::Ok(false);
                }
                pid = pid_rx => pid?,
            };
            loop {
                tokio::select! {
                    biased;
                    finished = &mut update => {
                        finished??;
                        return Ok(false);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
                let blocked: bool = sqlx::query_scalar(
                    "SELECT $2::integer = ANY(pg_catalog.pg_blocking_pids($1::integer))",
                )
                .bind(waiter)
                .bind(holder)
                .fetch_one(pool)
                .await?;
                if blocked {
                    return Ok(true);
                }
            }
        })
        .await
        .context("an ordinary update neither finished nor waited on the account lock")?
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn metal_v2_runtime_profile_check_enforces_standard_non_systemd() -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&test_db.url)
                .await?;
            sqlx::raw_sql(
                "INSERT INTO users(id, email) VALUES ('metal-v2-user', 'metal-v2@example.test'); \
                 INSERT INTO organizations(id, name, slug, created_by) \
                 VALUES ('metal-v2-org', 'Metal V2', 'metal-v2-org', 'metal-v2-user');",
            )
            .execute(&pool)
            .await?;

            // Standard, non-systemd metal-v2 sandbox succeeds.
            sqlx::raw_sql(
                "INSERT INTO environments(id, org_id, created_by, type, isolation_tier, runtime_profile, project_spec) \
                 VALUES ('metal-v2-env-ok', 'metal-v2-org', 'metal-v2-user', 'sandbox', 'standard', 'metal-v2', '{}'::jsonb);",
            )
            .execute(&pool)
            .await?;
            let recorded: (String, String) = sqlx::query_as(
                "SELECT isolation_tier, runtime_profile FROM environments WHERE id = 'metal-v2-env-ok'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(recorded == ("standard".into(), "metal-v2".into()));

            // Confidential, non-systemd metal-v2 sandbox succeeds (#8399, migration 0160).
            sqlx::raw_sql(
                "INSERT INTO environments(id, org_id, created_by, type, isolation_tier, runtime_profile, project_spec) \
                 VALUES ('metal-v2-env-conf', 'metal-v2-org', 'metal-v2-user', 'sandbox', 'confidential', 'metal-v2', '{}'::jsonb);",
            )
            .execute(&pool)
            .await?;
            let recorded_conf: (String, String) = sqlx::query_as(
                "SELECT isolation_tier, runtime_profile FROM environments WHERE id = 'metal-v2-env-conf'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(recorded_conf == ("confidential".into(), "metal-v2".into()));

            // gVisor and systemd combinations with metal-v2 fail closed (23514).
            for (label, sql) in [
                (
                    "gvisor",
                    "INSERT INTO environments(id, org_id, created_by, type, isolation_tier, runtime_profile, project_spec) \
                     VALUES ('metal-v2-env-gv', 'metal-v2-org', 'metal-v2-user', 'sandbox', 'gvisor', 'metal-v2', '{}'::jsonb);",
                ),
                (
                    "systemd-standard",
                    "INSERT INTO environments(id, org_id, created_by, type, isolation_tier, runtime_profile, systemd_workspace, project_spec) \
                     VALUES ('metal-v2-env-sysd', 'metal-v2-org', 'metal-v2-user', 'sandbox', 'standard', 'metal-v2', true, '{}'::jsonb);",
                ),
                (
                    "systemd-confidential",
                    "INSERT INTO environments(id, org_id, created_by, type, isolation_tier, runtime_profile, systemd_workspace, project_spec) \
                     VALUES ('metal-v2-env-sysd-conf', 'metal-v2-org', 'metal-v2-user', 'sandbox', 'confidential', 'metal-v2', true, '{}'::jsonb);",
                ),
            ] {
                let err = sqlx::raw_sql(sql)
                    .execute(&pool)
                    .await
                    .expect_err(&format!("metal-v2 must reject {label}"));
                anyhow::ensure!(
                    err.as_database_error()
                        .and_then(|e| e.code())
                        .as_deref()
                        == Some("23514"),
                    "expected SQLSTATE 23514 for {label}, got: {err:?}"
                );
            }

            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let _ = test_db.drop().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn defer_org_quota_usage_buckets_trigger_defers_bucket_lock_to_commit()
    -> anyhow::Result<()> {
        let admin_url = std::env::var("TEST_DATABASE_URL")
            .context("TEST_DATABASE_URL is required for migration tests")?;
        let test_db = TestDatabase::create(&admin_url).await?;
        let result = async {
            ensure_schema(&test_db.url).await?;
            let pool = PgPoolOptions::new()
                .max_connections(4)
                .connect(&test_db.url)
                .await?;

            let triggers: Vec<(String, bool, bool)> = sqlx::query_as(
                "SELECT tgname, tgdeferrable, tginitdeferred \
                   FROM pg_trigger \
                  WHERE tgname LIKE 'trg_environments_org_quota_usage_buckets%' \
                  ORDER BY tgname",
            )
            .fetch_all(&pool)
            .await?;
            anyhow::ensure!(
                triggers
                    == vec![
                        (
                            "trg_environments_org_quota_usage_buckets_ins_del".to_owned(),
                            true,
                            true,
                        ),
                        (
                            "trg_environments_org_quota_usage_buckets_upd".to_owned(),
                            true,
                            true,
                        ),
                    ],
                "expected both DEFERRABLE INITIALLY DEFERRED triggers, got: {triggers:?}"
            );

            sqlx::query("INSERT INTO users (id, email, name) VALUES ('u-defer', 'u-defer@example.com', 'Defer')")
                .execute(&pool)
                .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) \
                 VALUES ('org-defer', 'Defer', 'org-defer', 'u-defer')",
            )
            .execute(&pool)
            .await?;

            // Find two environment IDs that hash to the exact same bucket.
            let (id_a, id_b, shared_bucket): (String, String, i16) = sqlx::query_as(
                r#"WITH candidates AS (
                       SELECT 'env-defer-' || g::text AS id,
                              public.codewire_org_quota_bucket('env-defer-' || g::text) AS b
                         FROM generate_series(1, 64) g
                   )
                   SELECT c1.id, c2.id, c1.b
                     FROM candidates c1
                     JOIN candidates c2 ON c1.b = c2.b AND c1.id < c2.id
                    LIMIT 1"#,
            )
            .fetch_one(&pool)
            .await?;

            // Both transactions insert into the same bucket concurrently; because
            // the trigger is INITIALLY DEFERRED, neither INSERT blocks on the
            // bucket row lock until COMMIT.
            let mut tx_a = pool.begin().await?;
            let mut tx_b = pool.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '500ms'")
                .execute(&mut *tx_a)
                .await?;
            sqlx::query("SET LOCAL lock_timeout = '500ms'")
                .execute(&mut *tx_b)
                .await?;
            for (tx, env_id) in [(&mut tx_a, &id_a), (&mut tx_b, &id_b)] {
                sqlx::query(
                    "INSERT INTO environments \
                         (id, org_id, created_by, type, name, cpu_millicores, memory_mb, disk_gb, project_spec) \
                     VALUES ($1, 'org-defer', 'u-defer', 'sandbox', $1, 1000, 1024, 120, '{}'::jsonb)",
                )
                .bind(env_id)
                .execute(&mut **tx)
                .await?;
            }
            tx_a.commit().await?;
            tx_b.commit().await?;

            let (active_total, active_sandbox, total_cpu, total_mem): (i32, i32, i64, i64) =
                sqlx::query_as(
                    "SELECT active_total, active_sandbox, total_cpu_millicores, total_memory_mb \
                       FROM public.org_quota_usage_buckets \
                      WHERE org_id = 'org-defer' AND bucket_id = $1",
                )
                .bind(shared_bucket)
                .fetch_one(&pool)
                .await?;
            anyhow::ensure!(
                (active_total, active_sandbox, total_cpu, total_mem) == (2, 2, 2000, 2048),
                "unexpected committed bucket totals: ({active_total}, {active_sandbox}, {total_cpu}, {total_mem})"
            );

            // Rollback must leave bucket totals unchanged.
            let mut tx_rb = pool.begin().await?;
            sqlx::query(
                "INSERT INTO environments \
                     (id, org_id, created_by, type, name, cpu_millicores, memory_mb, disk_gb, project_spec) \
                 VALUES ('env-defer-rb', 'org-defer', 'u-defer', 'sandbox', 'env-defer-rb', 1000, 1024, 120, '{}'::jsonb)",
            )
            .execute(&mut *tx_rb)
            .await?;
            tx_rb.rollback().await?;

            let total_after_rb: i64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(active_total), 0)::bigint \
                   FROM public.org_quota_usage_buckets \
                  WHERE org_id = 'org-defer'",
            )
            .fetch_one(&pool)
            .await?;
            anyhow::ensure!(total_after_rb == 2, "rollback leaked bucket count: {total_after_rb}");

            pool.close().await;
            anyhow::Ok(())
        }
        .await;
        let _ = test_db.drop().await;
        result
    }

    async fn wait_for_lock_blocker(pool: &PgPool, waiter: i32, blocker: i32) -> anyhow::Result<()> {
        tokio::time::timeout(LOCK_WAIT_HANG_GUARD, async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT $2::integer = ANY(pg_catalog.pg_blocking_pids($1::integer))",
                )
                .bind(waiter)
                .bind(blocker)
                .fetch_one(pool)
                .await?;
                if blocked {
                    return anyhow::Ok(());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("expected account-access transaction lock barrier")?
    }
}

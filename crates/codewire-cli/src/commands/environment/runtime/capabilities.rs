//! Host-side preflight query for organization runtime capabilities, limits,
//! regions, and live hourly compute/storage rates (`cw runtime capabilities`).

use codewire_client as rpc;
use serde::{Deserialize, Serialize};

use super::*;
use crate::console_client::{EnvironmentCreateOptions, RuntimeRegionOption};
use crate::organization_client::{NestedKvmAccessRequestInfo, NestedKvmAccessStatus};

const CONFIDENTIAL_MAX_DISK_GIB: i32 = 50;
const NANO_USD_PER_USD: f64 = 1_000_000_000.0;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct RuntimeCapabilitiesReport {
    pub(crate) organization_id: String,
    pub(crate) organization_slug: String,
    pub(crate) organization_name: String,
    pub(crate) nested_kvm_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) nested_kvm_request: Option<NestedKvmAccessRequestInfo>,
    pub(crate) nested_kvm_requests: Vec<NestedKvmAccessRequestInfo>,
    pub(crate) capabilities: RuntimeCapabilitiesFlags,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) plan: Option<RuntimeCapabilitiesPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) limits: Option<RuntimeCapabilitiesLimits>,
    pub(crate) regions: Vec<RuntimeRegionOption>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rates: Option<RuntimeCapabilitiesRates>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuntimeCapabilitiesFlags {
    pub(crate) nested_kvm: bool,
    pub(crate) confidential: bool,
    pub(crate) gvisor: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct RuntimeCapabilitiesPlan {
    pub(crate) key: String,
    pub(crate) display_name: String,
    pub(crate) status: String,
    pub(crate) unmetered: bool,
    pub(crate) billing_enabled: bool,
    pub(crate) has_payment_method: bool,
    pub(crate) cloud_activation_pending: bool,
    pub(crate) credit_enforced: bool,
    pub(crate) credit_balance_nano_usd: i64,
    pub(crate) credit_balance_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) credit_exhausted_at: Option<String>,
    pub(crate) usage_discount_bps: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuntimeCapabilitiesLimits {
    pub(crate) max_vcpu: i32,
    pub(crate) max_memory_gib: i32,
    pub(crate) max_disk_gib: i32,
    pub(crate) confidential_max_disk_gib: i32,
    /// `None` means unlimited.
    pub(crate) max_concurrent_sandboxes: Option<i32>,
    pub(crate) storage_gb: i32,
    pub(crate) team_members_used: i32,
    /// `None` means unlimited.
    pub(crate) team_members_max: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct RuntimeCapabilitiesRates {
    pub(crate) currency: String,
    pub(crate) unmetered: bool,
    pub(crate) cpu_nano_usd_per_vcpu_hour: i64,
    pub(crate) cpu_usd_per_vcpu_hour: f64,
    pub(crate) gvisor_cpu_nano_usd_per_vcpu_hour: i64,
    pub(crate) gvisor_cpu_usd_per_vcpu_hour: f64,
    pub(crate) reserved_cpu_nano_usd_per_vcpu_hour: i64,
    pub(crate) reserved_cpu_usd_per_vcpu_hour: f64,
    pub(crate) confidential_cpu_nano_usd_per_vcpu_hour: i64,
    pub(crate) confidential_cpu_usd_per_vcpu_hour: f64,
    pub(crate) memory_nano_usd_per_gib_hour: i64,
    pub(crate) memory_usd_per_gib_hour: f64,
    pub(crate) disk_nano_usd_per_gib_hour: i64,
    pub(crate) disk_usd_per_gib_hour: f64,
    pub(crate) parked_storage_nano_usd_per_gib_hour: i64,
    pub(crate) parked_storage_usd_per_gib_hour: f64,
    pub(crate) snapshot_storage_nano_usd_per_gib_hour: i64,
    pub(crate) snapshot_storage_usd_per_gib_hour: f64,
    pub(crate) snapshot_free_tier_gib: i64,
}

pub(super) async fn handle_capabilities(
    globals: &Globals,
    args: EnvRuntimeCapabilitiesArgs,
) -> anyhow::Result<()> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(globals, &paths, &env)?;
    let shared_client = codewire_client(&platform)?;
    let org_client = OrganizationClient::from_client(&platform, shared_client.clone());
    let console = ConsoleClient::from_client(shared_client);

    let orgs = org_client.list_orgs().await.context("list orgs")?;
    let org_id = resolve_org_id(&platform, &orgs, args.org.as_deref())?;
    let org = orgs
        .iter()
        .find(|entry| entry.id == org_id)
        .ok_or_else(|| anyhow::anyhow!("organization {org_id:?} not found"))?;

    let (nested_kvm_res, create_options_res, billing_res) = tokio::join!(
        org_client.get_nested_kvm_access_status(&org_id),
        console.get_environment_create_options(&org_id),
        console.get_billing_overview_raw(&org_id),
    );
    let nested_kvm = nested_kvm_res.context("get nested KVM access status")?;
    let create_options = create_options_res.context("get environment create options")?;
    let billing = billing_res.ok();

    let report = build_capabilities_report(org, nested_kvm, create_options, billing.as_ref());
    match args.output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Text => {
            print!("{}", format_capabilities_text(&report));
        }
    }
    Ok(())
}

pub(crate) fn build_capabilities_report(
    org: &OrgWithRole,
    nested_kvm: NestedKvmAccessStatus,
    create_options: EnvironmentCreateOptions,
    billing: Option<&rpc::GetBillingOverviewResponse>,
) -> RuntimeCapabilitiesReport {
    let plan = billing.map(plan_from_billing);
    let limits = billing.map(limits_from_billing);
    let rates = billing.map(rates_from_billing);

    RuntimeCapabilitiesReport {
        organization_id: org.id.clone(),
        organization_slug: org.slug.clone(),
        organization_name: org.name.clone(),
        nested_kvm_enabled: nested_kvm.nested_kvm_enabled,
        nested_kvm_request: nested_kvm.latest_request,
        nested_kvm_requests: nested_kvm.requests,
        capabilities: RuntimeCapabilitiesFlags {
            nested_kvm: nested_kvm.nested_kvm_enabled,
            confidential: create_options.confidential_available,
            gvisor: org.gvisor_environments,
        },
        plan,
        limits,
        regions: create_options.regions,
        rates,
    }
}

fn nano_to_usd(nano: i64) -> f64 {
    (nano as f64) / NANO_USD_PER_USD
}

fn optional_limit(value: i32) -> Option<i32> {
    (value >= 0).then_some(value)
}

fn plan_from_billing(value: &rpc::GetBillingOverviewResponse) -> RuntimeCapabilitiesPlan {
    RuntimeCapabilitiesPlan {
        key: value.plan.clone(),
        display_name: value.plan_display_name.clone(),
        status: value.status.clone(),
        unmetered: value.unmetered,
        billing_enabled: value.billing_enabled,
        has_payment_method: value.has_payment_method,
        cloud_activation_pending: value.cloud_activation_pending,
        credit_enforced: value.credit_enforced,
        credit_balance_nano_usd: value.credit_balance_nano_eur,
        credit_balance_usd: nano_to_usd(value.credit_balance_nano_eur),
        credit_exhausted_at: value
            .credit_exhausted_at
            .as_option()
            .and_then(|ts| {
                crate::time_util::from_unix_timestamp_checked(ts.seconds, ts.nanos as u32)
            })
            .map(crate::time_util::format_rfc3339_secs),
        usage_discount_bps: value.usage_discount_bps,
    }
}

fn limits_from_billing(value: &rpc::GetBillingOverviewResponse) -> RuntimeCapabilitiesLimits {
    let billing_limits = value.limits.as_option();
    let team_members = billing_limits.and_then(|limits| limits.team_members.as_option());
    let max_concurrent = if value.max_concurrent_sandboxes != 0 {
        optional_limit(value.max_concurrent_sandboxes)
    } else {
        billing_limits.and_then(|limits| optional_limit(limits.concurrent_workspaces))
    };
    let team_members_max = if value.max_team_members != 0 {
        optional_limit(value.max_team_members)
    } else {
        team_members.and_then(|usage| optional_limit(usage.max))
    };
    let max_disk_gib = if value.max_disk_gib > 0 {
        value.max_disk_gib
    } else {
        billing_limits.map_or(0, |limits| limits.storage_gb)
    };

    RuntimeCapabilitiesLimits {
        max_vcpu: value.max_vcpu,
        max_memory_gib: value.max_memory_gib,
        max_disk_gib,
        confidential_max_disk_gib: CONFIDENTIAL_MAX_DISK_GIB,
        max_concurrent_sandboxes: max_concurrent,
        storage_gb: billing_limits.map_or(0, |limits| limits.storage_gb),
        team_members_used: team_members.map_or(0, |usage| usage.used),
        team_members_max,
    }
}

fn rates_from_billing(value: &rpc::GetBillingOverviewResponse) -> RuntimeCapabilitiesRates {
    let rates = value.rates.as_option();
    let cpu = rates.map_or(0, |r| r.cpu_nano_eur_per_vcpu_hour);
    let gvisor_cpu = rates.map_or(0, |r| r.gvisor_cpu_nano_eur_per_vcpu_hour);
    let reserved_cpu = rates.map_or(0, |r| r.reserved_cpu_nano_eur_per_vcpu_hour);
    let confidential_cpu = rates.map_or(0, |r| r.confidential_cpu_nano_eur_per_vcpu_hour);
    let memory = rates.map_or(0, |r| r.memory_nano_eur_per_gib_hour);
    let disk = rates.map_or(0, |r| r.disk_nano_eur_per_gib_hour);
    let parked = rates.map_or(0, |r| r.parked_storage_nano_eur_per_gib_hour);
    let snapshot = if value.snapshot_storage_rate_nano_usd_per_gib_hour > 0 {
        value.snapshot_storage_rate_nano_usd_per_gib_hour
    } else if value.unmetered {
        0
    } else {
        rates.map_or(0, |r| r.snapshot_storage_nano_eur_per_gib_hour)
    };

    RuntimeCapabilitiesRates {
        currency: "USD".to_owned(),
        unmetered: value.unmetered,
        cpu_nano_usd_per_vcpu_hour: cpu,
        cpu_usd_per_vcpu_hour: nano_to_usd(cpu),
        gvisor_cpu_nano_usd_per_vcpu_hour: gvisor_cpu,
        gvisor_cpu_usd_per_vcpu_hour: nano_to_usd(gvisor_cpu),
        reserved_cpu_nano_usd_per_vcpu_hour: reserved_cpu,
        reserved_cpu_usd_per_vcpu_hour: nano_to_usd(reserved_cpu),
        confidential_cpu_nano_usd_per_vcpu_hour: confidential_cpu,
        confidential_cpu_usd_per_vcpu_hour: nano_to_usd(confidential_cpu),
        memory_nano_usd_per_gib_hour: memory,
        memory_usd_per_gib_hour: nano_to_usd(memory),
        disk_nano_usd_per_gib_hour: disk,
        disk_usd_per_gib_hour: nano_to_usd(disk),
        parked_storage_nano_usd_per_gib_hour: parked,
        parked_storage_usd_per_gib_hour: nano_to_usd(parked),
        snapshot_storage_nano_usd_per_gib_hour: snapshot,
        snapshot_storage_usd_per_gib_hour: nano_to_usd(snapshot),
        snapshot_free_tier_gib: value.snapshot_free_tier_gib,
    }
}

pub(crate) fn format_capabilities_text(report: &RuntimeCapabilitiesReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Organization: {} ({})\n",
        report.organization_name, report.organization_slug
    ));
    if let Some(plan) = &report.plan {
        let plan_name = if plan.display_name.is_empty() {
            plan.key.as_str()
        } else {
            plan.display_name.as_str()
        };
        let mut details = Vec::new();
        if !plan.status.is_empty() {
            details.push(plan.status.clone());
        }
        if plan.unmetered {
            details.push("unmetered".to_owned());
        } else if plan.credit_enforced {
            details.push(format!(
                "balance {}",
                format_euros(plan.credit_balance_nano_usd)
            ));
        }
        if plan.cloud_activation_pending {
            details.push("cloud activation pending".to_owned());
        }
        if details.is_empty() {
            out.push_str(&format!("Plan:         {plan_name}\n"));
        } else {
            out.push_str(&format!(
                "Plan:         {plan_name} ({})\n",
                details.join(", ")
            ));
        }
    }

    out.push('\n');
    out.push_str("Capabilities:\n");
    out.push_str(&format!(
        "  Nested KVM:     {}\n",
        enabled_label(report.capabilities.nested_kvm)
    ));
    out.push_str(&format!(
        "  Confidential:   {}\n",
        enabled_label(report.capabilities.confidential)
    ));
    out.push_str(&format!(
        "  gVisor:         {}\n",
        enabled_label(report.capabilities.gvisor)
    ));
    if let Some(latest) = &report.nested_kvm_request {
        out.push_str(&format!(
            "  Latest KVM req: {} ({})\n",
            latest.status, latest.id
        ));
        if let Some(note) = &latest.review_note {
            out.push_str(&format!("  Review note:    {note}\n"));
        }
    }

    if let Some(limits) = &report.limits {
        out.push('\n');
        out.push_str("Limits:\n");
        if limits.max_vcpu > 0 || limits.max_memory_gib > 0 || limits.max_disk_gib > 0 {
            out.push_str(&format!(
                "  Per sandbox:    {} vCPU · {} GiB RAM · {} GiB disk\n",
                limits.max_vcpu, limits.max_memory_gib, limits.max_disk_gib
            ));
        }
        out.push_str(&format!(
            "  Confidential:   up to {} GiB disk\n",
            limits.confidential_max_disk_gib
        ));
        let concurrent = match limits.max_concurrent_sandboxes {
            None => "unlimited".to_owned(),
            Some(n) => n.to_string(),
        };
        out.push_str(&format!("  Concurrent:     {concurrent}\n"));
    }

    if !report.regions.is_empty() {
        out.push('\n');
        out.push_str("Regions:\n");
        for region in &report.regions {
            let default_suffix = if region.is_default { " (default)" } else { "" };
            if region.label.is_empty() || region.label == region.id {
                out.push_str(&format!("  {}{default_suffix}\n", region.id));
            } else {
                out.push_str(&format!(
                    "  {} — {}{default_suffix}\n",
                    region.id, region.label
                ));
            }
        }
    }

    if let Some(rates) = &report.rates {
        out.push('\n');
        out.push_str("Hourly rates:\n");
        if rates.unmetered {
            out.push_str("  Not charged for compute or storage (unmetered).\n");
        } else {
            out.push_str(&format!(
                "  Compute:        {}/vCPU-hr · {}/GiB-hr RAM · {}/GiB-hr disk\n",
                format_euros(rates.cpu_nano_usd_per_vcpu_hour),
                format_euros(rates.memory_nano_usd_per_gib_hour),
                format_euros(rates.disk_nano_usd_per_gib_hour),
            ));
            if rates.confidential_cpu_nano_usd_per_vcpu_hour > 0 && report.capabilities.confidential
            {
                out.push_str(&format!(
                    "  Confidential:   {}/vCPU-hr\n",
                    format_euros(rates.confidential_cpu_nano_usd_per_vcpu_hour)
                ));
            }
            if rates.gvisor_cpu_nano_usd_per_vcpu_hour > 0 && report.capabilities.gvisor {
                out.push_str(&format!(
                    "  gVisor:         {}/vCPU-hr\n",
                    format_euros(rates.gvisor_cpu_nano_usd_per_vcpu_hour)
                ));
            }
            let parked_label = if rates.parked_storage_nano_usd_per_gib_hour == 0 {
                format!("{} (free)", format_euros(0))
            } else {
                format!(
                    "{}/GiB-hr",
                    format_euros(rates.parked_storage_nano_usd_per_gib_hour)
                )
            };
            out.push_str(&format!("  Parked disk:    {parked_label}\n"));
            if rates.snapshot_storage_nano_usd_per_gib_hour > 0 {
                let free_note = if rates.snapshot_free_tier_gib > 0 {
                    format!(" (first {} GiB free)", rates.snapshot_free_tier_gib)
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "  Snapshots:      {}/GiB-hr{free_note}\n",
                    format_euros(rates.snapshot_storage_nano_usd_per_gib_hour)
                ));
            }
        }
    }

    if !report.capabilities.nested_kvm {
        out.push('\n');
        out.push_str(
            "To request nested KVM access, run: `cw org request-access nested-kvm --reason \"<use case>\"`\n",
        );
    }
    out
}

fn enabled_label(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_org() -> OrgWithRole {
        OrgWithRole {
            id: "org_123".to_owned(),
            name: "Acme".to_owned(),
            slug: "acme".to_owned(),
            role: "owner".to_owned(),
            gvisor_environments: true,
            ..Default::default()
        }
    }

    fn sample_billing() -> rpc::GetBillingOverviewResponse {
        rpc::GetBillingOverviewResponse {
            billing_enabled: true,
            has_payment_method: true,
            plan: "pro".to_owned(),
            plan_display_name: "Pro".to_owned(),
            status: "active".to_owned(),
            credit_balance_nano_eur: 25_000_000_000,
            credit_enforced: true,
            max_vcpu: 16,
            max_memory_gib: 64,
            max_disk_gib: 200,
            max_concurrent_sandboxes: 10,
            max_team_members: -1,
            snapshot_free_tier_gib: 10,
            snapshot_storage_rate_nano_usd_per_gib_hour: 109_589,
            limits: Some(rpc::BillingLimits {
                team_members: Some(rpc::BillingLimitUsage {
                    used: 3,
                    max: -1,
                    ..Default::default()
                })
                .into(),
                concurrent_workspaces: 10,
                storage_gb: 200,
                ..Default::default()
            })
            .into(),
            rates: Some(codewire_proto::codewire::console::v1::CreditRates {
                cpu_nano_eur_per_vcpu_hour: 27_000_000,
                gvisor_cpu_nano_eur_per_vcpu_hour: 18_900_000,
                reserved_cpu_nano_eur_per_vcpu_hour: 20_000_000,
                confidential_cpu_nano_eur_per_vcpu_hour: 40_000_000,
                memory_nano_eur_per_gib_hour: 4_500_000,
                disk_nano_eur_per_gib_hour: 87_000,
                parked_storage_nano_eur_per_gib_hour: 0,
                snapshot_storage_nano_eur_per_gib_hour: 109_589,
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }
    }

    #[test]
    fn capabilities_json_preserves_nested_kvm_fields_and_exposes_limits_regions_and_rates() {
        let report = build_capabilities_report(
            &sample_org(),
            NestedKvmAccessStatus {
                nested_kvm_enabled: true,
                latest_request: None,
                requests: Vec::new(),
            },
            EnvironmentCreateOptions {
                preview_base_domain: "preview.codewire.sh".to_owned(),
                confidential_available: true,
                regions: vec![
                    RuntimeRegionOption {
                        id: "eu".to_owned(),
                        label: "Europe".to_owned(),
                        preview_base_domain: "eu.preview.codewire.sh".to_owned(),
                        is_default: true,
                    },
                    RuntimeRegionOption {
                        id: "us".to_owned(),
                        label: "US East".to_owned(),
                        preview_base_domain: "us.preview.codewire.sh".to_owned(),
                        is_default: false,
                    },
                ],
            },
            Some(&sample_billing()),
        );

        let value = serde_json::to_value(&report).expect("serialize capabilities report");
        assert_eq!(value["organization_id"], "org_123");
        assert_eq!(value["organization_slug"], "acme");
        assert_eq!(value["organization_name"], "Acme");
        assert_eq!(value["nested_kvm_enabled"], true);
        assert_eq!(value["capabilities"]["nested_kvm"], true);
        assert_eq!(value["capabilities"]["confidential"], true);
        assert_eq!(value["capabilities"]["gvisor"], true);
        assert_eq!(value["plan"]["key"], "pro");
        assert_eq!(value["plan"]["credit_balance_nano_usd"], 25_000_000_000i64);
        assert_eq!(value["limits"]["max_vcpu"], 16);
        assert_eq!(value["limits"]["max_memory_gib"], 64);
        assert_eq!(value["limits"]["max_disk_gib"], 200);
        assert_eq!(value["limits"]["confidential_max_disk_gib"], 50);
        assert_eq!(value["limits"]["max_concurrent_sandboxes"], 10);
        assert_eq!(value["limits"]["team_members_max"], serde_json::Value::Null);
        assert_eq!(value["regions"][0]["id"], "eu");
        assert_eq!(value["regions"][0]["is_default"], true);
        assert_eq!(value["rates"]["currency"], "USD");
        assert_eq!(value["rates"]["cpu_nano_usd_per_vcpu_hour"], 27_000_000);
        assert_eq!(value["rates"]["memory_nano_usd_per_gib_hour"], 4_500_000);
        assert_eq!(value["rates"]["disk_nano_usd_per_gib_hour"], 87_000);
        assert_eq!(value["rates"]["parked_storage_nano_usd_per_gib_hour"], 0);
        assert_eq!(
            value["rates"]["snapshot_storage_nano_usd_per_gib_hour"],
            109_589
        );
        assert_eq!(value["rates"]["snapshot_free_tier_gib"], 10);
    }

    #[test]
    fn capabilities_text_output_is_plain_and_readable() {
        let report = build_capabilities_report(
            &sample_org(),
            NestedKvmAccessStatus {
                nested_kvm_enabled: false,
                latest_request: None,
                requests: Vec::new(),
            },
            EnvironmentCreateOptions {
                preview_base_domain: String::new(),
                confidential_available: false,
                regions: vec![RuntimeRegionOption {
                    id: "eu".to_owned(),
                    label: "Europe".to_owned(),
                    preview_base_domain: String::new(),
                    is_default: true,
                }],
            },
            Some(&sample_billing()),
        );

        let text = format_capabilities_text(&report);
        assert!(
            !text.contains('\x1b'),
            "text output must not contain ANSI escapes"
        );
        assert!(text.contains("Organization: Acme (acme)"));
        assert!(text.contains("Plan:         Pro (active, balance $25.00)"));
        assert!(text.contains("Nested KVM:     disabled"));
        assert!(text.contains("Confidential:   disabled"));
        assert!(text.contains("Per sandbox:    16 vCPU · 64 GiB RAM · 200 GiB disk"));
        assert!(text.contains("eu — Europe (default)"));
        assert!(text.contains("$0.027/vCPU-hr"));
        assert!(text.contains("cw org request-access nested-kvm"));
    }
}

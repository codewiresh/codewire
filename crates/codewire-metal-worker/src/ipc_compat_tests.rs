//! Unit contract tests for `cw-metal-worker <-> __metal-hosted-supervisor`
//! internal IPC structs (`HostedSupervisorActivate`, `HostedSupervisorReply`,
//! `HostedSupervisorLiveCommand`) verifying forward/backward compatibility
//! without `#[serde(deny_unknown_fields)]` (#8109 Pillar 1).

use std::path::PathBuf;

use codewire_local_vmm::pod_runtime::metal_guest::MetalHostedVmSpec;

use crate::hosted_guest::{
    HostedSupervisorActivate, HostedSupervisorReply, SUPERVISOR_IPC_PROTOCOL_VERSION,
};
use crate::hosted_guest_sleep::HostedSupervisorLiveCommand;

#[test]
fn activate_request_accepts_unknown_fields_preventing_cold_boot_fallback() {
    let activate_from_future_worker = serde_json::json!({
        "spec": {
            "engine_root": "/var/lib/cw-metal-worker/r/w1",
            "vm_id": "vm-warm-claim-1",
            "claim_uid": "claim-warm-1",
            "vcpus": 4,
            "memory_mib": 4096,
            "disk_gib": 64,
            "daemon_token": "dtok",
            "egress_token": "etok",
            "pre_resized_state_disk": true,
            "future_spec_field": "zero_downtime_v3"
        },
        "protocol_version": 3,
        "future_activate_envelope_field": { "fast_path": true }
    });
    let decoded: HostedSupervisorActivate = serde_json::from_value(activate_from_future_worker)
        .expect("HostedSupervisorActivate must accept unknown envelope and spec fields");
    assert_eq!(decoded.spec.vm_id, "vm-warm-claim-1");
    assert!(decoded.spec.pre_resized_state_disk);
    assert_eq!(decoded.spec.vcpus, 4);

    // Default-false optional fields are omitted when serializing Activate so
    // older supervisors still running `deny_unknown_fields` deserialize cleanly.
    let minimal_activate = HostedSupervisorActivate {
        spec: MetalHostedVmSpec {
            engine_root: PathBuf::from("/var/lib/cw-metal-worker/r/w2"),
            vm_id: "vm-min".to_owned(),
            claim_uid: "claim-min".to_owned(),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 32,
            daemon_token: "d".to_owned(),
            egress_token: "e".to_owned(),
            custom_image: None,
            restore_generation: None,
            inline_binding: None,
            workspace_block_device: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            pre_resized_state_disk: false,
        },
    };
    let wire = serde_json::to_string(&minimal_activate).expect("serialize Activate");
    assert!(!wire.contains("pre_resized_state_disk"));
    assert!(!wire.contains("nested_kvm"));
    assert!(!wire.contains("custom_image"));
}

#[test]
fn supervisor_replies_and_live_commands_accept_legacy_and_future_fields() {
    // Legacy v1 Ready reply (without `protocol_version`).
    let legacy_ready: HostedSupervisorReply = serde_json::from_str(
        r#"{"status":"ready","pid":99,"api_socket":"/tmp/ch.sock","vsock_socket":"/tmp/vsock.sock"}"#,
    )
    .expect("decode legacy Ready reply");
    assert!(matches!(
        legacy_ready,
        HostedSupervisorReply::Ready {
            pid: 99,
            protocol_version: None,
            ..
        }
    ));

    // Future v3 Ready reply with unknown optional fields.
    let future_ready: HostedSupervisorReply = serde_json::from_str(
        r#"{"status":"ready","pid":100,"api_socket":"/tmp/ch.sock","vsock_socket":"/tmp/vsock.sock","protocol_version":3,"future_capability_tokens":["hot_vmm_swap"]}"#,
    )
    .expect("decode future Ready reply");
    assert!(matches!(
        future_ready,
        HostedSupervisorReply::Ready {
            pid: 100,
            protocol_version: Some(3),
            ..
        }
    ));

    // Current Standby reply carries explicit protocol_version = 2 and tolerates future fields.
    let standby = HostedSupervisorReply::Standby {
        pid: 77,
        prebooted: true,
        api_socket: Some(PathBuf::from("/tmp/ch.sock")),
        protocol_version: Some(SUPERVISOR_IPC_PROTOCOL_VERSION),
    };
    let mut standby_val = serde_json::to_value(&standby).unwrap();
    standby_val["future_standby_meta"] = serde_json::json!(true);
    let decoded_standby: HostedSupervisorReply =
        serde_json::from_value(standby_val).expect("decode Standby reply with unknown field");
    assert!(matches!(
        decoded_standby,
        HostedSupervisorReply::Standby {
            pid: 77,
            protocol_version: Some(SUPERVISOR_IPC_PROTOCOL_VERSION),
            ..
        }
    ));

    // Live post-boot supervisor commands also accept unknown optional fields.
    let live_cmd: HostedSupervisorLiveCommand = serde_json::from_str(
        r#"{"cmd":"update_resources","vcpus":4,"memory_mib":4096,"future_balloon_hint":true}"#,
    )
    .expect("decode live command with unknown field");
    assert_eq!(
        live_cmd,
        HostedSupervisorLiveCommand::UpdateResources {
            vcpus: Some(4),
            memory_mib: Some(4096),
        }
    );
}

use codewire_orchestration_core::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD,
};

use super::check_checkpoint_storage_configured;

#[test]
fn checkpoint_storage_allows_csi_free_metal_v2_and_refuses_csi_free_standard() {
    assert!(check_checkpoint_storage_configured("", RUNTIME_PROFILE_METAL_V2).is_ok());
    assert!(check_checkpoint_storage_configured("csi-class", RUNTIME_PROFILE_METAL_V2).is_ok());
    assert!(check_checkpoint_storage_configured("csi-class", RUNTIME_PROFILE_STANDARD).is_ok());

    let err = check_checkpoint_storage_configured("", RUNTIME_PROFILE_STANDARD)
        .expect_err("CSI-free standard deployment must refuse checkpoints");
    assert!(format!("{err:?}").contains("checkpoints_unavailable"));
}

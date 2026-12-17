//! Deterministic encoding helpers for commodity Kata policy init-data.

use base64::Engine;
use crc32fast::Hasher as Crc32Hasher;

const CODEWIRE_KATA_AGENT_POLICY_REGO: &str = r#"package agent_policy

# Codewire-owned base policy for commodity Kata Agent Policy and confidential
# CoCo bootstrap. Commodity uses this only as defense in depth: without SNP/TDX
# the host can still replace the guest image, agent, or policy.
default AddARPNeighborsRequest := true
default AddSwapPathRequest := true
default AddSwapRequest := true
default CloseStdinRequest := true
default CopyFileRequest := true
default CreateSandboxRequest := true
default DestroySandboxRequest := true
default ExecProcessRequest := true
default GetDiagnosticDataRequest := false
default GetIPTablesRequest := true
default GetMetricsRequest := true
default GetOOMEventRequest := true
default GuestDetailsRequest := true
default ListInterfacesRequest := true
default ListRoutesRequest := true
default MemAgentCompactConfig := true
default MemAgentMemcgConfig := true
default MemHotplugByProbeRequest := true
default OnlineCPUMemRequest := true
default PauseContainerRequest := true
default PullImageRequest := true
default ReadStreamRequest := true
default RemoveContainerRequest := true
default RemoveStaleVirtiofsShareMountsRequest := true
default ReseedRandomDevRequest := true
default ResizeVolumeRequest := true
default ResumeContainerRequest := true
default SetGuestDateTimeRequest := true
default SetIPTablesRequest := true
default SetPolicyRequest := false
default SignalProcessRequest := true
default StartContainerRequest := true
default StartTracingRequest := false
default StatsContainerRequest := true
default StopTracingRequest := false
default TtyWinResizeRequest := true
default UpdateContainerRequest := true
default UpdateEphemeralMountsRequest := true
default UpdateInterfaceRequest := true
default UpdateRoutesRequest := true
default VolumeStatsRequest := true
default WaitProcessRequest := true
default WriteStreamRequest := true
"#;

pub(super) fn kata_policy_init_data_annotation() -> String {
    gzip_base64(&build_codewire_kata_policy_init_data())
}

pub(super) fn build_codewire_kata_policy_init_data() -> String {
    let policy =
        format!("{CODEWIRE_KATA_AGENT_POLICY_REGO}default CreateContainerRequest := true\n");
    format!(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n\n[data]\n\"policy.rego\" = '''\n{policy}'''\n"
    )
}

pub(super) fn gzip_base64(payload: &str) -> String {
    let data = payload.as_bytes();
    let mut out = Vec::with_capacity(data.len() + 32);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);

    let mut write_block = |chunk: &[u8], final_block: bool| {
        out.push(if final_block { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    };

    if data.is_empty() {
        write_block(&[], true);
    } else {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + 65_535).min(data.len());
            write_block(&data[offset..end], end == data.len());
            offset = end;
        }
    }

    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());

    base64::engine::general_purpose::STANDARD.encode(out)
}

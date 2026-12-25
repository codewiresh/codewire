//! A create's journal entry: the request it was admitted with, written so a
//! replay after a restart rebuilds exactly that request.

use super::*;

pub(super) fn create_operation_payload(
    request: &v1::CreateEnvironmentRequest,
    workspace_plan: &WorkspacePlan,
) -> Result<serde_json::Value, SupervisorError> {
    validate_create(request)?;
    let project: codewire_project::ProjectSpec = serde_json::from_slice(&request.project_spec_json)
        .map_err(|_| SupervisorError::InvalidRequest)?;
    validate_request_workspace_plan(request, &project, workspace_plan)?;
    let project_spec_json = std::str::from_utf8(&request.project_spec_json)
        .expect("validated canonical project JSON is UTF-8");
    let host_ports = host_ports_from_proto(&request.host_ports)?;
    let mesh = mesh_attachment_from_proto(request.mesh.as_ref())?;
    workspace_plan.validate()?;
    let platform_source_authority = request
        .platform_source_authority
        .as_ref()
        .map(PlatformSourceAuthority::from_proto)
        .transpose()?;
    let mut payload = serde_json::json!({
        "name": request.name,
        "source_path": request.source_path,
        "vcpus": request.vcpus,
        "memory_mib": request.memory_mib,
        "disk_bytes": request.disk_bytes,
        "docker_disk_bytes": request.docker_disk_bytes,
        "project_spec_json": project_spec_json,
        "project_spec_sha256": request.project_spec_sha256,
        "implicit_path_mode": request.implicit_path_mode,
        "host_ports": host_ports,
        "mesh": mesh,
        "access_profile_id": request.access_profile_id,
        "access_profile_revision": request.access_profile_revision,
        "access_profile_reference": request.access_profile_reference,
        "platform_source_authority": platform_source_authority,
        "workspace_plan": workspace_plan,
    });
    // Only a selection adds the key (#2537), so a create journaled before
    // selections existed replays unchanged and selects `open`.
    if !request.network_policy.is_empty() {
        payload
            .as_object_mut()
            .expect("create payload is an object")
            .insert(
                "network_policy".to_owned(),
                request.network_policy.clone().into(),
            );
    }
    if request.idle_suspend_seconds > 0 {
        payload
            .as_object_mut()
            .expect("create payload is an object")
            .insert(
                "idle_suspend_seconds".to_owned(),
                request.idle_suspend_seconds.into(),
            );
    }
    if request.idle_hibernate_seconds > 0 {
        payload
            .as_object_mut()
            .expect("create payload is an object")
            .insert(
                "idle_hibernate_seconds".to_owned(),
                request.idle_hibernate_seconds.into(),
            );
    }
    // Likewise only a restore adds `snapshot` (#3046), and only labels add
    // `labels` (#5804).
    if request.nested_kvm {
        payload
            .as_object_mut()
            .expect("create payload is an object")
            .insert("nested_kvm".to_owned(), true.into());
    }
    snapshots::journal_payload(&mut payload, request)?;
    labels::journal_payload(&mut payload, request);
    host_credential_bridge::journal_create_payload(&mut payload, request)?;
    Ok(payload)
}

pub(super) fn create_request_from_operation(
    operation: &OperationRecord,
) -> Result<(v1::CreateEnvironmentRequest, WorkspacePlan), SupervisorError> {
    if operation.kind != OperationKind::Create {
        return Err(SupervisorError::InvalidState);
    }
    let fields = operation
        .payload
        .as_object()
        .filter(|fields| {
            let optional = [
                "network_policy",
                "snapshot",
                "idle_suspend_seconds",
                "idle_hibernate_seconds",
                "labels",
                "nested_kvm",
                host_credential_bridge::PAYLOAD_KEY,
            ]
            .into_iter()
            .filter(|key| fields.contains_key(*key))
            .count();
            fields.len() == 16 + optional
        })
        .ok_or(SupervisorError::InvalidState)?;
    let idle_suspend_seconds = match fields.get("idle_suspend_seconds") {
        None => 0,
        Some(value) => value
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0)
            .ok_or(SupervisorError::InvalidState)?,
    };
    let idle_hibernate_seconds = match fields.get("idle_hibernate_seconds") {
        None => 0,
        Some(value) => value
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0)
            .ok_or(SupervisorError::InvalidState)?,
    };
    let nested_kvm = match fields.get("nested_kvm") {
        None => false,
        Some(serde_json::Value::Bool(true)) => true,
        Some(_) => return Err(SupervisorError::InvalidState),
    };
    let network_policy = match fields.get("network_policy") {
        None => String::new(),
        Some(value) => value
            .as_str()
            .filter(|reference| !reference.is_empty())
            .ok_or(SupervisorError::InvalidState)?
            .to_owned(),
    };
    let name = fields
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or(SupervisorError::InvalidState)?
        .to_owned();
    let source_path = fields
        .get("source_path")
        .and_then(serde_json::Value::as_str)
        .ok_or(SupervisorError::InvalidState)?
        .to_owned();
    let vcpus = fields
        .get("vcpus")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(SupervisorError::InvalidState)?;
    let memory_mib = fields
        .get("memory_mib")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(SupervisorError::InvalidState)?;
    let disk_bytes = fields
        .get("disk_bytes")
        .and_then(serde_json::Value::as_u64)
        .ok_or(SupervisorError::InvalidState)?;
    let docker_disk_bytes = fields
        .get("docker_disk_bytes")
        .and_then(serde_json::Value::as_u64)
        .ok_or(SupervisorError::InvalidState)?;
    let project_spec_json = fields
        .get("project_spec_json")
        .and_then(serde_json::Value::as_str)
        .ok_or(SupervisorError::InvalidState)?
        .as_bytes()
        .to_vec();
    let project_spec_sha256 = fields
        .get("project_spec_sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or(SupervisorError::InvalidState)?
        .to_owned();
    let implicit_path_mode = fields
        .get("implicit_path_mode")
        .and_then(serde_json::Value::as_str)
        .ok_or(SupervisorError::InvalidState)?
        .to_owned();
    let host_ports = serde_json::from_value::<Vec<HostPortBinding>>(
        fields
            .get("host_ports")
            .cloned()
            .ok_or(SupervisorError::InvalidState)?,
    )
    .map_err(|_| SupervisorError::InvalidState)?;
    validate_canonical_host_port_bindings(&host_ports)
        .map_err(|_| SupervisorError::InvalidState)?;
    let mesh = serde_json::from_value::<Option<MeshAttachment>>(
        fields
            .get("mesh")
            .cloned()
            .ok_or(SupervisorError::InvalidState)?,
    )
    .map_err(|_| SupervisorError::InvalidState)?;
    if mesh.as_ref().is_some_and(|mesh| mesh.validate().is_err()) {
        return Err(SupervisorError::InvalidState);
    }
    let access_profile_id = fields
        .get("access_profile_id")
        .and_then(serde_json::Value::as_str)
        .ok_or(SupervisorError::InvalidState)?
        .to_owned();
    let access_profile_revision = fields
        .get("access_profile_revision")
        .and_then(serde_json::Value::as_u64)
        .ok_or(SupervisorError::InvalidState)?;
    let workspace_plan: WorkspacePlan = serde_json::from_value(
        fields
            .get("workspace_plan")
            .cloned()
            .ok_or(SupervisorError::InvalidState)?,
    )
    .map_err(|_| SupervisorError::InvalidState)?;
    workspace_plan
        .validate()
        .map_err(|_| SupervisorError::InvalidState)?;
    let project: codewire_project::ProjectSpec =
        serde_json::from_slice(&project_spec_json).map_err(|_| SupervisorError::InvalidState)?;
    let local_mounts = local_mounts_from_workspace_plan(
        &source_path,
        project.repositories.len(),
        &workspace_plan,
    )?;
    // The implicit source's skipped paths are recorded in its one plan input.
    let implicit_vm_only = if source_path.is_empty() {
        Vec::new()
    } else {
        workspace_plan
            .inputs
            .first()
            .map(|input| input.vm_only().to_vec())
            .unwrap_or_default()
    };
    let request = v1::CreateEnvironmentRequest {
        snapshot: snapshots::from_payload(fields)?,
        idle_suspend_seconds,
        idle_hibernate_seconds,
        labels: labels::from_payload(fields)?,
        host_credential_bridge: host_credential_bridge::from_create_payload(fields)?,
        nested_kvm,
        network_policy,
        name,
        source_path,
        vcpus,
        memory_mib,
        disk_bytes,
        docker_disk_bytes,
        request_id: operation.request_id.to_string(),
        project_spec_json,
        project_spec_sha256,
        implicit_path_mode,
        local_mounts,
        implicit_vm_only,
        host_ports: host_ports_to_proto(&host_ports),
        mesh: mesh_attachment_to_proto(mesh.as_ref()),
        access_profile_id,
        access_profile_revision,
        access_profile_reference: fields
            .get("access_profile_reference")
            .and_then(serde_json::Value::as_str)
            .ok_or(SupervisorError::InvalidState)?
            .to_owned(),
        platform_source_authority: serde_json::from_value::<Option<PlatformSourceAuthority>>(
            fields
                .get("platform_source_authority")
                .cloned()
                .ok_or(SupervisorError::InvalidState)?,
        )
        .map_err(|_| SupervisorError::InvalidState)?
        .map(|authority| authority.proto()),
    };
    validate_create(&request)?;
    validate_request_workspace_plan(&request, &project, &workspace_plan)
        .map_err(|_| SupervisorError::InvalidState)?;
    Ok((request, workspace_plan))
}

//! Local authority RPC handler for `AddBoundCredential` (#5043), kept out of
//! `service.rs`, which is past its size limit.

use std::mem;
use std::sync::Arc;

use codewire_protected_store::{ProtectedStore, ProtectedValue};
use tonic::{Response, Status};
use zeroize::Zeroizing;

use super::{credential_to_proto, run_blocking, status_for_error};
use crate::LocalCredentialAuthority;
use crate::bound_credential::{NewBoundCredential, resolve_wire_bound_binding};
use crate::control::v1;

pub(super) async fn add_bound_credential<S: ProtectedStore + 'static>(
    authority: &Arc<LocalCredentialAuthority<S>>,
    mut request: v1::AddBoundCredentialRequest,
) -> Result<Response<v1::Credential>, Status> {
    let token = Zeroizing::new(mem::take(&mut request.token));
    let name = mem::take(&mut request.name);
    let hosts = mem::take(&mut request.hosts);
    let presentation = mem::take(&mut request.presentation);
    let headers = mem::take(&mut request.headers);
    let scheme = request.scheme.take();
    let username = request.username.take();
    let env_var = request.env_var.take();
    let prefix = request.prefix.take();
    let expires_at_unix = request.expires_at_unix;

    let (canonical, parsed) = resolve_wire_bound_binding(
        hosts,
        presentation,
        headers,
        scheme,
        username,
        env_var,
        prefix,
    )
    .map_err(status_for_error)?;
    parsed
        .validate_value(&token)
        .map_err(|err| status_for_error(err.into()))?;
    let material = ProtectedValue::from_slice(&token)
        .map_err(|_| Status::invalid_argument("the value is not a valid credential"))?;
    drop(token);

    let input = NewBoundCredential {
        display_name: name,
        binding: canonical,
        expires_at_unix,
    };
    let authority = Arc::clone(authority);
    let record = run_blocking(move || authority.add_bound_credential(input, material)).await?;
    Ok(Response::new(credential_to_proto(record)))
}

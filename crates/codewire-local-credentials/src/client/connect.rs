use std::fs;
use std::process::Child;
use std::time::Duration;

use crate::control::v1;
use crate::control::v1::local_credential_authority_service_client::LocalCredentialAuthorityServiceClient;
#[cfg(test)]
use crate::transport::connect_owner_only_with_timeout;
use crate::transport::{
    AUTHORITY_PROTOCOL_VERSION, AuthorityRuntimeConfig, AuthorityRuntimeError,
    INFO_REQUEST_TIMEOUT, MINIMUM_AUTHORITY_PROTOCOL_VERSION, ProbeTimeouts, SocketIdentity,
    connect_owner_only, connect_owner_only_for_identity_with_timeouts,
    store_error_from_exit_status,
};
use crate::{AuthorityProtectedStore, ensure_private_root};

use super::metadata::persistence_from_proto;
use super::{
    AUTHORITY_START_TIMEOUT, AuthorityInfo, LocalCredentialClient, MAX_RPC_MESSAGE_BYTES,
    SpawnedAuthority,
};

enum EndpointProbe {
    Connected(Box<LocalCredentialClient>),
    Absent,
    StaleSocket,
}

enum UnconnectableState {
    Replaced(SocketIdentity),
    Refused,
    Absent,
    AmbiguousLive,
}

impl LocalCredentialClient {
    /// Admit a currently running authority without starting one when its
    /// endpoint is absent. A socket nothing listens on, left by an authority
    /// that died, counts as absent and is left in place. Any other
    /// unconnectable or incompatible endpoint fails closed without shutdown,
    /// replacement or request replay. The legacy method signature is
    /// retained; its spawner is never invoked.
    pub async fn admit_existing_or_replace_with<F>(
        config: &AuthorityRuntimeConfig,
        _spawn: F,
    ) -> Result<Option<Self>, AuthorityRuntimeError>
    where
        F: FnOnce(&AuthorityRuntimeConfig) -> Result<Child, AuthorityRuntimeError>,
    {
        config.validate()?;
        match fs::symlink_metadata(&config.root) {
            Ok(_) => {
                ensure_private_root(&config.root).map_err(AuthorityRuntimeError::Credential)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(AuthorityRuntimeError::InvalidPrivatePath),
        }
        match Self::probe_endpoint(config, ProbeTimeouts::DEFAULT).await? {
            EndpointProbe::Connected(client) => Ok(Some(*client)),
            EndpointProbe::Absent => Self::connect_legacy(config, ProbeTimeouts::DEFAULT).await,
            EndpointProbe::StaleSocket => Ok(None),
        }
    }

    /// An authority that a cw from before #2745 started still listens in the
    /// credential root until it exits; use it while it runs. A new authority
    /// starts only once it is gone, and removes its endpoint.
    async fn connect_legacy(
        config: &AuthorityRuntimeConfig,
        timeouts: ProbeTimeouts,
    ) -> Result<Option<Self>, AuthorityRuntimeError> {
        let legacy = AuthorityRuntimeConfig {
            socket_dir: config.root.clone(),
            ..config.clone()
        };
        if legacy.socket() == config.socket() {
            return Ok(None);
        }
        // No authority could bind a path over the limit.
        if crate::transport::check_socket_path(&legacy.socket()).is_err() {
            return Ok(None);
        }
        match Self::probe_endpoint(&legacy, timeouts).await? {
            EndpointProbe::Connected(client) => Ok(Some(*client)),
            EndpointProbe::Absent | EndpointProbe::StaleSocket => Ok(None),
        }
    }

    /// Reuse a compatible authority, or start an owned child when the endpoint
    /// is absent or nothing listens on it. A dead authority's socket is then
    /// replaced only by the new authority after it takes the singleton lock,
    /// which every live authority holds for its whole life, so a live one
    /// keeps its socket. The client itself never unlinks anything, and any
    /// other admission error never grants permission to shut an endpoint
    /// down, unlink it or launch a replacement.
    pub async fn connect_or_start_with<F, C>(
        config: &AuthorityRuntimeConfig,
        spawn: F,
    ) -> Result<Self, AuthorityRuntimeError>
    where
        F: FnOnce(&AuthorityRuntimeConfig) -> Result<C, AuthorityRuntimeError>,
        C: SpawnedAuthority,
    {
        Self::connect_or_start_with_timeouts(
            config,
            ProbeTimeouts::DEFAULT,
            AUTHORITY_START_TIMEOUT,
            spawn,
        )
        .await
    }

    /// Like [`Self::connect_or_start_with`], with explicit handshake/probe and
    /// startup bounds.
    pub async fn connect_or_start_with_timeouts<F, C>(
        config: &AuthorityRuntimeConfig,
        timeouts: ProbeTimeouts,
        start_timeout: Duration,
        spawn: F,
    ) -> Result<Self, AuthorityRuntimeError>
    where
        F: FnOnce(&AuthorityRuntimeConfig) -> Result<C, AuthorityRuntimeError>,
        C: SpawnedAuthority,
    {
        config.prepare_root()?;
        match Self::probe_endpoint(config, timeouts).await? {
            EndpointProbe::Connected(client) => return Ok(*client),
            EndpointProbe::Absent => {
                if let Some(client) = Self::connect_legacy(config, timeouts).await? {
                    return Ok(client);
                }
            }
            EndpointProbe::StaleSocket => {}
        }

        let mut child = spawn(config)?;
        let mut child_exited = false;
        let deadline = tokio::time::Instant::now() + start_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !remaining.is_zero() {
                match Self::connect_if_present(config, timeouts.clamp(remaining)).await {
                    Ok(Some(client)) => return Ok(client),
                    Ok(None)
                    | Err(AuthorityRuntimeError::Connect | AuthorityRuntimeError::TimedOut) => {}
                    Err(error) => {
                        terminate_unadmitted_child(&mut child);
                        return Err(error);
                    }
                }
            }
            if !child_exited
                && let Some(status) = child.try_wait().map_err(|_| AuthorityRuntimeError::Spawn)?
            {
                child_exited = true;
                // A store failure is final for this start: the child held
                // the singleton lock, so no other live authority is coming.
                if let Some(error) = store_error_from_exit_status(status) {
                    return Err(AuthorityRuntimeError::Credential(error));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                if child_exited {
                    return Err(AuthorityRuntimeError::Spawn);
                }
                terminate_unadmitted_child(&mut child);
                return Err(AuthorityRuntimeError::StartTimeout);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn connect(config: &AuthorityRuntimeConfig) -> Result<Self, AuthorityRuntimeError> {
        Self::over(connect_owner_only(config).await?, INFO_REQUEST_TIMEOUT).await
    }

    async fn connect_if_present(
        config: &AuthorityRuntimeConfig,
        timeouts: ProbeTimeouts,
    ) -> Result<Option<Self>, AuthorityRuntimeError> {
        config.validate()?;
        let Some(identity) = SocketIdentity::capture_if_present(&config.socket())? else {
            return Ok(None);
        };
        Self::connect_for_identity(config, identity, timeouts)
            .await
            .map(Some)
    }

    async fn connect_for_identity(
        config: &AuthorityRuntimeConfig,
        identity: SocketIdentity,
        timeouts: ProbeTimeouts,
    ) -> Result<Self, AuthorityRuntimeError> {
        let channel = connect_owner_only_for_identity_with_timeouts(
            config,
            identity,
            timeouts.connect,
            crate::transport::REQUEST_TIMEOUT,
        )
        .await?;
        Self::over(channel, timeouts.info).await
    }

    /// Probe an authority endpoint without ever replaying `GetAuthorityInfo` to
    /// the same socket identity. When an atomic socket replacement publishes a
    /// distinct `0o600` socket inode while the first attempt observed the
    /// retiring socket, try the new socket identity once.
    async fn probe_endpoint(
        config: &AuthorityRuntimeConfig,
        timeouts: ProbeTimeouts,
    ) -> Result<EndpointProbe, AuthorityRuntimeError> {
        config.validate()?;
        let Some(first_identity) = SocketIdentity::capture_if_present(&config.socket())? else {
            return Ok(EndpointProbe::Absent);
        };
        match Self::connect_for_identity(config, first_identity.clone(), timeouts).await {
            Ok(client) => Ok(EndpointProbe::Connected(Box::new(client))),
            Err(
                first_error @ (AuthorityRuntimeError::Connect | AuthorityRuntimeError::TimedOut),
            ) => match classify_unconnectable(config, &first_identity)? {
                UnconnectableState::Absent => Ok(EndpointProbe::Absent),
                UnconnectableState::Refused => Ok(EndpointProbe::StaleSocket),
                UnconnectableState::AmbiguousLive => Err(first_error),
                UnconnectableState::Replaced(second_identity) => {
                    match Self::connect_for_identity(config, second_identity.clone(), timeouts)
                        .await
                    {
                        Ok(client) => Ok(EndpointProbe::Connected(Box::new(client))),
                        Err(
                            second_error @ (AuthorityRuntimeError::Connect
                            | AuthorityRuntimeError::TimedOut),
                        ) => match classify_unconnectable(config, &second_identity)? {
                            UnconnectableState::Absent => Ok(EndpointProbe::Absent),
                            UnconnectableState::Refused => Ok(EndpointProbe::StaleSocket),
                            UnconnectableState::Replaced(_) | UnconnectableState::AmbiguousLive => {
                                Err(second_error)
                            }
                        },
                        Err(error) => Err(error),
                    }
                }
            },
            Err(error) => Err(error),
        }
    }

    /// A client whose control calls each run for at most `deadline`, so a
    /// test can pass the control deadline without waiting out the real one.
    #[cfg(test)]
    pub(crate) async fn connect_with_request_deadline(
        config: &AuthorityRuntimeConfig,
        deadline: std::time::Duration,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::over(
            connect_owner_only_with_timeout(config, deadline).await?,
            INFO_REQUEST_TIMEOUT,
        )
        .await
    }

    async fn over(
        channel: tonic::transport::Channel,
        info_timeout: Duration,
    ) -> Result<Self, AuthorityRuntimeError> {
        let mut inner = LocalCredentialAuthorityServiceClient::new(channel)
            .max_decoding_message_size(MAX_RPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_RPC_MESSAGE_BYTES);
        let response = match tokio::time::timeout(
            info_timeout,
            inner.get_authority_info(v1::GetAuthorityInfoRequest {}),
        )
        .await
        {
            Ok(Ok(response)) => response.into_inner(),
            Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => {
                return Err(AuthorityRuntimeError::TimedOut);
            }
            Ok(Err(_)) => return Err(AuthorityRuntimeError::Connect),
            Err(_) => return Err(AuthorityRuntimeError::TimedOut),
        };
        // An authority in the supported range keeps serving after an update.
        if !(MINIMUM_AUTHORITY_PROTOCOL_VERSION..=AUTHORITY_PROTOCOL_VERSION)
            .contains(&response.protocol_version)
        {
            return Err(AuthorityRuntimeError::ProtocolMismatch);
        }
        let info = AuthorityInfo {
            protocol_version: response.protocol_version,
            protected_store_persistence: persistence_from_proto(
                response.protected_store_persistence,
            )
            .map_err(|_| AuthorityRuntimeError::ProtocolMismatch)?,
            protected_store: store_from_proto(&response.protected_store_backend)?,
            broker_runner_protocol: (response.broker_runner_protocol != 0)
                .then_some(response.broker_runner_protocol),
        };
        Ok(Self { inner, info })
    }
}

fn store_from_proto(value: &str) -> Result<Option<AuthorityProtectedStore>, AuthorityRuntimeError> {
    if value.is_empty() {
        return Ok(None);
    }
    AuthorityProtectedStore::from_record(value)
        .map(Some)
        .ok_or(AuthorityRuntimeError::ProtocolMismatch)
}

fn terminate_unadmitted_child(child: &mut impl SpawnedAuthority) {
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn classify_unconnectable(
    config: &AuthorityRuntimeConfig,
    attempted_identity: &SocketIdentity,
) -> Result<UnconnectableState, AuthorityRuntimeError> {
    let socket = config.socket();
    let Some(current_identity) = SocketIdentity::capture_if_present(&socket)? else {
        return Ok(UnconnectableState::Absent);
    };
    if &current_identity != attempted_identity {
        return Ok(UnconnectableState::Replaced(current_identity));
    }
    Ok(match std::os::unix::net::UnixStream::connect(&socket) {
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            UnconnectableState::Refused
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => UnconnectableState::Absent,
        Ok(_) | Err(_) => UnconnectableState::AmbiguousLive,
    })
}

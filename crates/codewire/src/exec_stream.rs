//! Additional `ExecService` helpers (`Exec` with explicit transport timeout
//! buffer, `StreamExec`, and `Run` with optional timeout) kept outside `lib.rs`.

use std::time::Duration;

use crate::{
    ClientError, CodewireClient, ExecRequest, ExecResponse, RunRequest, RunSession,
    RunSessionInput, RunStart, StreamExecRequest, StreamExecResponse, run_request,
    run_stream_driver,
};

impl CodewireClient {
    /// Runs `ExecService.Exec` with an explicit transport timeout (used by the
    /// high-level `Sandbox` layer to give server-enforced command timeouts a
    /// transport buffer so structured `DEADLINE_EXCEEDED` arrives first).
    pub(crate) async fn exec_with_transport_timeout(
        &self,
        request: ExecRequest,
        transport_timeout: Duration,
    ) -> Result<ExecResponse, ClientError> {
        self.inner
            .exec
            .exec_with_options(
                request,
                self.auth_options().await?.with_timeout(transport_timeout),
            )
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Starts `ExecService.Run` with an optional whole-call transport timeout.
    pub(crate) async fn run_with_transport_timeout(
        &self,
        start: RunStart,
        transport_timeout: Option<Duration>,
    ) -> Result<RunSession, ClientError> {
        let mut options = self.auth_options().await?;
        if let Some(timeout) = transport_timeout {
            options = options.with_timeout(timeout);
        }
        let mut stream = self
            .inner
            .exec
            .run_with_options(options)
            .await
            .map_err(ClientError::from)?;
        stream
            .send(RunRequest {
                input: Some(run_request::Input::Start(Box::new(start))),
                ..Default::default()
            })
            .await
            .map_err(ClientError::from)?;

        let (input_tx, input_rx) = tokio::sync::mpsc::channel(32);
        let (output_tx, output_rx) = tokio::sync::mpsc::channel(32);
        let (terminal_error_tx, terminal_error_rx) = tokio::sync::watch::channel(None);
        let driver = tokio::spawn(run_stream_driver(
            stream,
            input_rx,
            output_tx,
            terminal_error_tx,
        ));
        Ok(RunSession {
            input: RunSessionInput {
                input: input_tx,
                terminal_error: terminal_error_rx,
            },
            output: output_rx,
            driver,
        })
    }

    /// Streams `ExecService.StreamExec` events to `on_event`, honoring an
    /// optional transport timeout.
    pub async fn stream_exec(
        &self,
        request: StreamExecRequest,
        timeout: Option<Duration>,
        mut on_event: impl FnMut(StreamExecResponse),
    ) -> Result<(), ClientError> {
        let mut options = self.auth_options().await?;
        if let Some(timeout) = timeout {
            options = options.with_timeout(timeout);
        }
        let mut stream = self
            .inner
            .exec
            .stream_exec_with_options(request, options)
            .await
            .map_err(ClientError::from)?;
        while let Some(message) = stream
            .message::<StreamExecResponse>()
            .await
            .map_err(ClientError::from)?
        {
            on_event(message.to_owned_message());
        }
        Ok(())
    }
}

//! Background driver for a ConnectRPC `AttachSession` bidirectional stream.

use connectrpc::ConnectError;

use crate::{
    AttachSessionRequest, AttachSessionResponse, AttachSessionResponseView, ClientError,
    EnvironmentSessionState, attach_session_request, attach_session_response,
};

enum StreamInput {
    Open,
    Closed,
    Failed(ClientError),
}

pub(crate) async fn attach_session_stream_driver<B>(
    mut stream: connectrpc::client::BidiStream<
        B,
        AttachSessionRequest,
        AttachSessionResponseView<'static>,
    >,
    mut input: tokio::sync::mpsc::Receiver<AttachSessionRequest>,
    output: tokio::sync::mpsc::Sender<Result<AttachSessionResponse, ClientError>>,
    terminal_error: tokio::sync::watch::Sender<Option<ClientError>>,
) where
    B: connectrpc::http_body::Body<Data = bytes::Bytes> + Send + Unpin + 'static,
    B::Error: std::fmt::Display,
{
    let mut input_state = StreamInput::Open;
    loop {
        tokio::select! {
            request = input.recv(), if matches!(input_state, StreamInput::Open) => {
                let Some(request) = request else {
                    stream.close_send();
                    input_state = StreamInput::Closed;
                    continue;
                };
                let detach = matches!(
                    request.input.as_ref(),
                    Some(attach_session_request::Input::Detach(_))
                );
                if let Err(error) = stream.send(request).await {
                    // The server may have already finished an ended session and
                    // closed its request half while output and terminal status
                    // are still buffered on the response side. Drain responses
                    // first and report this error only if no terminal status
                    // arrives before EOF.
                    stream.close_send();
                    input_state = StreamInput::Failed(ClientError::from(error));
                    continue;
                }
                if detach {
                    stream.close_send();
                    input_state = StreamInput::Closed;
                }
            }
            response = stream.message::<AttachSessionResponse>() => {
                match response {
                    Ok(Some(response)) => {
                        let response = response.to_owned_message();
                        let terminal = attachment_response_is_terminal(&response);
                        if terminal {
                            stream.close_send();
                        }
                        if output.send(Ok(response)).await.is_err() {
                            return;
                        }
                        if terminal {
                            match stream.message::<AttachSessionResponse>().await {
                                Ok(None) => return,
                                Ok(Some(_)) => {
                                    report_attachment_stream_error(
                                        &output,
                                        &terminal_error,
                                        ConnectError::internal(
                                            "environment session attachment emitted data after terminal status",
                                        ),
                                    )
                                    .await;
                                    return;
                                }
                                Err(error) => {
                                    report_attachment_stream_error(&output, &terminal_error, error).await;
                                    return;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        if let StreamInput::Failed(error) = input_state {
                            report_attachment_stream_error(&output, &terminal_error, error).await;
                        }
                        return;
                    }
                    Err(error) => {
                        report_attachment_stream_error(&output, &terminal_error, error).await;
                        return;
                    }
                }
            }
        }
    }
}

pub(crate) fn attachment_response_is_terminal(response: &AttachSessionResponse) -> bool {
    let Some(attach_session_response::Event::Status(status)) = response.event.as_ref() else {
        return false;
    };
    let Some(session) = status.session.as_option() else {
        return false;
    };
    matches!(
        session.state.as_known(),
        Some(
            EnvironmentSessionState::Stopped
                | EnvironmentSessionState::Exited
                | EnvironmentSessionState::Failed
                | EnvironmentSessionState::Interrupted
        )
    )
}

async fn report_attachment_stream_error(
    output: &tokio::sync::mpsc::Sender<Result<AttachSessionResponse, ClientError>>,
    terminal_error: &tokio::sync::watch::Sender<Option<ClientError>>,
    error: impl Into<ClientError>,
) {
    let error = error.into();
    // Receivers may already be dropped when the caller abandons the attachment.
    let _ = terminal_error.send(Some(error.clone()));
    let _ = output.send(Err(error)).await;
}

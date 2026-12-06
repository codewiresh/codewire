use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use connectrpc::{
    BidiStreamingHandler, ConnectError, Handler, RequestContext, Response, Router, Server,
    ServiceResult, ServiceStream,
};
use futures_util::StreamExt as _;

use crate::{
    ClientConfig, CodewireClient, CommandRunOptions, Environment, EnvironmentState,
    GetEnvironmentRequest, GetEnvironmentResponse, RunRequest, RunResponse, StaticTokenProvider,
    run_request, run_response,
};

#[derive(Clone, Copy)]
enum RunMode {
    EchoAfterCloseStdin,
    DelayedEcho(Duration),
    SilentEarlyExitZero,
    PartialOutputAbortWithoutExit,
    DeadlineExceeded,
}

#[derive(Default)]
struct RunServerRecord {
    stdin_chunks: AtomicUsize,
    saw_close_stdin: AtomicBool,
    start_timeout: std::sync::Mutex<Option<Duration>>,
}

struct FakeGetEnv;

impl Handler<GetEnvironmentRequest, GetEnvironmentResponse> for FakeGetEnv {
    type Body = GetEnvironmentResponse;

    fn call(
        &self,
        _ctx: RequestContext,
        _req: GetEnvironmentRequest,
    ) -> Pin<Box<dyn std::future::Future<Output = ServiceResult<Self::Body>> + Send + 'static>>
    {
        Box::pin(async move {
            Ok(Response::new(GetEnvironmentResponse {
                environment: Environment {
                    id: "sb_run".into(),
                    org_id: "org_123".into(),
                    state: EnvironmentState::Running.into(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }))
        })
    }
}

struct FakeRun {
    mode: RunMode,
    record: Arc<RunServerRecord>,
}

impl BidiStreamingHandler<RunRequest, RunResponse> for FakeRun {
    type Item = RunResponse;

    fn call(
        &self,
        _ctx: RequestContext,
        mut requests: ServiceStream<RunRequest>,
    ) -> Pin<
        Box<
            dyn std::future::Future<Output = ServiceResult<ServiceStream<Self::Item>>>
                + Send
                + 'static,
        >,
    > {
        let mode = self.mode;
        let record = Arc::clone(&self.record);
        Box::pin(async move {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<RunResponse, ConnectError>>(16);
            tokio::spawn(async move {
                let mut stdin_all = Vec::new();
                let mut saw_start = false;

                while let Some(item) = requests.next().await {
                    let Ok(decoded) = item else {
                        break;
                    };
                    match decoded.input {
                        Some(run_request::Input::Start(start)) => {
                            saw_start = true;
                            if let Some(d) = start
                                .timeout
                                .into_option()
                                .and_then(|t| Duration::try_from(t).ok())
                            {
                                *record.start_timeout.lock().unwrap() = Some(d);
                            }
                            match mode {
                                RunMode::SilentEarlyExitZero => {
                                    let _ = tx
                                        .send(Ok(RunResponse {
                                            event: Some(run_response::Event::ExitCode(0)),
                                            ..Default::default()
                                        }))
                                        .await;
                                    return;
                                }
                                RunMode::PartialOutputAbortWithoutExit => {
                                    let _ = tx
                                        .send(Ok(RunResponse {
                                            event: Some(run_response::Event::Stdout(
                                                b"partial".to_vec(),
                                            )),
                                            ..Default::default()
                                        }))
                                        .await;
                                    let _ = tx
                                        .send(Err(ConnectError::internal("stream aborted")))
                                        .await;
                                    return;
                                }
                                RunMode::DeadlineExceeded => {
                                    let _ = tx
                                        .send(Err(ConnectError::deadline_exceeded(
                                            "command timed out",
                                        )))
                                        .await;
                                    return;
                                }
                                _ => {}
                            }
                        }
                        Some(run_request::Input::Stdin(chunk)) => {
                            record.stdin_chunks.fetch_add(1, Ordering::SeqCst);
                            stdin_all.extend_from_slice(&chunk);
                        }
                        Some(run_request::Input::CloseStdin(_)) => {
                            record.saw_close_stdin.store(true, Ordering::SeqCst);
                            break;
                        }
                        _ => {}
                    }
                }

                if saw_start {
                    if let RunMode::DelayedEcho(delay) = mode {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = tx
                        .send(Ok(RunResponse {
                            event: Some(run_response::Event::Stdout(stdin_all)),
                            ..Default::default()
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunResponse {
                            event: Some(run_response::Event::ExitCode(0)),
                            ..Default::default()
                        }))
                        .await;
                }
            });

            let stream: ServiceStream<RunResponse> =
                Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                }));
            Ok(Response::new(stream))
        })
    }
}

async fn spawn_h2_run_server(mode: RunMode) -> (SocketAddr, Arc<RunServerRecord>) {
    let record = Arc::new(RunServerRecord::default());
    let router = Router::new()
        .route(
            "codewire.v1.EnvironmentService",
            "GetEnvironment",
            FakeGetEnv,
        )
        .route_bidi_stream(
            "codewire.v1.ExecService",
            "Run",
            FakeRun {
                mode,
                record: Arc::clone(&record),
            },
        );
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = server.serve(router).await;
    });
    (addr, record)
}

fn h2_client(addr: SocketAddr, unary_timeout: Option<Duration>) -> CodewireClient {
    let mut config = ClientConfig::new(format!("http://{addr}")).unwrap();
    if let Some(t) = unary_timeout {
        config = config.with_unary_timeout(t);
    }
    let http = reqwest::Client::builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    CodewireClient::with_http(config, StaticTokenProvider::new("cw_test").unwrap(), http).unwrap()
}

#[tokio::test]
async fn run_with_stdin_chunks_large_payload_and_closes_stdin() {
    let (addr, record) = spawn_h2_run_server(RunMode::EchoAfterCloseStdin).await;
    let client = h2_client(addr, None);
    let sb = client
        .sandboxes("org_123")
        .unwrap()
        .get("sb_run")
        .await
        .unwrap();

    let payload = b"hello-stdin-".repeat(4000); // 48 KiB (> 32 KiB chunk size)
    let res = sb
        .commands()
        .run(
            ["cat"],
            CommandRunOptions::new()
                .stdin(payload.clone())
                .timeout(Duration::from_secs(15)),
        )
        .await
        .expect("run with stdin");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout.as_bytes(), payload.as_slice());
    assert!(record.stdin_chunks.load(Ordering::SeqCst) >= 2);
    assert!(record.saw_close_stdin.load(Ordering::SeqCst));
    assert_eq!(
        *record.start_timeout.lock().unwrap(),
        Some(Duration::from_secs(15))
    );
}

#[tokio::test]
async fn run_with_stdin_does_not_inherit_unary_timeout() {
    let (addr, _record) =
        spawn_h2_run_server(RunMode::DelayedEcho(Duration::from_millis(180))).await;
    let client = h2_client(addr, Some(Duration::from_millis(80)));
    let sb = client
        .sandboxes("org_123")
        .unwrap()
        .get("sb_run")
        .await
        .unwrap();

    let res = sb
        .commands()
        .run(
            ["cat"],
            CommandRunOptions::new().stdin(b"slow-stdin".to_vec()),
        )
        .await
        .expect("run with stdin should not inherit 80ms unary timeout");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "slow-stdin");
}

#[tokio::test]
async fn run_with_stdin_silent_early_exit_zero_succeeds_with_large_stdin() {
    let (addr, _record) = spawn_h2_run_server(RunMode::SilentEarlyExitZero).await;
    let client = h2_client(addr, None);
    let sb = client
        .sandboxes("org_123")
        .unwrap()
        .get("sb_run")
        .await
        .unwrap();

    let huge_stdin = vec![b'a'; 2 * 1024 * 1024];
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        sb.commands()
            .run(["true"], CommandRunOptions::new().stdin(huge_stdin)),
    )
    .await
    .expect("must not hang on early exit with large stdin")
    .expect("silent early exit 0 must succeed");
    assert_eq!(res.exit_code, 0);
    assert!(res.stdout.is_empty());
    assert!(res.stderr.is_empty());
}

#[tokio::test]
async fn run_with_stdin_surfaces_timeout_and_mid_stream_abort() {
    let (addr_timeout, _) = spawn_h2_run_server(RunMode::DeadlineExceeded).await;
    let client_t = h2_client(addr_timeout, None);
    let sb_t = client_t
        .sandboxes("org_123")
        .unwrap()
        .get("sb_run")
        .await
        .unwrap();
    let err = sb_t
        .commands()
        .run(
            ["sleep", "10"],
            CommandRunOptions::new()
                .stdin(b"data".to_vec())
                .timeout(Duration::from_secs(1)),
        )
        .await
        .err()
        .unwrap();
    assert!(err.is_timeout());

    let (addr_abort, _) = spawn_h2_run_server(RunMode::PartialOutputAbortWithoutExit).await;
    let client_a = h2_client(addr_abort, None);
    let sb_a = client_a
        .sandboxes("org_123")
        .unwrap()
        .get("sb_run")
        .await
        .unwrap();
    let err = sb_a
        .commands()
        .run(
            ["partial"],
            CommandRunOptions::new().stdin(vec![b'x'; 512 * 1024]),
        )
        .await
        .err()
        .unwrap();
    assert!(!err.is_command_exit());
}

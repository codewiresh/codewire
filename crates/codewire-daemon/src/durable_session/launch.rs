//! What a session's launch starts from: its configuration, and a PTY
//! session's environment built under it.

use std::borrow::Cow;

use super::{PersistedSession, SessionEngine};
use crate::Config;
use crate::launch::Launch;

impl SessionEngine {
    /// [`CredentialBridge::launch_config`](crate::credential_bridge::CredentialBridge::launch_config)
    /// for this daemon's configuration.
    pub(super) async fn launch_config(&self) -> Cow<'_, Config> {
        self.inner
            .credential_bridge
            .launch_config(&self.inner.config)
            .await
    }

    /// One PTY session's launch, through the one path `cw exec` and every
    /// PTY take (#6179).
    pub(super) async fn pty_launch(
        &self,
        snapshot: &PersistedSession,
    ) -> Result<Launch<'_>, String> {
        crate::launch::prepare_pty(
            &self.inner.credential_bridge,
            &self.inner.config,
            &snapshot.env,
            &snapshot.term,
            &self.inner.display,
        )
        .await
        .map_err(|error| format!("prepare session PTY environment: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use codewire_daemon_proto::daemon::v1;

    use crate::durable_session::tests::test_engine;
    use crate::env::DEFAULT_PTY_TERM;

    async fn run_detached_and_read_output(
        engine: &super::SessionEngine,
        pty: bool,
        term: &str,
        env: Vec<String>,
    ) -> String {
        let session = engine
            .launch(v1::LaunchSessionRequest {
                command: vec![
                    "sh".into(),
                    "-c".into(),
                    "printf 'TERM=<%s>\\n' \"${TERM-unset}\"".into(),
                ],
                env,
                pty,
                term: term.into(),
                width: 80,
                height: 24,
                ..Default::default()
            })
            .await
            .expect("launch session");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let record = engine.get(&session.session_id).await.expect("get session");
            if record.state == v1::SessionLifecycleState::Exited as i32
                || record.state == v1::SessionLifecycleState::Failed as i32
            {
                assert_eq!(
                    record.state,
                    v1::SessionLifecycleState::Exited as i32,
                    "session failed: {}",
                    record.status_message
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for session {} to exit (state={})",
                session.session_id,
                record.state
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let output = engine
            .read_output(v1::ReadSessionOutputRequest {
                session_id: session.session_id,
                offset: 0,
                limit: 4096,
                allow_history_gap: false,
            })
            .await
            .expect("read session output");
        let bytes = output
            .chunks
            .into_iter()
            .flat_map(|chunk| chunk.data)
            .collect::<Vec<_>>();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn detached_pty_session_defaults_empty_term_while_preserving_explicit_and_non_pty() {
        let temp = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(temp.path().join("workspace")).expect("workspace dir");
        std::fs::create_dir_all(temp.path().join("home")).expect("home dir");
        let engine = test_engine(temp.path());

        let default_pty = run_detached_and_read_output(&engine, true, "", Vec::new()).await;
        assert!(
            default_pty.contains(&format!("TERM=<{DEFAULT_PTY_TERM}>")),
            "detached PTY without TERM should get default, got: {default_pty:?}"
        );

        let explicit_term = run_detached_and_read_output(&engine, true, "vt100", Vec::new()).await;
        assert!(
            explicit_term.contains("TERM=<vt100>"),
            "detached PTY with explicit term should preserve it, got: {explicit_term:?}"
        );

        let explicit_env =
            run_detached_and_read_output(&engine, true, "", vec!["TERM=screen-256color".into()])
                .await;
        assert!(
            explicit_env.contains("TERM=<screen-256color>"),
            "detached PTY with explicit env TERM should preserve it, got: {explicit_env:?}"
        );

        let non_pty_empty =
            run_detached_and_read_output(&engine, false, "", vec!["TERM=".into()]).await;
        assert_eq!(
            non_pty_empty, "TERM=<>\n",
            "non-PTY session must preserve empty TERM"
        );
    }
}

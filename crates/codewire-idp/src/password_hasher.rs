//! Bounded blocking executor for CPU- and memory-intensive password and client
//! secret hashing (Argon2id at 64 MiB/op and Bcrypt).
//!
//! All online Argon2id and Bcrypt operations in `codewire-idp` MUST go through
//! this module so they never run synchronously on Tokio async worker threads,
//! never exceed the replica's concurrency/memory budget, and reject oversized
//! inputs before acquiring a slot.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::Semaphore;

/// Maximum accepted password length in bytes (matches `validate_password`).
pub(crate) const MAX_PASSWORD_BYTES: usize = 128;

/// Maximum accepted OAuth client secret length in bytes before invoking bcrypt.
pub(crate) const MAX_CLIENT_SECRET_BYTES: usize = 256;

/// Default maximum time a request waits for a hashing slot before failing fast
/// with `PasswordHashError::Busy`.
const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

static GLOBAL_LIMITER: OnceLock<PasswordHashLimiter> = OnceLock::new();

/// Failure returned by [`PasswordHashLimiter`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PasswordHashError {
    /// All hashing slots were occupied past the acquire timeout.
    #[error("password hashing capacity temporarily exhausted")]
    Busy,
    /// Input exceeded the maximum allowed byte length.
    #[error("password exceeds maximum allowed length")]
    TooLong,
    /// Underlying hashing or blocking-pool execution failure.
    #[error("password hashing failed: {0}")]
    Internal(String),
}

/// Semaphore-bounded `spawn_blocking` executor for password/secret hashing.
#[derive(Clone)]
pub(crate) struct PasswordHashLimiter {
    semaphore: Arc<Semaphore>,
    acquire_timeout: Duration,
}

impl PasswordHashLimiter {
    /// Construct a limiter with explicit concurrency and wait bounds.
    pub(crate) fn new(max_concurrent: usize, acquire_timeout: Duration) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            acquire_timeout,
        }
    }

    /// Process-wide limiter shared by all IdP Argon2id and Bcrypt call sites.
    ///
    /// Sized to `clamp(num_cpus / 2, 2, 4)` so concurrent 64 MiB Argon2id
    /// operations stay bounded at 128–256 MiB peak memory while leaving async
    /// workers responsive.
    pub(crate) fn global() -> &'static Self {
        GLOBAL_LIMITER.get_or_init(|| {
            let cpus = std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(2);
            let max_concurrent = (cpus / 2).clamp(2, 4);
            Self::new(max_concurrent, DEFAULT_ACQUIRE_TIMEOUT)
        })
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Acquire a bounded concurrency permit and run `op` on Tokio's blocking
    /// thread pool, holding the permit until `op` finishes.
    pub(crate) async fn run_blocking<T, F>(&self, op: F) -> Result<T, PasswordHashError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| PasswordHashError::Busy)?
        .map_err(|_| PasswordHashError::Busy)?;

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            op()
        })
        .await
        .map_err(|err| PasswordHashError::Internal(err.to_string()))
    }

    /// Hash a password with Argon2id on the blocking pool under the semaphore.
    pub(crate) async fn hash_password(
        &self,
        password: String,
    ) -> Result<String, PasswordHashError> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Err(PasswordHashError::TooLong);
        }
        self.run_blocking(move || crate::auth_session::hash_password(&password))
            .await?
            .map_err(|err| PasswordHashError::Internal(err.to_string()))
    }

    /// Verify a password against an Argon2id PHC hash on the blocking pool
    /// under the semaphore. Oversized candidates return `Ok(false)` immediately
    /// without consuming a semaphore slot or invoking Argon2id.
    pub(crate) async fn verify_password(
        &self,
        password: String,
        encoded_hash: String,
    ) -> Result<bool, PasswordHashError> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Ok(false);
        }
        self.run_blocking(move || crate::auth_session::verify_password(&password, &encoded_hash))
            .await
    }

    /// Verify an OAuth client secret against a bcrypt hash on the blocking pool
    /// under the semaphore. Oversized candidates return `Ok(false)` immediately
    /// without consuming a semaphore slot or invoking bcrypt.
    pub(crate) async fn verify_bcrypt_secret(
        &self,
        secret: String,
        encoded_hash: String,
    ) -> Result<bool, PasswordHashError> {
        if secret.len() > MAX_CLIENT_SECRET_BYTES {
            return Ok(false);
        }
        self.run_blocking(move || bcrypt::verify(&secret, &encoded_hash).unwrap_or(false))
            .await
    }
}

/// Hash a password using the process-wide bounded executor.
pub(crate) async fn hash_password_async(password: String) -> Result<String, PasswordHashError> {
    PasswordHashLimiter::global().hash_password(password).await
}

/// Verify an Argon2id password using the process-wide bounded executor.
pub(crate) async fn verify_password_async(
    password: String,
    encoded_hash: String,
) -> Result<bool, PasswordHashError> {
    PasswordHashLimiter::global()
        .verify_password(password, encoded_hash)
        .await
}

/// Verify a bcrypt OAuth client secret using the process-wide bounded executor.
pub(crate) async fn verify_bcrypt_secret_async(
    secret: String,
    encoded_hash: String,
) -> Result<bool, PasswordHashError> {
    PasswordHashLimiter::global()
        .verify_bcrypt_secret(secret, encoded_hash)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[tokio::test]
    async fn oversized_password_rejected_before_acquiring_semaphore() {
        let limiter = PasswordHashLimiter::new(1, Duration::from_millis(20));
        // Exhaust the sole permit so any attempt to acquire it would time out.
        let _held = Arc::clone(&limiter.semaphore)
            .acquire_owned()
            .await
            .unwrap();
        assert_eq!(limiter.available_permits(), 0);

        let oversized = "A".repeat(MAX_PASSWORD_BYTES + 1);
        let verified = limiter
            .verify_password(
                oversized.clone(),
                "$argon2id$v=19$m=65536,t=3,p=2$aa$bb".into(),
            )
            .await
            .expect("oversized verify must short-circuit without waiting for semaphore");
        assert!(!verified);

        let hashed = limiter.hash_password(oversized).await;
        assert_eq!(hashed, Err(PasswordHashError::TooLong));
    }

    #[tokio::test]
    async fn oversized_bcrypt_secret_rejected_before_acquiring_semaphore() {
        let limiter = PasswordHashLimiter::new(1, Duration::from_millis(20));
        let _held = Arc::clone(&limiter.semaphore)
            .acquire_owned()
            .await
            .unwrap();
        assert_eq!(limiter.available_permits(), 0);

        let oversized = "S".repeat(MAX_CLIENT_SECRET_BYTES + 1);
        let verified = limiter
            .verify_bcrypt_secret(oversized, "$2b$04$invalid".into())
            .await
            .expect("oversized bcrypt secret must short-circuit without waiting for semaphore");
        assert!(!verified);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_semaphore_caps_concurrency_and_returns_busy_on_saturation() {
        let limiter = PasswordHashLimiter::new(2, Duration::from_millis(50));
        let entered = Arc::new(Barrier::new(3));
        let release = Arc::new(Barrier::new(3));

        let mut handles = Vec::new();
        for _ in 0..2 {
            let l = limiter.clone();
            let e = Arc::clone(&entered);
            let r = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                l.run_blocking(move || {
                    e.wait();
                    r.wait();
                    42usize
                })
                .await
            }));
        }

        // Wait until both blocking slots are actively occupied.
        tokio::task::spawn_blocking({
            let e = Arc::clone(&entered);
            move || e.wait()
        })
        .await
        .unwrap();
        assert_eq!(limiter.available_permits(), 0);

        // A third concurrent request must fail fast with Busy rather than
        // spawning unbounded blocking work.
        let overflow = limiter.run_blocking(|| 99usize).await;
        assert_eq!(overflow, Err(PasswordHashError::Busy));

        // Release the two in-flight tasks and confirm permits recover.
        tokio::task::spawn_blocking({
            let r = Arc::clone(&release);
            move || r.wait()
        })
        .await
        .unwrap();
        for h in handles {
            assert_eq!(h.await.unwrap(), Ok(42));
        }
        assert_eq!(limiter.available_permits(), 2);
        assert_eq!(limiter.run_blocking(|| 7usize).await, Ok(7));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn hashing_executes_off_async_worker_thread_via_spawn_blocking() {
        let limiter = PasswordHashLimiter::new(2, Duration::from_secs(2));
        let async_thread = std::thread::current().id();
        let blocking_thread = limiter
            .run_blocking(|| std::thread::current().id())
            .await
            .unwrap();
        assert_ne!(
            async_thread, blocking_thread,
            "password hashing must execute on Tokio's blocking pool, never on the async worker"
        );

        let phc = limiter
            .hash_password("CorrectHorse9#xy".into())
            .await
            .unwrap();
        assert!(
            limiter
                .verify_password("CorrectHorse9#xy".into(), phc.clone())
                .await
                .unwrap()
        );
        assert!(
            !limiter
                .verify_password("wrong-password".into(), phc)
                .await
                .unwrap()
        );

        let bcrypt_hash = bcrypt::hash("client-secret-value", 4).unwrap();
        assert!(
            limiter
                .verify_bcrypt_secret("client-secret-value".into(), bcrypt_hash.clone())
                .await
                .unwrap()
        );
        assert!(
            !limiter
                .verify_bcrypt_secret("wrong-secret".into(), bcrypt_hash)
                .await
                .unwrap()
        );
    }
}

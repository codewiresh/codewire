//! In-TEE SEV-SNP Trustee key custody, `MSG_KEY_REQ` bare-metal sealing,
//! RA-TLS peer join (`M_v1 <-> M_v1`), M-of-N signed upgrade handoff
//! (`M_v1 -> M_v2`), and short-lived least-privilege orchestration auth.

pub mod auth;
pub mod peer_sync;
pub mod sealing;
pub mod server;
pub mod tmwk;
pub mod vcek;

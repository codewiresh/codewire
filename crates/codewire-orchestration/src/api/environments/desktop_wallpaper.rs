//! Per-sandbox XFCE desktop wallpaper preference (`anime` vs `black`).

use std::borrow::Cow;

use axum::http::StatusCode;
use buffa::EnumValue;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use serde::{Deserialize, Serialize};

use super::{ApiState, coded, log_audit_event, require_environment_access};

/// Which wallpaper mode XFCE uses when this Sandbox's desktop starts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentDesktopWallpaper {
    #[default]
    Anime,
    Black,
}

impl EnvironmentDesktopWallpaper {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anime => "anime",
            Self::Black => "black",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "anime" => Some(Self::Anime),
            "black" => Some(Self::Black),
            _ => None,
        }
    }

    /// Parses wallpaper on `CreateEnvironmentRequest`, where unspecified
    /// defaults to `anime`.
    pub fn from_create_proto(
        value: EnumValue<proto::EnvironmentDesktopWallpaper>,
    ) -> AppResult<Self> {
        match value.as_known() {
            Some(proto::EnvironmentDesktopWallpaper::Unspecified)
            | Some(proto::EnvironmentDesktopWallpaper::Anime) => Ok(Self::Anime),
            Some(proto::EnvironmentDesktopWallpaper::Black) => Ok(Self::Black),
            None => Err(invalid_desktop_wallpaper_error()),
        }
    }

    /// Parses wallpaper on `SetEnvironmentDesktopWallpaperRequest`, where an
    /// explicit choice is required.
    pub fn from_set_proto(value: EnumValue<proto::EnvironmentDesktopWallpaper>) -> AppResult<Self> {
        match value.as_known() {
            Some(proto::EnvironmentDesktopWallpaper::Anime) => Ok(Self::Anime),
            Some(proto::EnvironmentDesktopWallpaper::Black) => Ok(Self::Black),
            Some(proto::EnvironmentDesktopWallpaper::Unspecified) | None => {
                Err(invalid_desktop_wallpaper_error())
            }
        }
    }

    pub const fn to_proto(self) -> proto::EnvironmentDesktopWallpaper {
        match self {
            Self::Anime => proto::EnvironmentDesktopWallpaper::Anime,
            Self::Black => proto::EnvironmentDesktopWallpaper::Black,
        }
    }
}

fn invalid_desktop_wallpaper_error() -> AppError {
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: Cow::Borrowed("/desktop_wallpaper"),
            message: Cow::Borrowed("must be anime or black"),
        }],
    }
}

/// Changes a Sandbox's XFCE desktop wallpaper mode between `anime` and `black`.
pub(crate) async fn set_environment_desktop_wallpaper_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    desktop_wallpaper: EnvironmentDesktopWallpaper,
) -> AppResult<EnvironmentDesktopWallpaper> {
    require_environment_access(
        &state.pool,
        user,
        org_id,
        env_id,
        "operator",
        "only environment operators can change desktop wallpaper",
    )
    .await?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let mut tx = state.pool.begin().await?;
        let updated: Option<String> = sqlx::query_scalar(
            "UPDATE environments SET desktop_wallpaper = $3 \
             WHERE id = $1 AND org_id = $2 AND state NOT IN ('destroyed', 'destroying') \
             RETURNING id",
        )
        .bind(env_id)
        .bind(org_id)
        .bind(desktop_wallpaper.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        if updated.is_none() {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment is already destroyed or not found",
            ));
        }
        tx.commit().await?;
        log_audit_event(
            &state.pool,
            "environment.desktop_wallpaper.changed",
            &user.user_id,
            serde_json::json!({
                "org_id": org_id,
                "environment_id": env_id,
                "desktop_wallpaper": desktop_wallpaper.as_str(),
            }),
        )
        .await;
        Ok(())
    })
    .await?;

    Ok(desktop_wallpaper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_wallpaper_proto_round_trip() {
        assert_eq!(
            EnvironmentDesktopWallpaper::from_create_proto(
                proto::EnvironmentDesktopWallpaper::Unspecified.into()
            )
            .unwrap(),
            EnvironmentDesktopWallpaper::Anime
        );
        assert_eq!(
            EnvironmentDesktopWallpaper::from_create_proto(
                proto::EnvironmentDesktopWallpaper::Anime.into()
            )
            .unwrap(),
            EnvironmentDesktopWallpaper::Anime
        );
        assert_eq!(
            EnvironmentDesktopWallpaper::from_create_proto(
                proto::EnvironmentDesktopWallpaper::Black.into()
            )
            .unwrap(),
            EnvironmentDesktopWallpaper::Black
        );
        assert!(
            EnvironmentDesktopWallpaper::from_set_proto(
                proto::EnvironmentDesktopWallpaper::Unspecified.into()
            )
            .is_err()
        );
        assert_eq!(
            EnvironmentDesktopWallpaper::Anime.to_proto(),
            proto::EnvironmentDesktopWallpaper::Anime
        );
        assert_eq!(
            EnvironmentDesktopWallpaper::Black.to_proto(),
            proto::EnvironmentDesktopWallpaper::Black
        );
    }
}

//! Declarative managed Tailscale configuration for `codewire.yaml` (#8033).
//!
//! Matches the cloud Sandbox API model (`CreateEnvironmentTailscaleSelection`)
//! and server-side validation rules without performing any network or account
//! lookups.

use serde::Deserialize;

use crate::ProjectError;

pub const TAILSCALE_FIELD: &str = "tailscale";
/// Maximum stored bytes for a Headscale control URL (matches orchestration).
pub const MAX_TAILSCALE_CONTROL_URL_BYTES: usize = 255;
/// Maximum bytes for an organization Tailscale connection name or ID reference.
pub const MAX_TAILSCALE_CONNECTION_REF_BYTES: usize = 128;

/// Declarative managed userspace Tailscale selection for a cloud Sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailscaleConfig {
    /// Connect using a stored organization Tailscale/Headscale connection
    /// (by connection name or ID).
    Connection { connection: String },
    /// Start ad-hoc interactive browser sign-in when the Sandbox boots.
    Interactive {
        /// Optional `https://` Headscale control URL; `None` uses tailscale.com.
        control_url: Option<String>,
        /// Whether to accept advertised subnet routes.
        accept_routes: bool,
    },
}

impl TailscaleConfig {
    /// Validate that a typed [`TailscaleConfig`] holds canonical values.
    pub fn validate(&self) -> Result<(), ProjectError> {
        match self {
            Self::Connection { connection } => {
                let normalized = normalize_tailscale_connection_ref(connection)?;
                if normalized != *connection {
                    return Err(ProjectError::InvalidField {
                        field: "tailscale.connection",
                        detail: "must not have leading or trailing whitespace".to_owned(),
                    });
                }
                Ok(())
            }
            Self::Interactive {
                control_url,
                accept_routes: _,
            } => {
                if let Some(url) = control_url {
                    let normalized = normalize_tailscale_control_url(url)?;
                    if normalized != *url {
                        return Err(ProjectError::InvalidField {
                            field: "tailscale.control_url",
                            detail: "must be canonical (trimmed without a trailing '/')".to_owned(),
                        });
                    }
                }
                Ok(())
            }
        }
    }
}

/// Raw `tailscale:` mapping in `codewire.yaml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawTailscaleBlock {
    #[serde(default)]
    pub(crate) connection: Option<String>,
    #[serde(default)]
    pub(crate) interactive: Option<bool>,
    #[serde(default)]
    pub(crate) control_url: Option<String>,
    #[serde(default)]
    pub(crate) accept_routes: Option<bool>,
}

impl RawTailscaleBlock {
    pub(crate) fn normalize(self) -> Result<TailscaleConfig, ProjectError> {
        let connection = self
            .connection
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let interactive = self.interactive.unwrap_or(false);
        let control_url = self
            .control_url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let accept_routes = self.accept_routes.unwrap_or(false);

        if let Some(raw_connection) = connection {
            if interactive {
                return Err(ProjectError::InvalidField {
                    field: TAILSCALE_FIELD,
                    detail: "set either `connection` or `interactive: true`, not both".to_owned(),
                });
            }
            if control_url.is_some() {
                return Err(ProjectError::InvalidField {
                    field: "tailscale.control_url",
                    detail: "cannot be combined with `tailscale.connection` (the stored connection defines its own control URL)".to_owned(),
                });
            }
            if self.accept_routes.is_some() {
                return Err(ProjectError::InvalidField {
                    field: "tailscale.accept_routes",
                    detail: "cannot be combined with `tailscale.connection` (the stored connection defines its own route policy)".to_owned(),
                });
            }
            return Ok(TailscaleConfig::Connection {
                connection: normalize_tailscale_connection_ref(raw_connection)?,
            });
        }

        if interactive {
            let control_url = control_url
                .map(normalize_tailscale_control_url)
                .transpose()?;
            return Ok(TailscaleConfig::Interactive {
                control_url,
                accept_routes,
            });
        }

        if control_url.is_some() {
            return Err(ProjectError::InvalidField {
                field: "tailscale.control_url",
                detail: "requires `tailscale.interactive: true`".to_owned(),
            });
        }
        if accept_routes {
            return Err(ProjectError::InvalidField {
                field: "tailscale.accept_routes",
                detail: "requires `tailscale.interactive: true`".to_owned(),
            });
        }

        Err(ProjectError::InvalidField {
            field: TAILSCALE_FIELD,
            detail: "specify `connection` or `interactive: true`".to_owned(),
        })
    }
}

/// Validates and trims an organization Tailscale connection name or ID.
pub fn normalize_tailscale_connection_ref(raw: &str) -> Result<String, ProjectError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_TAILSCALE_CONNECTION_REF_BYTES
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ProjectError::InvalidField {
            field: "tailscale.connection",
            detail: format!(
                "must be 1 to {MAX_TAILSCALE_CONNECTION_REF_BYTES} characters without control characters"
            ),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes an `https://` Headscale control URL using the same
/// rules as `codewire-orchestration-core`'s `normalize_https_control_url`.
pub fn normalize_tailscale_control_url(raw: &str) -> Result<String, ProjectError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_TAILSCALE_CONTROL_URL_BYTES {
        return Err(ProjectError::InvalidField {
            field: "tailscale.control_url",
            detail: format!(
                "must be a valid https:// URL up to {MAX_TAILSCALE_CONTROL_URL_BYTES} characters"
            ),
        });
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| ProjectError::InvalidField {
        field: "tailscale.control_url",
        detail: "must be a valid https:// URL".to_owned(),
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ProjectError::InvalidField {
            field: "tailscale.control_url",
            detail: "must be an https:// origin/path without credentials, query, or fragment"
                .to_owned(),
        });
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProjectDocument, ProjectYamlFile, merge_project_files, parse_project_yaml};

    #[test]
    fn parses_connection_tailscale_block_and_round_trips() {
        let doc = parse_project_yaml(
            r#"
version: 1
image: workspace
tailscale:
  connection: headscale-prod
"#,
        )
        .expect("valid tailscale connection");

        assert_eq!(
            doc.tailscale,
            Some(TailscaleConfig::Connection {
                connection: "headscale-prod".to_owned(),
            })
        );

        let yaml = doc.to_yaml().expect("serialize");
        let reparsed = parse_project_yaml(&yaml).expect("reparse");
        assert_eq!(reparsed.tailscale, doc.tailscale);
    }

    #[test]
    fn parses_interactive_tailscale_block_and_normalizes_control_url() {
        let doc = parse_project_yaml(
            r#"
version: 1
image: workspace
tailscale:
  interactive: true
  control_url: https://hs.example.com/
  accept_routes: true
"#,
        )
        .expect("valid interactive tailscale");

        assert_eq!(
            doc.tailscale,
            Some(TailscaleConfig::Interactive {
                control_url: Some("https://hs.example.com".to_owned()),
                accept_routes: true,
            })
        );

        let yaml = doc.to_yaml().expect("serialize");
        let reparsed = parse_project_yaml(&yaml).expect("reparse");
        assert_eq!(reparsed.tailscale, doc.tailscale);
    }

    #[test]
    fn parses_interactive_without_optional_fields() {
        let doc = parse_project_yaml(
            r#"
version: 1
image: workspace
tailscale:
  interactive: true
"#,
        )
        .expect("valid interactive tailscale");

        assert_eq!(
            doc.tailscale,
            Some(TailscaleConfig::Interactive {
                control_url: None,
                accept_routes: false,
            })
        );
    }

    #[test]
    fn rejects_conflicting_and_invalid_tailscale_blocks() {
        for (label, yaml) in [
            (
                "both connection and interactive",
                "version: 1\nimage: workspace\ntailscale:\n  connection: prod\n  interactive: true\n",
            ),
            (
                "connection with control_url",
                "version: 1\nimage: workspace\ntailscale:\n  connection: prod\n  control_url: https://hs.example.com\n",
            ),
            (
                "connection with accept_routes",
                "version: 1\nimage: workspace\ntailscale:\n  connection: prod\n  accept_routes: true\n",
            ),
            (
                "control_url without interactive",
                "version: 1\nimage: workspace\ntailscale:\n  control_url: https://hs.example.com\n",
            ),
            (
                "accept_routes without interactive",
                "version: 1\nimage: workspace\ntailscale:\n  accept_routes: true\n",
            ),
            (
                "empty block",
                "version: 1\nimage: workspace\ntailscale: {}\n",
            ),
            (
                "http control_url",
                "version: 1\nimage: workspace\ntailscale:\n  interactive: true\n  control_url: http://hs.example.com\n",
            ),
            (
                "control_url with query",
                "version: 1\nimage: workspace\ntailscale:\n  interactive: true\n  control_url: https://hs.example.com?foo=bar\n",
            ),
            (
                "control_url with credentials",
                "version: 1\nimage: workspace\ntailscale:\n  interactive: true\n  control_url: https://user:pass@hs.example.com\n",
            ),
        ] {
            assert!(
                parse_project_yaml(yaml).is_err(),
                "expected {label} to be rejected"
            );
        }
    }

    #[test]
    fn override_file_can_clear_tailscale_with_null() {
        let base = ProjectYamlFile::parse(
            "version: 1\nimage: workspace\ntailscale:\n  connection: headscale-prod\n",
        )
        .expect("base");
        let clear = ProjectYamlFile::parse("tailscale: null\n").expect("override");
        let merged = merge_project_files([base, clear]).expect("merge");
        assert_eq!(merged.tailscale, None);
    }

    #[test]
    fn builder_with_tailscale_sets_and_validates_on_to_yaml() {
        let doc = ProjectDocument::new(Default::default(), Default::default(), false)
            .with_tailscale(Some(TailscaleConfig::Interactive {
                control_url: Some("https://hs.example.com/".to_owned()),
                accept_routes: false,
            }));
        assert!(doc.to_yaml().is_err());
    }
}

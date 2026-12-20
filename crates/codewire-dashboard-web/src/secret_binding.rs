//! Host-bound application secret view models, form parsing, and proto
//! conversion for the dashboard (#4003).
//!
//! Only non-sensitive metadata (hosts, headers, scheme, prefix, preset) enters
//! view structs; submitted secret values are validated in place and never stored
//! in retained rendering state.

use codewire_access::{
    BINDING_PRESETS, BindingError, DEFAULT_BOUND_HEADER, DEFAULT_BOUND_SCHEME, HostBinding,
    ReservedHosts, StoredBinding, StoredPresentation, binding_preset, change_needs_value,
};
use codewire_proto::codewire::v1::{
    SecretBasicPresentation, SecretBinding, SecretHeaderPresentation, secret_binding::Presentation,
};
use connectrpc::{ConnectError, ErrorCode};

use crate::{
    error::codewire_reason,
    view::{SecretFormView, bad_request_fields},
};

/// Display and prefill metadata for a host-bound secret. Never holds secret
/// material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecretBindingView {
    pub(crate) hosts: Vec<String>,
    pub(crate) hosts_text: String,
    pub(crate) delivery_summary: String,
    pub(crate) sent_as: String,
    pub(crate) presentation_kind: &'static str,
    pub(crate) header: String,
    pub(crate) scheme: String,
    pub(crate) username: String,
    pub(crate) prefix: String,
    pub(crate) preset: String,
    pub(crate) stored: StoredBinding,
}

impl SecretBindingView {
    pub(crate) fn from_proto(binding: SecretBinding) -> Option<Self> {
        if binding.hosts.is_empty() {
            return None;
        }
        let hosts = binding.hosts;
        let hosts_text = hosts.join("\n");
        let preset = binding.preset;
        let prefix = binding.prefix;

        let (presentation, presentation_kind, sent_as, header, scheme, username) = match binding
            .presentation
        {
            Some(Presentation::Header(header_proto)) => {
                let headers = if header_proto.headers.is_empty() {
                    vec![DEFAULT_BOUND_HEADER.to_owned()]
                } else {
                    header_proto.headers
                };
                let scheme_opt = match header_proto.scheme.as_deref() {
                    None => Some(DEFAULT_BOUND_SCHEME.to_owned()),
                    Some(value) if value.is_empty() || value.eq_ignore_ascii_case("none") => None,
                    Some(value) => Some(value.to_owned()),
                };
                let header_label = headers.join(", ");
                let sent_as = match &scheme_opt {
                    Some(word) => format!("{header_label}: {word}"),
                    None => header_label.clone(),
                };
                let scheme_field = scheme_opt.clone().unwrap_or_default();
                (
                    StoredPresentation::Header {
                        headers,
                        scheme: scheme_opt,
                    },
                    "header",
                    sent_as,
                    header_label,
                    scheme_field,
                    String::new(),
                )
            }
            Some(Presentation::Basic(basic)) => {
                let username = if basic.username.is_empty() {
                    codewire_access::DEFAULT_BASIC_USERNAME.to_owned()
                } else {
                    basic.username
                };
                let sent_as = format!("Basic ({username})");
                (
                    StoredPresentation::Basic {
                        username: username.clone(),
                    },
                    "basic",
                    sent_as,
                    String::new(),
                    String::new(),
                    username,
                )
            }
            Some(Presentation::BasicUser(_)) => (
                StoredPresentation::BasicUser,
                "basic_user",
                "Basic (secret as username)".to_owned(),
                String::new(),
                String::new(),
                String::new(),
            ),
            None => (
                StoredPresentation::Header {
                    headers: vec![DEFAULT_BOUND_HEADER.to_owned()],
                    scheme: Some(DEFAULT_BOUND_SCHEME.to_owned()),
                },
                "header",
                format!("{DEFAULT_BOUND_HEADER}: {DEFAULT_BOUND_SCHEME}"),
                DEFAULT_BOUND_HEADER.to_owned(),
                DEFAULT_BOUND_SCHEME.to_owned(),
                String::new(),
            ),
        };

        let delivery_summary = format_delivery_summary(&hosts, &preset);
        let stored = StoredBinding {
            hosts: hosts.clone(),
            presentation,
            prefix: (!prefix.is_empty()).then_some(prefix.clone()),
            preset: (!preset.is_empty()).then_some(preset.clone()),
        };

        Some(Self {
            hosts,
            hosts_text,
            delivery_summary,
            sent_as,
            presentation_kind,
            header,
            scheme,
            username,
            prefix,
            preset,
            stored,
        })
    }

    pub(crate) fn parsed(&self) -> Option<HostBinding> {
        self.stored.parse(&ReservedHosts::default()).ok()
    }
}

/// Summary rendered in the Delivery column of the secrets list:
/// `"Bound to api.fancy.com"`, `"Bound to api.fancy.com +1"`, or
/// `"Bound to api.stripe.com · preset stripe"`.
pub(crate) fn format_delivery_summary(hosts: &[String], preset: &str) -> String {
    let Some(first) = hosts.first() else {
        return "Plain in environment".to_owned();
    };
    let mut summary = if hosts.len() > 1 {
        format!("Bound to {first} +{}", hosts.len() - 1)
    } else {
        format!("Bound to {first}")
    };
    if !preset.is_empty() {
        summary.push_str(" · preset ");
        summary.push_str(preset);
    }
    summary
}

/// Preset options shown in the dashboard Add/Protect/Hosts controls.
pub(crate) fn preset_names() -> Vec<&'static str> {
    BINDING_PRESETS.iter().map(|preset| preset.name).collect()
}

/// Non-sensitive binding inputs submitted from Add, Protect, Hosts, Remove host,
/// or Make plain forms.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BindingSubmission<'a> {
    pub(crate) mode: &'a str,
    pub(crate) delivery: &'a str,
    pub(crate) presentation: &'a str,
    pub(crate) preset: &'a str,
    pub(crate) hosts: &'a str,
    pub(crate) header: &'a str,
    pub(crate) scheme: &'a str,
    pub(crate) username: &'a str,
    pub(crate) prefix: &'a str,
    pub(crate) remove_host: &'a str,
}

/// Validated write plan for `Set*SecretRequest`.
#[derive(Debug)]
pub(crate) struct ResolvedSecretWrite {
    pub(crate) binding: Option<SecretBinding>,
    pub(crate) plain: bool,
    pub(crate) success_message: &'static str,
}

/// Parse and validate a secret write's binding inputs and value requirement,
/// attaching any refusal to the exact field on `form`.
pub(crate) fn resolve_secret_write(
    form: &mut SecretFormView,
    submission: BindingSubmission<'_>,
    value: &str,
    existing: Option<&SecretBindingView>,
) -> Option<ResolvedSecretWrite> {
    let mode = submission.mode.trim();
    let existing_parsed = existing.and_then(SecretBindingView::parsed);

    if mode == "plain" {
        if value.is_empty() {
            form.value_error =
                "Enter the secret value again to make it plain in the environment.".to_owned();
            return None;
        }
        return Some(ResolvedSecretWrite {
            binding: None,
            plain: true,
            success_message: "secret-plain",
        });
    }

    if mode == "remove_host" {
        return resolve_remove_host(form, submission.remove_host.trim(), existing);
    }

    let delivery = submission.delivery.trim().to_ascii_lowercase();
    let presentation_raw = submission.presentation.trim().to_ascii_lowercase();
    let preset_name = submission.preset.trim();
    let hosts_list = split_entries(submission.hosts);
    let headers_list = split_entries(submission.header);
    let scheme_raw = submission.scheme.trim();
    let username_raw = submission.username.trim();
    let prefix_raw = submission.prefix.trim();

    if mode == "edit" && delivery == "plain" {
        if existing.is_some() {
            if value.is_empty() {
                form.value_error =
                    "Enter the secret value again to make it plain in the environment.".to_owned();
                return None;
            }
            return Some(ResolvedSecretWrite {
                binding: None,
                plain: true,
                success_message: "secret-plain",
            });
        }
        if value.is_empty() {
            form.value_error = "Enter a secret value. Values are never shown again.".to_owned();
            return None;
        }
        return Some(ResolvedSecretWrite {
            binding: None,
            plain: false,
            success_message: "secret-saved",
        });
    }

    let explicit_plain_add = matches!(mode, "" | "add") && delivery == "plain";
    let wants_binding = !explicit_plain_add
        && (matches!(mode, "protect" | "hosts")
            || delivery == "bound"
            || (mode == "edit" && existing.is_some())
            || !preset_name.is_empty()
            || !hosts_list.is_empty()
            || !headers_list.is_empty()
            || !scheme_raw.is_empty()
            || !username_raw.is_empty()
            || !prefix_raw.is_empty()
            || matches!(presentation_raw.as_str(), "basic" | "basic_user"));

    if !wants_binding {
        if value.is_empty() {
            form.value_error = "Enter a secret value. Values are never shown again.".to_owned();
            return None;
        }
        if let Some(bound) = existing_parsed.as_ref()
            && let Err(error) = bound.validate_value(value.as_bytes())
        {
            form.value_error = sentence_case(&error.to_string());
            return None;
        }
        return Some(ResolvedSecretWrite {
            binding: None,
            plain: false,
            success_message: "secret-saved",
        });
    }

    let preset = if preset_name.is_empty() {
        None
    } else if let Some(preset) = binding_preset(preset_name) {
        Some(preset)
    } else {
        form.preset_error = format!(
            "Unknown preset {preset_name:?}; choose one of {}.",
            preset_names().join(", ")
        );
        return None;
    };

    let hosts = if !hosts_list.is_empty() {
        hosts_list
    } else if let Some(preset) = preset {
        preset.hosts.iter().map(|host| (*host).to_owned()).collect()
    } else {
        form.hosts_error = "Enter at least one host name, or choose a preset.".to_owned();
        return None;
    };

    let kept_existing_preset = matches!(mode, "hosts" | "edit")
        && existing.is_some_and(|current| current.preset == preset_name);
    let presentation = build_presentation(
        form,
        preset,
        kept_existing_preset,
        &presentation_raw,
        &headers_list,
        scheme_raw,
        username_raw,
        existing,
    )?;
    let prefix = if !prefix_raw.is_empty() {
        Some(prefix_raw.to_owned())
    } else if kept_existing_preset {
        // The Edit/Hosts form pre-fills the existing prefix, so an empty input
        // on the same preset clears the prefix rather than silently restoring
        // the preset default.
        None
    } else if let Some(preset) = preset {
        preset.prefix.map(str::to_owned)
    } else {
        None
    };

    let stored = StoredBinding {
        hosts,
        presentation,
        prefix,
        preset: preset.map(|entry| entry.name.to_owned()),
    };

    let parsed = match stored.parse(&ReservedHosts::default()) {
        Ok(binding) => binding,
        Err(error) => {
            apply_binding_error(form, &error);
            return None;
        }
    };

    let is_existing_edit = matches!(mode, "edit" | "hosts" | "protect");
    let needs_value =
        !is_existing_edit || change_needs_value(existing_parsed.as_ref(), Some(&parsed));
    if needs_value && value.is_empty() {
        form.value_error = "Enter a secret value. Values are never shown again.".to_owned();
        return None;
    }
    if !value.is_empty()
        && let Err(error) = parsed.validate_value(value.as_bytes())
    {
        form.value_error = sentence_case(&error.to_string());
        return None;
    }

    let success_message = match (mode, existing.is_some()) {
        ("protect", _) | ("edit", false) => "secret-protected",
        ("edit", true) if !value.is_empty() && existing_parsed.as_ref() == Some(&parsed) => {
            "secret-saved"
        }
        ("hosts", _) | ("edit", true) => "secret-hosts-saved",
        _ => "secret-saved",
    };
    Some(ResolvedSecretWrite {
        binding: Some(to_proto_binding(&stored)),
        plain: false,
        success_message,
    })
}

fn resolve_remove_host(
    form: &mut SecretFormView,
    host_to_remove: &str,
    existing: Option<&SecretBindingView>,
) -> Option<ResolvedSecretWrite> {
    let Some(existing) = existing else {
        form.form_error = "This secret is already plain.".to_owned();
        return None;
    };
    if host_to_remove.is_empty() {
        form.hosts_error = "Choose a host to remove.".to_owned();
        return None;
    }
    let remaining: Vec<String> = existing
        .stored
        .hosts
        .iter()
        .filter(|host| !host.eq_ignore_ascii_case(host_to_remove))
        .cloned()
        .collect();
    if remaining.len() == existing.stored.hosts.len() {
        form.hosts_error = format!("{host_to_remove} is not in this secret's hosts.");
        return None;
    }
    if remaining.is_empty() {
        form.hosts_error =
            "Use Make plain to remove the last host from a protected secret.".to_owned();
        return None;
    }
    let mut updated = existing.stored.clone();
    updated.hosts = remaining;
    if let Err(error) = updated.parse(&ReservedHosts::default()) {
        apply_binding_error(form, &error);
        return None;
    }
    Some(ResolvedSecretWrite {
        binding: Some(to_proto_binding(&updated)),
        plain: false,
        success_message: "secret-host-removed",
    })
}

#[allow(clippy::too_many_arguments)]
fn build_presentation(
    form: &mut SecretFormView,
    preset: Option<&codewire_access::BindingPreset>,
    kept_existing_preset: bool,
    presentation_raw: &str,
    headers_list: &[String],
    scheme_raw: &str,
    username_raw: &str,
    existing: Option<&SecretBindingView>,
) -> Option<StoredPresentation> {
    match presentation_raw {
        "basic" => {
            let username = if username_raw.is_empty() {
                codewire_access::DEFAULT_BASIC_USERNAME.to_owned()
            } else {
                username_raw.to_owned()
            };
            return Some(StoredPresentation::Basic { username });
        }
        "basic_user" => {
            return Some(StoredPresentation::BasicUser);
        }
        "" | "header" => {}
        _ => {
            form.scheme_error =
                "Choose HTTP header, HTTP Basic (username + secret), or HTTP Basic (secret as username).".to_owned();
            return None;
        }
    }
    if presentation_raw.is_empty()
        && headers_list.is_empty()
        && scheme_raw.is_empty()
        && preset.is_none()
        && let Some(existing) = existing
        && !matches!(
            existing.stored.presentation,
            StoredPresentation::Header { .. }
        )
    {
        return Some(existing.stored.presentation.clone());
    }
    let headers = if !headers_list.is_empty() {
        headers_list.to_vec()
    } else if let Some(preset) = preset {
        vec![preset.header.to_owned()]
    } else {
        vec![DEFAULT_BOUND_HEADER.to_owned()]
    };
    let scheme = if scheme_raw.eq_ignore_ascii_case("none") {
        None
    } else if !scheme_raw.is_empty() {
        Some(scheme_raw.to_owned())
    } else if !kept_existing_preset
        && headers_list.is_empty()
        && let Some(preset) = preset
    {
        preset.scheme.map(str::to_owned)
    } else {
        None
    };
    Some(StoredPresentation::Header { headers, scheme })
}

pub(crate) fn to_proto_binding(binding: &StoredBinding) -> SecretBinding {
    let presentation = match &binding.presentation {
        StoredPresentation::Header { headers, scheme } => {
            let scheme = match scheme {
                Some(word) => Some(word.clone()),
                None => Some("none".to_owned()),
            };
            Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: headers.clone(),
                scheme,
                ..Default::default()
            })))
        }
        StoredPresentation::Basic { username } => {
            Some(Presentation::Basic(Box::new(SecretBasicPresentation {
                username: username.clone(),
                ..Default::default()
            })))
        }
        StoredPresentation::BasicUser => Some(Presentation::BasicUser(Box::default())),
    };
    SecretBinding {
        hosts: binding.hosts.clone(),
        presentation,
        prefix: binding.prefix.clone().unwrap_or_default(),
        preset: binding.preset.clone().unwrap_or_default(),
        binding_generation: 0,
        ..Default::default()
    }
}

pub(crate) fn apply_binding_error(form: &mut SecretFormView, error: &BindingError) {
    let message = match error {
        BindingError::Wildcard(_) => "Name each host exactly, with no wildcard.".to_owned(),
        BindingError::IpAddress(_) => "Use a host name, not an IP address.".to_owned(),
        BindingError::ProviderHost(_) => {
            "Provider hosts belong in Credentials, not in an application secret.".to_owned()
        }
        BindingError::DeploymentHost(_) => {
            "That host is reserved by Codewire and cannot be bound.".to_owned()
        }
        other => sentence_case(&other.to_string()),
    };
    match error {
        BindingError::Wildcard(_)
        | BindingError::IpAddress(_)
        | BindingError::Port(_)
        | BindingError::NotPublic(_)
        | BindingError::InvalidHost(_)
        | BindingError::ProviderHost(_)
        | BindingError::DeploymentHost(_)
        | BindingError::NoHosts
        | BindingError::TooManyHosts
        | BindingError::DuplicateHost(_)
        | BindingError::InvalidDeploymentName(_) => form.hosts_error = message,
        BindingError::RefusedHeader(_)
        | BindingError::InvalidHeader(_)
        | BindingError::TooManyHeaders
        | BindingError::DuplicateHeader(_) => form.header_error = message,
        BindingError::InvalidScheme => form.scheme_error = message,
        BindingError::InvalidUsername => form.username_error = message,
        BindingError::BasicUserColon => form.value_error = message,
        BindingError::InvalidPrefix => form.prefix_error = message,
        BindingError::InvalidPreset => form.preset_error = message,
        BindingError::InvalidValue => form.value_error = message,
    }
}

/// Map a Connect refusal from `Set*Secret` onto the exact form field, or a
/// clear form-level error when the API fails.
pub(crate) fn apply_connect_secret_error(form: &mut SecretFormView, error: &ConnectError) {
    for (field, description) in bad_request_fields(error) {
        let field = field.trim_start_matches('/');
        match field {
            "key" => form.key_error = description,
            "value" => form.value_error = description,
            "binding.hosts" | "hosts" => form.hosts_error = description,
            "binding.header" | "binding.headers" | "header" => form.header_error = description,
            "binding.scheme" | "scheme" => form.scheme_error = description,
            "binding.username" | "username" => form.username_error = description,
            "binding.prefix" | "prefix" => form.prefix_error = description,
            "binding.preset" | "preset" => form.preset_error = description,
            _ => {}
        }
    }
    if let Ok(Some(reason)) = codewire_reason(error) {
        match reason.as_str() {
            "SECRET_VALUE_REQUIRED" if form.value_error.is_empty() => {
                form.value_error =
                    "Enter the secret value again to confirm this host binding change.".to_owned();
            }
            "BOUND_HOST_RESERVED" if form.hosts_error.is_empty() => {
                form.hosts_error =
                    "That host is reserved by Codewire and cannot be bound.".to_owned();
            }
            "BOUND_HOST_PROVIDER" if form.hosts_error.is_empty() => {
                form.hosts_error =
                    "Provider hosts belong in Credentials, not in an application secret."
                        .to_owned();
            }
            "SECRET_BOUND_RENAME" if form.form_error.is_empty() => {
                form.form_error =
                    "A bound secret cannot be renamed. Add it under the new key and delete the old one."
                        .to_owned();
            }
            "HOST_BOUND_SECRETS_UNAVAILABLE" if form.form_error.is_empty() => {
                form.form_error =
                    "Sending a secret only to its hosts isn't available yet.".to_owned();
            }
            _ => {}
        }
    }
    if !form.has_errors() {
        form.form_error = if error.code == ErrorCode::PermissionDenied {
            "You do not have permission to change these secrets."
        } else {
            "Codewire couldn't save the secret. Nothing changed; try again."
        }
        .to_owned();
    }
}

fn split_entries(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn sentence_case(text: &str) -> String {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(text.len() + 1);
    for upper in first.to_uppercase() {
        out.push(upper);
    }
    out.push_str(chars.as_str());
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_view_formats_delivery_and_sent_as_labels() {
        let single = SecretBindingView::from_proto(SecretBinding {
            hosts: vec!["api.stripe.com".into()],
            preset: "stripe".into(),
            presentation: Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: vec!["Authorization".into()],
                scheme: Some("Bearer".into()),
                ..Default::default()
            }))),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            single.delivery_summary,
            "Bound to api.stripe.com · preset stripe"
        );
        assert_eq!(single.sent_as, "Authorization: Bearer");

        let multi = SecretBindingView::from_proto(SecretBinding {
            hosts: vec!["api.fancy.com".into(), "api2.fancy.com".into()],
            presentation: Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: vec!["X-Api-Key".into()],
                scheme: Some("none".into()),
                ..Default::default()
            }))),
            prefix: "ft_".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(multi.delivery_summary, "Bound to api.fancy.com +1");
        assert_eq!(multi.sent_as, "X-Api-Key");
        assert_eq!(multi.scheme, "");
        assert_eq!(multi.prefix, "ft_");
    }

    #[test]
    fn protect_and_hosts_validate_refusals_by_field_and_require_value_reentry() {
        let mut form = SecretFormView::default();
        let none = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "protect",
                hosts: "*.fancy.com",
                ..Default::default()
            },
            "synthetic-secret-value",
            None,
        );
        assert!(none.is_none());
        assert_eq!(
            form.hosts_error,
            "Name each host exactly, with no wildcard."
        );

        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "protect",
                    hosts: "1.2.3.4",
                    ..Default::default()
                },
                "synthetic-secret-value",
                None,
            )
            .is_none()
        );
        assert_eq!(form.hosts_error, "Use a host name, not an IP address.");

        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "protect",
                    hosts: "api.openai.com",
                    ..Default::default()
                },
                "synthetic-secret-value",
                None,
            )
            .is_none()
        );
        assert!(
            form.hosts_error.contains("Credentials"),
            "{}",
            form.hosts_error
        );

        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "protect",
                    hosts: "api.fancy.com",
                    header: "Cookie",
                    ..Default::default()
                },
                "synthetic-secret-value",
                None,
            )
            .is_none()
        );
        assert!(
            form.header_error.contains("Cookie"),
            "{}",
            form.header_error
        );

        // Protect on an existing secret preserves the stored value when left blank.
        let mut form = SecretFormView::default();
        let protected_without_value = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "protect",
                preset: "stripe",
                ..Default::default()
            },
            "",
            None,
        )
        .unwrap();
        assert_eq!(
            protected_without_value.binding.unwrap().hosts,
            ["api.stripe.com"]
        );

        // Valid preset protect with value succeeds.
        let mut form = SecretFormView::default();
        let resolved = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "protect",
                preset: "stripe",
                prefix: "sk_",
                ..Default::default()
            },
            "synthetic-stripe-canary",
            None,
        )
        .unwrap();
        let binding = resolved.binding.unwrap();
        assert_eq!(binding.hosts, ["api.stripe.com"]);
        assert_eq!(binding.preset, "stripe");
        assert_eq!(binding.prefix, "sk_");
        assert!(!resolved.plain);
    }

    #[test]
    fn remove_host_and_prefix_only_changes_need_no_value_while_make_plain_does() {
        let existing = SecretBindingView::from_proto(SecretBinding {
            hosts: vec!["api.fancy.com".into(), "api2.fancy.com".into()],
            presentation: Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: vec!["Authorization".into()],
                scheme: Some("Bearer".into()),
                ..Default::default()
            }))),
            ..Default::default()
        })
        .unwrap();

        let mut form = SecretFormView::default();
        let removed = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "remove_host",
                remove_host: "api2.fancy.com",
                ..Default::default()
            },
            "",
            Some(&existing),
        )
        .unwrap();
        assert_eq!(removed.binding.unwrap().hosts, ["api.fancy.com"]);
        assert_eq!(removed.success_message, "secret-host-removed");

        let mut form = SecretFormView::default();
        let prefix_only = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "hosts",
                hosts: "api.fancy.com\napi2.fancy.com",
                header: "Authorization",
                scheme: "Bearer",
                prefix: "ft_",
                ..Default::default()
            },
            "",
            Some(&existing),
        )
        .unwrap();
        assert_eq!(prefix_only.binding.unwrap().prefix, "ft_");

        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "plain",
                    ..Default::default()
                },
                "",
                Some(&existing),
            )
            .is_none()
        );
        assert!(!form.value_error.is_empty());

        let mut form = SecretFormView::default();
        let plain = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "plain",
                ..Default::default()
            },
            "synthetic-value",
            Some(&existing),
        )
        .unwrap();
        assert!(plain.plain);
        assert!(plain.binding.is_none());
    }

    #[test]
    fn clearing_prefix_on_existing_preset_bound_secret_clears_without_value() {
        let existing = SecretBindingView::from_proto(SecretBinding {
            hosts: vec!["api.stripe.com".into()],
            presentation: Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: vec!["Authorization".into()],
                scheme: Some("Bearer".into()),
                ..Default::default()
            }))),
            prefix: "sk_".into(),
            preset: "stripe".into(),
            ..Default::default()
        })
        .unwrap();

        let mut form = SecretFormView::default();
        let cleared = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "hosts",
                preset: "stripe",
                hosts: "api.stripe.com",
                header: "Authorization",
                scheme: "Bearer",
                prefix: "",
                ..Default::default()
            },
            "",
            Some(&existing),
        )
        .unwrap();
        assert_eq!(cleared.binding.unwrap().prefix, "");

        let mut form = SecretFormView::default();
        let switched = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "hosts",
                preset: "huggingface",
                hosts: "huggingface.co",
                header: "Authorization",
                scheme: "Bearer",
                prefix: "",
                ..Default::default()
            },
            "hf_synthetic",
            Some(&existing),
        )
        .unwrap();
        assert_eq!(switched.binding.unwrap().prefix, "hf_");
    }

    #[test]
    fn value_replacement_on_bound_secret_validates_value_locally() {
        let existing = SecretBindingView::from_proto(SecretBinding {
            hosts: vec!["api.fancy.com".into()],
            presentation: Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: vec!["Authorization".into()],
                scheme: Some("Bearer".into()),
                ..Default::default()
            }))),
            ..Default::default()
        })
        .unwrap();

        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "value",
                    ..Default::default()
                },
                "line1\nline2",
                Some(&existing),
            )
            .is_none()
        );
        assert!(form.value_error.contains("printable ASCII"));

        let mut form = SecretFormView::default();
        let ok = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "value",
                ..Default::default()
            },
            "synthetic-printable-token",
            Some(&existing),
        )
        .unwrap();
        assert!(ok.binding.is_none());
        assert!(!ok.plain);
    }

    #[test]
    fn unified_delivery_and_basic_presentations_validate_cleanly() {
        // Explicit delivery=plain ignores stale binding inputs.
        let mut form = SecretFormView::default();
        let plain_add = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "add",
                delivery: "plain",
                hosts: "*.invalid.example",
                header: "Cookie",
                ..Default::default()
            },
            "postgres://user:pass@db.internal/app",
            None,
        )
        .unwrap();
        assert!(plain_add.binding.is_none());
        assert!(!plain_add.plain);

        // Explicit delivery=bound requires hosts or a preset instead of saving plain.
        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "add",
                    delivery: "bound",
                    ..Default::default()
                },
                "synthetic-token",
                None,
            )
            .is_none()
        );
        assert!(!form.hosts_error.is_empty());

        // Basic presentation validates username and ignores stale header/scheme.
        let mut form = SecretFormView::default();
        let basic = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "add",
                delivery: "bound",
                presentation: "basic",
                hosts: "api.example.com",
                username: "deploy-bot",
                header: "Cookie",
                scheme: "bad scheme",
                ..Default::default()
            },
            "synthetic-basic-secret",
            None,
        )
        .unwrap();
        assert!(matches!(
            basic.binding.unwrap().presentation,
            Some(Presentation::Basic(ref b)) if b.username == "deploy-bot"
        ));

        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "protect",
                    presentation: "basic",
                    hosts: "api.example.com",
                    username: "bad:user",
                    ..Default::default()
                },
                "synthetic-basic-secret",
                None,
            )
            .is_none()
        );
        assert!(!form.username_error.is_empty());

        // BasicUser rejects ':' in the secret value on value_error.
        let mut form = SecretFormView::default();
        assert!(
            resolve_secret_write(
                &mut form,
                BindingSubmission {
                    mode: "protect",
                    presentation: "basic_user",
                    hosts: "api.example.com",
                    ..Default::default()
                },
                "bad:colon:value",
                None,
            )
            .is_none()
        );
        assert!(!form.value_error.is_empty());
    }

    #[test]
    fn edit_host_header_and_empty_prefix_without_value_and_reload_empty() {
        let existing = SecretBindingView::from_proto(SecretBinding {
            hosts: vec!["api.elevenlabs.io".into()],
            presentation: Some(Presentation::Header(Box::new(SecretHeaderPresentation {
                headers: vec!["xi-api-key".into()],
                scheme: Some("none".into()),
                ..Default::default()
            }))),
            ..Default::default()
        })
        .unwrap();
        // Reloading an empty prefix renders as "" — never "Bearer" or "none".
        assert_eq!(existing.scheme, "");
        assert_eq!(existing.sent_as, "xi-api-key");

        // Editing host, header, and leaving prefix blank with empty value succeeds.
        let mut form = SecretFormView::default();
        let edited = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "edit",
                delivery: "bound",
                hosts: "api.elevenlabs.io\napi2.elevenlabs.io",
                header: "Xi-Api-Key",
                scheme: "",
                ..Default::default()
            },
            "",
            Some(&existing),
        )
        .unwrap();
        let binding = edited.binding.unwrap();
        assert_eq!(binding.hosts, ["api.elevenlabs.io", "api2.elevenlabs.io"]);
        assert!(matches!(
            binding.presentation,
            Some(Presentation::Header(ref h))
                if h.headers == ["Xi-Api-Key"] && h.scheme.as_deref() == Some("none")
        ));

        // Round-tripping the saved binding keeps scheme empty on reopen.
        let reloaded = SecretBindingView::from_proto(binding).unwrap();
        assert_eq!(reloaded.scheme, "");
        assert_eq!(reloaded.sent_as, "Xi-Api-Key");

        // Replacing the value when non-empty still works alongside metadata edits.
        let mut form = SecretFormView::default();
        let replaced = resolve_secret_write(
            &mut form,
            BindingSubmission {
                mode: "edit",
                delivery: "bound",
                hosts: "api.elevenlabs.io",
                header: "xi-api-key",
                scheme: "",
                ..Default::default()
            },
            "synthetic-new-elevenlabs-key",
            Some(&existing),
        )
        .unwrap();
        assert!(!replaced.plain);
        assert!(replaced.binding.is_some());
    }
}

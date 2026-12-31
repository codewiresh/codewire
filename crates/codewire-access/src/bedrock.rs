//! AWS Bedrock credential constants and validation.
//!
//! Bedrock credentials use a static allowlist of commercial AWS regions so
//! front-door hostnames (`bedrock-runtime.<region>.amazonaws.com`) are always
//! known `&'static str` values and never synthesized from untrusted input.

use crate::AccessError;

/// Request header carrying the per-environment Bedrock placeholder through the
/// TLS front door. Projected via `ANTHROPIC_CUSTOM_HEADERS`.
pub const BEDROCK_AUTH_HEADER: &str = "x-codewire-bedrock-auth";

/// Static allowlist of commercial AWS regions supported for Amazon Bedrock
/// runtime inference.
pub const BEDROCK_REGIONS: [&str; 14] = [
    "us-east-1",
    "us-east-2",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "eu-north-1",
    "ap-northeast-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-south-1",
    "ca-central-1",
    "sa-east-1",
];

/// Exact Bedrock runtime hostnames corresponding to [`BEDROCK_REGIONS`].
pub const BEDROCK_RUNTIME_HOSTS: [&str; 14] = [
    "bedrock-runtime.us-east-1.amazonaws.com",
    "bedrock-runtime.us-east-2.amazonaws.com",
    "bedrock-runtime.us-west-2.amazonaws.com",
    "bedrock-runtime.eu-west-1.amazonaws.com",
    "bedrock-runtime.eu-west-2.amazonaws.com",
    "bedrock-runtime.eu-west-3.amazonaws.com",
    "bedrock-runtime.eu-central-1.amazonaws.com",
    "bedrock-runtime.eu-north-1.amazonaws.com",
    "bedrock-runtime.ap-northeast-1.amazonaws.com",
    "bedrock-runtime.ap-southeast-1.amazonaws.com",
    "bedrock-runtime.ap-southeast-2.amazonaws.com",
    "bedrock-runtime.ap-south-1.amazonaws.com",
    "bedrock-runtime.ca-central-1.amazonaws.com",
    "bedrock-runtime.sa-east-1.amazonaws.com",
];

/// Exact regional AWS STS hostnames corresponding to [`BEDROCK_REGIONS`].
pub const BEDROCK_STS_HOSTS: [&str; 14] = [
    "sts.us-east-1.amazonaws.com",
    "sts.us-east-2.amazonaws.com",
    "sts.us-west-2.amazonaws.com",
    "sts.eu-west-1.amazonaws.com",
    "sts.eu-west-2.amazonaws.com",
    "sts.eu-west-3.amazonaws.com",
    "sts.eu-central-1.amazonaws.com",
    "sts.eu-north-1.amazonaws.com",
    "sts.ap-northeast-1.amazonaws.com",
    "sts.ap-southeast-1.amazonaws.com",
    "sts.ap-southeast-2.amazonaws.com",
    "sts.ap-south-1.amazonaws.com",
    "sts.ca-central-1.amazonaws.com",
    "sts.sa-east-1.amazonaws.com",
];

/// All pinned upstream hosts for [`crate::HttpProvider::AnthropicBedrock`]:
/// the 14 Bedrock runtime inference hosts plus the 14 regional AWS STS hosts
/// used for proxy-side `AssumeRoleWithWebIdentity` exchanges.
pub const BEDROCK_PROVIDER_HOSTS: [&str; 28] = [
    BEDROCK_RUNTIME_HOSTS[0],
    BEDROCK_RUNTIME_HOSTS[1],
    BEDROCK_RUNTIME_HOSTS[2],
    BEDROCK_RUNTIME_HOSTS[3],
    BEDROCK_RUNTIME_HOSTS[4],
    BEDROCK_RUNTIME_HOSTS[5],
    BEDROCK_RUNTIME_HOSTS[6],
    BEDROCK_RUNTIME_HOSTS[7],
    BEDROCK_RUNTIME_HOSTS[8],
    BEDROCK_RUNTIME_HOSTS[9],
    BEDROCK_RUNTIME_HOSTS[10],
    BEDROCK_RUNTIME_HOSTS[11],
    BEDROCK_RUNTIME_HOSTS[12],
    BEDROCK_RUNTIME_HOSTS[13],
    BEDROCK_STS_HOSTS[0],
    BEDROCK_STS_HOSTS[1],
    BEDROCK_STS_HOSTS[2],
    BEDROCK_STS_HOSTS[3],
    BEDROCK_STS_HOSTS[4],
    BEDROCK_STS_HOSTS[5],
    BEDROCK_STS_HOSTS[6],
    BEDROCK_STS_HOSTS[7],
    BEDROCK_STS_HOSTS[8],
    BEDROCK_STS_HOSTS[9],
    BEDROCK_STS_HOSTS[10],
    BEDROCK_STS_HOSTS[11],
    BEDROCK_STS_HOSTS[12],
    BEDROCK_STS_HOSTS[13],
];

/// Fixed OIDC JWT audience for proxy-side AWS STS `AssumeRoleWithWebIdentity`.
pub const BEDROCK_OIDC_AUDIENCE: &str = "sts.amazonaws.com";

/// Minimum STS `AssumeRoleWithWebIdentity` session duration (15 minutes, AWS STS minimum).
pub const BEDROCK_OIDC_MIN_SESSION_DURATION_SECONDS: u32 = 900;

/// Maximum STS `AssumeRoleWithWebIdentity` session duration accepted by Codewire (1 hour).
pub const BEDROCK_OIDC_MAX_SESSION_DURATION_SECONDS: u32 = 3600;

/// Default STS `AssumeRoleWithWebIdentity` session duration (15 minutes).
pub const BEDROCK_OIDC_DEFAULT_SESSION_DURATION_SECONDS: u32 = 900;

/// Validate `region` against the static Bedrock commercial region allowlist
/// and return its canonical static slice.
pub fn validate_bedrock_region(region: &str) -> Result<&'static str, AccessError> {
    BEDROCK_REGIONS
        .into_iter()
        .find(|allowed| *allowed == region)
        .ok_or(AccessError::InvalidField {
            field: "AWS Bedrock region",
        })
}

/// Return the pinned Bedrock runtime hostname for an allowlisted `region`.
pub fn bedrock_runtime_host(region: &str) -> Option<&'static str> {
    BEDROCK_REGIONS
        .iter()
        .position(|allowed| *allowed == region)
        .map(|index| BEDROCK_RUNTIME_HOSTS[index])
}

/// Return the pinned regional AWS STS hostname for an allowlisted `region`.
pub fn bedrock_sts_host(region: &str) -> Option<&'static str> {
    BEDROCK_REGIONS
        .iter()
        .position(|allowed| *allowed == region)
        .map(|index| BEDROCK_STS_HOSTS[index])
}

/// Return the canonical AWS region for an allowlisted Bedrock runtime `host`.
pub fn bedrock_region_from_host(host: &str) -> Option<&'static str> {
    BEDROCK_RUNTIME_HOSTS
        .iter()
        .position(|allowed| *allowed == host)
        .map(|index| BEDROCK_REGIONS[index])
}

/// Return the canonical AWS region for an allowlisted regional AWS STS `host`.
pub fn bedrock_region_from_sts_host(host: &str) -> Option<&'static str> {
    BEDROCK_STS_HOSTS
        .iter()
        .position(|allowed| *allowed == host)
        .map(|index| BEDROCK_REGIONS[index])
}

/// Whether `host` is an allowlisted Bedrock runtime hostname.
pub fn is_bedrock_runtime_host(host: &str) -> bool {
    bedrock_region_from_host(host).is_some()
}

/// Whether `host` is an allowlisted regional AWS STS hostname.
pub fn is_bedrock_sts_host(host: &str) -> bool {
    bedrock_region_from_sts_host(host).is_some()
}

/// Validate a commercial AWS IAM role ARN (`arn:aws:iam::<12-digits>:role/<path>`).
///
/// Refuses non-commercial partitions (`aws-cn`, `aws-us-gov`), root or user
/// ARNs, dot segments, empty path segments, and characters outside the AWS IAM
/// role path/name alphabet (`[A-Za-z0-9+=,.@/_-]`).
pub fn validate_aws_role_arn(arn: &str) -> Result<(), AccessError> {
    let err = AccessError::InvalidField {
        field: "AWS IAM role ARN",
    };
    let mut parts = arn.split(':');
    let (Some("arn"), Some("aws"), Some("iam"), Some(""), Some(account_id), Some(resource), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(err);
    };
    if account_id.len() != 12 || !account_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err);
    }
    let Some(role_path) = resource.strip_prefix("role/") else {
        return Err(err);
    };
    if role_path.is_empty()
        || role_path.len() > 512
        || role_path.starts_with('/')
        || role_path.ends_with('/')
        || !role_path.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'+' | b'=' | b',' | b'.' | b'@' | b'/' | b'_' | b'-')
        })
    {
        return Err(err);
    }
    let mut segments = role_path.split('/');
    let mut last_segment = "";
    for segment in &mut segments {
        if segment.is_empty() || matches!(segment, "." | "..") {
            return Err(err);
        }
        last_segment = segment;
    }
    if last_segment.is_empty() || last_segment.len() > 64 {
        return Err(err);
    }
    Ok(())
}

/// Extract the 12-digit AWS account ID from a validated commercial IAM role ARN.
pub fn aws_role_arn_account_id(arn: &str) -> Option<&str> {
    validate_aws_role_arn(arn).ok()?;
    arn.split(':').nth(4)
}

/// Validate the STS `AssumeRoleWithWebIdentity` session duration in seconds
/// (`900..=3600`).
pub fn validate_bedrock_session_duration(seconds: u32) -> Result<u32, AccessError> {
    if !(BEDROCK_OIDC_MIN_SESSION_DURATION_SECONDS..=BEDROCK_OIDC_MAX_SESSION_DURATION_SECONDS)
        .contains(&seconds)
    {
        return Err(AccessError::InvalidField {
            field: "AWS Bedrock STS session duration",
        });
    }
    Ok(seconds)
}

/// Format a sanitized AWS STS `RoleSessionName` (`[\w+=,.@-]{2,64}`) for
/// per-sandbox CloudTrail attribution.
pub fn bedrock_role_session_name(environment_id: &str) -> String {
    let mut out = String::from("cw-");
    for ch in environment_id.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '=' | ',' | '.' | '@' | '-') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.len() < 4 {
        out.push_str("env");
    }
    out
}

/// Construct the disjoint proxy-only SPIFFE subject for a Bedrock OIDC
/// credential (`spiffe://<trust_domain>/org/<org_id>/credential/<credential_id>`).
///
/// Structurally disjoint from guest sandbox tokens (`/sandbox/<env_id>`) so a
/// guest-minted token can never assume a Bedrock IAM role.
pub fn bedrock_oidc_subject(trust_domain: &str, org_id: &str, credential_id: &str) -> String {
    format!("spiffe://{trust_domain}/org/{org_id}/credential/{credential_id}")
}

/// Render a ready-to-paste AWS IAM role trust policy JSON document pinned to
/// the organization's OIDC issuer, `sts.amazonaws.com`, the exact credential
/// SPIFFE subject, and the configured AWS region.
pub fn bedrock_iam_trust_policy_json(
    issuer_url: &str,
    account_id: Option<&str>,
    trust_domain: &str,
    org_id: &str,
    credential_id: &str,
    region: &str,
) -> String {
    let issuer_host_path = issuer_url
        .strip_prefix("https://")
        .unwrap_or(issuer_url)
        .trim_end_matches('/');
    let account = account_id.unwrap_or("<AWS_ACCOUNT_ID>");
    let sub = bedrock_oidc_subject(trust_domain, org_id, credential_id);
    format!(
        r#"{{
  "Version": "2012-10-17",
  "Statement": [
    {{
      "Effect": "Allow",
      "Principal": {{
        "Federated": "arn:aws:iam::{account}:oidc-provider/{issuer_host_path}"
      }},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {{
        "StringEquals": {{
          "{issuer_host_path}:aud": "{BEDROCK_OIDC_AUDIENCE}",
          "{issuer_host_path}:sub": "{sub}",
          "aws:RequestedRegion": "{region}"
        }}
      }}
    }}
  ]
}}"#
    )
}

/// Validate the shape of an AWS IAM Access Key ID (16..=128 ASCII alphanumeric
/// characters, matching AWS IAM limits).
pub fn validate_aws_access_key_id(value: &str) -> Result<(), AccessError> {
    if !(16..=128).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(AccessError::InvalidField {
            field: "AWS access key ID",
        });
    }
    Ok(())
}

/// Validate the shape of an AWS IAM Secret Access Key (16..=256 printable ASCII
/// characters without whitespace).
pub fn validate_aws_secret_access_key(value: &str) -> Result<(), AccessError> {
    if !(16..=256).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AccessError::InvalidField {
            field: "AWS secret access key",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_and_hosts_correspond_one_to_one() {
        assert_eq!(BEDROCK_REGIONS.len(), BEDROCK_RUNTIME_HOSTS.len());
        for (region, host) in BEDROCK_REGIONS.iter().zip(BEDROCK_RUNTIME_HOSTS.iter()) {
            assert_eq!(*host, format!("bedrock-runtime.{region}.amazonaws.com"));
            assert_eq!(validate_bedrock_region(region), Ok(*region));
            assert_eq!(bedrock_runtime_host(region), Some(*host));
            assert_eq!(bedrock_region_from_host(host), Some(*region));
            assert!(is_bedrock_runtime_host(host));
        }
    }

    #[test]
    fn rejects_unlisted_regions_and_hosts() {
        for bad in [
            "",
            "US-EAST-1",
            "us-east-1 ",
            "us-gov-west-1",
            "cn-north-1",
            "us-east-1.evil.com",
            "../us-east-1",
        ] {
            assert!(validate_bedrock_region(bad).is_err(), "{bad:?}");
            assert!(bedrock_runtime_host(bad).is_none(), "{bad:?}");
        }
        for bad_host in [
            "",
            "bedrock.us-east-1.amazonaws.com",
            "bedrock-runtime.us-gov-west-1.amazonaws.com",
            "bedrock-runtime.us-east-1.amazonaws.com.evil.com",
            "BEDROCK-RUNTIME.US-EAST-1.AMAZONAWS.COM",
        ] {
            assert!(!is_bedrock_runtime_host(bad_host), "{bad_host:?}");
            assert!(bedrock_region_from_host(bad_host).is_none(), "{bad_host:?}");
        }
    }

    #[test]
    fn validates_aws_key_shapes() {
        assert!(validate_aws_access_key_id("AKIAIOSFODNN7EXAMPLE").is_ok());
        assert!(validate_aws_access_key_id("short").is_err());
        assert!(validate_aws_access_key_id("AKIA-BAD-CHAR-123456").is_err());

        assert!(validate_aws_secret_access_key("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY").is_ok());
        assert!(validate_aws_secret_access_key("too-short").is_err());
        assert!(validate_aws_secret_access_key("contains space in secret key value").is_err());
    }

    #[test]
    fn sts_hosts_correspond_one_to_one_with_regions() {
        assert_eq!(BEDROCK_REGIONS.len(), BEDROCK_STS_HOSTS.len());
        for (region, host) in BEDROCK_REGIONS.iter().zip(BEDROCK_STS_HOSTS.iter()) {
            assert_eq!(*host, format!("sts.{region}.amazonaws.com"));
            assert_eq!(bedrock_sts_host(region), Some(*host));
            assert_eq!(bedrock_region_from_sts_host(host), Some(*region));
            assert!(is_bedrock_sts_host(host));
        }
        assert!(!is_bedrock_sts_host("sts.amazonaws.com"));
        assert!(!is_bedrock_sts_host("sts.us-gov-west-1.amazonaws.com"));
        assert!(!is_bedrock_sts_host("sts.us-east-1.amazonaws.com.evil.com"));
    }

    #[test]
    fn validates_commercial_aws_iam_role_arns() {
        for good in [
            "arn:aws:iam::123456789012:role/codewire-bedrock",
            "arn:aws:iam::000000000000:role/service-role/codewire_bedrock-prod.v1",
            "arn:aws:iam::999999999999:role/team/a+b=c,d@e/BedrockRole",
        ] {
            assert!(
                validate_aws_role_arn(good).is_ok(),
                "expected ok for {good}"
            );
        }
        assert_eq!(
            aws_role_arn_account_id("arn:aws:iam::123456789012:role/codewire-bedrock"),
            Some("123456789012")
        );
        for bad in [
            "",
            "arn:aws-us-gov:iam::123456789012:role/codewire-bedrock",
            "arn:aws-cn:iam::123456789012:role/codewire-bedrock",
            "arn:aws:iam:us-east-1:123456789012:role/codewire-bedrock",
            "arn:aws:iam::12345678901:role/codewire-bedrock",
            "arn:aws:iam::1234567890123:role/codewire-bedrock",
            "arn:aws:iam::12345678901a:role/codewire-bedrock",
            "arn:aws:iam::123456789012:user/alice",
            "arn:aws:iam::123456789012:root",
            "arn:aws:iam::123456789012:role/",
            "arn:aws:iam::123456789012:role//bad",
            "arn:aws:iam::123456789012:role/a/../b",
            "arn:aws:iam::123456789012:role/trailing/",
            "arn:aws:iam::123456789012:role/has space",
            "arn:aws:iam::123456789012:role/extra:colon",
        ] {
            assert!(
                validate_aws_role_arn(bad).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[test]
    fn validates_session_duration_and_formats_session_name_and_trust_policy() {
        assert_eq!(validate_bedrock_session_duration(900), Ok(900));
        assert_eq!(validate_bedrock_session_duration(3600), Ok(3600));
        assert!(validate_bedrock_session_duration(899).is_err());
        assert!(validate_bedrock_session_duration(3601).is_err());

        assert_eq!(bedrock_role_session_name("env-123"), "cw-env-123");
        assert_eq!(bedrock_role_session_name("a/b c"), "cw-a-b-c");
        assert!(bedrock_role_session_name(&"x".repeat(100)).len() <= 64);

        let sub = bedrock_oidc_subject("sandboxes.codewire.sh", "org-1", "cred-1");
        assert_eq!(
            sub,
            "spiffe://sandboxes.codewire.sh/org/org-1/credential/cred-1"
        );

        let policy = bedrock_iam_trust_policy_json(
            "https://identity.codewire.sh/orgs/org-1",
            Some("123456789012"),
            "sandboxes.codewire.sh",
            "org-1",
            "cred-1",
            "us-east-1",
        );
        let parsed: serde_json::Value = serde_json::from_str(&policy).unwrap();
        assert_eq!(
            parsed["Statement"][0]["Principal"]["Federated"],
            "arn:aws:iam::123456789012:oidc-provider/identity.codewire.sh/orgs/org-1"
        );
        assert_eq!(
            parsed["Statement"][0]["Condition"]["StringEquals"]["identity.codewire.sh/orgs/org-1:aud"],
            "sts.amazonaws.com"
        );
        assert_eq!(
            parsed["Statement"][0]["Condition"]["StringEquals"]["identity.codewire.sh/orgs/org-1:sub"],
            "spiffe://sandboxes.codewire.sh/org/org-1/credential/cred-1"
        );
        assert_eq!(
            parsed["Statement"][0]["Condition"]["StringEquals"]["aws:RequestedRegion"],
            "us-east-1"
        );
    }
}

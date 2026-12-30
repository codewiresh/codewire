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

/// Return the canonical AWS region for an allowlisted Bedrock runtime `host`.
pub fn bedrock_region_from_host(host: &str) -> Option<&'static str> {
    BEDROCK_RUNTIME_HOSTS
        .iter()
        .position(|allowed| *allowed == host)
        .map(|index| BEDROCK_REGIONS[index])
}

/// Whether `host` is an allowlisted Bedrock runtime hostname.
pub fn is_bedrock_runtime_host(host: &str) -> bool {
    bedrock_region_from_host(host).is_some()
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
}

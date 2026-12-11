//! First-party Google Ads click identifier (`gclid`, `gbraid`, `wbraid`)
//! parsing shared across dashboard, IdP, and billing.

/// First-party cookie written on public landing pages when a Google Ads click
/// parameter (`gclid`, `gbraid`, `wbraid`) is present in the URL query string.
pub const AD_CLICK_COOKIE_NAME: &str = "cw_ad_click";

/// Maximum accepted click identifier length (Google click IDs are well under
/// 256 ASCII characters).
pub const MAX_CLICK_ID_LEN: usize = 256;

/// Which Google Ads click identifier parameter was captured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdClickKind {
    Gclid,
    Gbraid,
    Wbraid,
}

impl AdClickKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gclid => "gclid",
            Self::Gbraid => "gbraid",
            Self::Wbraid => "wbraid",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "gclid" => Some(Self::Gclid),
            "gbraid" => Some(Self::Gbraid),
            "wbraid" => Some(Self::Wbraid),
            _ => None,
        }
    }
}

/// Validated Google Ads click identifier captured from a landing page URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdClick {
    pub kind: AdClickKind,
    pub id: String,
}

/// Parses a `cw_ad_click` cookie value of the form `<kind>:<id>`.
/// Returns `None` for missing, empty, or malformed values so an invalid cookie
/// never blocks sign-up.
pub fn parse_ad_click(raw: &str) -> Option<AdClick> {
    let (kind, id) = raw.trim().split_once(':')?;
    let kind = AdClickKind::parse(kind)?;
    let id = id.trim();
    if id.is_empty()
        || id.len() > MAX_CLICK_ID_LEN
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return None;
    }
    Some(AdClick {
        kind,
        id: id.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_click_identifiers() {
        assert_eq!(
            parse_ad_click("gclid:CjwKCAiA_test-123.abc"),
            Some(AdClick {
                kind: AdClickKind::Gclid,
                id: "CjwKCAiA_test-123.abc".into(),
            })
        );
        assert_eq!(
            parse_ad_click("gbraid:0AAAAAD_test"),
            Some(AdClick {
                kind: AdClickKind::Gbraid,
                id: "0AAAAAD_test".into(),
            })
        );
        assert_eq!(
            parse_ad_click("wbraid:ClMKCAiA_test"),
            Some(AdClick {
                kind: AdClickKind::Wbraid,
                id: "ClMKCAiA_test".into(),
            })
        );
    }

    #[test]
    fn rejects_malformed_values() {
        let too_long = format!("gclid:{}", "a".repeat(MAX_CLICK_ID_LEN + 1));
        for bad in [
            "",
            "gclid:",
            "fbclid:abc",
            "gclid:abc; Secure",
            "gclid:abc\ndef",
            "gclid:abc def",
            &too_long,
        ] {
            assert_eq!(parse_ad_click(bad), None, "{bad:?}");
        }
    }
}

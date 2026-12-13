//! Server-rendered internationalization (i18n) for the Codewire web interface.
//!
//! Locale resolution per request:
//! 1. `codewire_locale` cookie (explicit user choice / cached profile locale)
//! 2. `Accept-Language` request header (quality-weighted)
//! 3. `en` default fallback
//!
//! Signed-in users also persist `preferred_locale` on `users.preferred_locale`
//! via `codewire-idp` so their choice follows them across devices.

use std::{collections::BTreeMap, convert::Infallible, fmt::Display, sync::OnceLock};

use axum::{
    extract::{FromRequestParts, Request},
    http::{HeaderMap, HeaderValue, header, request::Parts},
    middleware::Next,
    response::Response,
};

pub(crate) const LOCALE_COOKIE_NAME: &str = "codewire_locale";
const LOCALE_COOKIE_MAX_AGE_SECONDS: u64 = 365 * 24 * 60 * 60;

const EN_CATALOG_RAW: &str = include_str!("../locales/en.toml");
const JA_CATALOG_RAW: &str = include_str!("../locales/ja.toml");
const ZH_CN_CATALOG_RAW: &str = include_str!("../locales/zh-CN.toml");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum Locale {
    #[default]
    En,
    Ja,
    ZhCn,
}

impl Locale {
    #[allow(dead_code)]
    pub(crate) const ALL: &'static [Locale] = &[Locale::En, Locale::Ja, Locale::ZhCn];

    /// Canonical BCP 47 tag used in `<html lang="...">`, cookies, and DB storage.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Ja => "ja",
            Locale::ZhCn => "zh-CN",
        }
    }

    /// Native display name shown in the locale switcher.
    pub(crate) const fn native_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::Ja => "日本語",
            Locale::ZhCn => "简体中文",
        }
    }

    /// Flag emoji representing this locale in compact switchers.
    pub(crate) const fn flag(self) -> &'static str {
        match self {
            Locale::En => "🇺🇸",
            Locale::Ja => "🇯🇵",
            Locale::ZhCn => "🇨🇳",
        }
    }

    /// Parse an exact or prefixed locale tag (e.g. `"ja"`, `"ja-JP"`, `"zh-CN"`, `"en-US"`).
    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        let primary = lower.split(['-', '_']).next().unwrap_or("");
        match primary {
            "en" => Some(Locale::En),
            "ja" => Some(Locale::Ja),
            "zh" => Some(Locale::ZhCn),
            _ => None,
        }
    }

    /// Parse an exact supported code stored in a cookie or database column.
    pub(crate) fn from_code(code: &str) -> Option<Self> {
        match code.trim() {
            "en" => Some(Locale::En),
            "ja" => Some(Locale::Ja),
            "zh-CN" => Some(Locale::ZhCn),
            _ => None,
        }
    }

    /// Resolve the best supported locale from a `codewire_locale` cookie,
    /// `Accept-Language` header, and edge country header (`CF-IPCountry`),
    /// defaulting to `Locale::En`.
    pub(crate) fn from_headers(headers: &HeaderMap) -> Self {
        if let Some(locale) = locale_from_cookie(headers) {
            return locale;
        }
        if let Some(raw) = headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            && let Some(locale) = parse_accept_language(raw)
        {
            return locale;
        }
        if let Some(country) = headers.get("cf-ipcountry").and_then(|v| v.to_str().ok())
            && let Some(locale) = locale_from_country(country)
        {
            return locale;
        }
        Locale::En
    }
}

/// Lightweight `Copy` handle passed to Askama templates and handlers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct I18n {
    locale: Locale,
}

impl I18n {
    pub(crate) const fn new(locale: Locale) -> Self {
        Self { locale }
    }

    #[allow(dead_code)]
    pub(crate) const fn locale(self) -> Locale {
        self.locale
    }

    pub(crate) const fn lang(self) -> &'static str {
        self.locale.code()
    }

    pub(crate) const fn native_name(self) -> &'static str {
        self.locale.native_name()
    }

    pub(crate) const fn flag(self) -> &'static str {
        self.locale.flag()
    }

    pub(crate) const fn next_locale_code(self) -> &'static str {
        match self.locale {
            Locale::En => Locale::Ja.code(),
            Locale::Ja => Locale::ZhCn.code(),
            Locale::ZhCn => Locale::En.code(),
        }
    }

    /// Look up a static translation key, falling back to English if absent.
    pub(crate) fn t(self, key: &str) -> &'static str {
        let catalogs = catalogs();
        let map = match self.locale {
            Locale::En => &catalogs.en,
            Locale::Ja => &catalogs.ja,
            Locale::ZhCn => &catalogs.zh_cn,
        };
        if let Some(value) = map.get(key) {
            return value.as_str();
        }
        if let Some(fallback) = catalogs.en.get(key) {
            return fallback.as_str();
        }
        ""
    }

    /// Look up a key and substitute `{name}` placeholders.
    #[allow(dead_code)]
    pub(crate) fn fmt(self, key: &str, args: &[(&str, &str)]) -> String {
        let mut out = self.t(key).to_owned();
        for (name, value) in args {
            let needle = format!("{{{name}}}");
            out = out.replace(&needle, value);
        }
        out
    }

    /// Convenience helper for single-placeholder messages.
    #[allow(dead_code)]
    pub(crate) fn t1(self, key: &str, name: &str, value: impl Display) -> String {
        let rendered = value.to_string();
        self.fmt(key, &[(name, rendered.as_str())])
    }

    /// Convenience helper for two-placeholder messages.
    #[allow(dead_code)]
    pub(crate) fn t2(
        self,
        key: &str,
        name1: &str,
        value1: impl Display,
        name2: &str,
        value2: impl Display,
    ) -> String {
        let r1 = value1.to_string();
        let r2 = value2.to_string();
        self.fmt(key, &[(name1, r1.as_str()), (name2, r2.as_str())])
    }

    /// Simple count-aware plural lookup (`{key}.one` for English `count == 1`,
    /// otherwise `{key}.other`), substituting `{count}`.
    #[allow(dead_code)]
    pub(crate) fn plural(self, key: &str, count: usize) -> String {
        let suffix = match self.locale {
            Locale::En if count == 1 => "one",
            Locale::En | Locale::Ja | Locale::ZhCn => "other",
        };
        let full_key = format!("{key}.{suffix}");
        let count_str = count.to_string();
        self.fmt(&full_key, &[("count", count_str.as_str())])
    }
}

impl<S> FromRequestParts<S> for Locale
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(locale) = parts.extensions.get::<Locale>().copied() {
            return Ok(locale);
        }
        Ok(Locale::from_headers(&parts.headers))
    }
}

impl<S> FromRequestParts<S> for I18n
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let locale = Locale::from_request_parts(parts, state).await?;
        Ok(I18n::new(locale))
    }
}

/// Axum middleware that resolves `Locale` once per request, stores it in
/// request extensions, and ensures `Vary: Accept-Language, Cookie` on HTML
/// responses so caches never mix locales.
pub(crate) async fn resolve_locale(mut request: Request, next: Next) -> Response {
    let locale = Locale::from_headers(request.headers());
    request.extensions_mut().insert(locale);
    let mut response = next.run(request).await;
    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html"));
    let is_no_store = response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|cc| cc.contains("no-store"));
    if is_html && !is_no_store {
        append_vary(response.headers_mut(), "Accept-Language");
        append_vary(response.headers_mut(), "Cookie");
    }
    response
}

fn append_vary(headers: &mut HeaderMap, token: &str) {
    let existing = headers
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if existing
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
    {
        return;
    }
    let next = if existing.is_empty() {
        token.to_owned()
    } else {
        format!("{existing}, {token}")
    };
    if let Ok(value) = HeaderValue::from_str(&next) {
        headers.insert(header::VARY, value);
    }
}

pub(crate) fn locale_from_cookie(headers: &HeaderMap) -> Option<Locale> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(cookie_header) = raw.to_str() else {
            continue;
        };
        for pair in cookie_header.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name.trim() == LOCALE_COOKIE_NAME
                && let Some(locale) = Locale::from_code(value.trim())
            {
                return Some(locale);
            }
        }
    }
    None
}

pub(crate) fn locale_cookie_header(locale: Locale, is_https: bool) -> String {
    let secure = if is_https { "; Secure" } else { "" };
    format!(
        "{LOCALE_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={LOCALE_COOKIE_MAX_AGE_SECONDS}{secure}",
        locale.code()
    )
}

/// Map an ISO 3166-1 alpha-2 country code (e.g. from `CF-IPCountry`) to a
/// supported locale when neither cookie nor `Accept-Language` matched.
pub(crate) fn locale_from_country(code: &str) -> Option<Locale> {
    match code.trim().to_ascii_uppercase().as_str() {
        "JP" => Some(Locale::Ja),
        "CN" | "SG" => Some(Locale::ZhCn),
        _ => None,
    }
}

/// Parse an RFC 9110 `Accept-Language` header and return the highest-weighted
/// supported locale.
pub(crate) fn parse_accept_language(raw: &str) -> Option<Locale> {
    let mut best: Option<(u16, usize, Locale)> = None;
    for (index, item) in raw.split(',').enumerate() {
        let mut parts = item.trim().split(';');
        let Some(tag) = parts.next().map(str::trim) else {
            continue;
        };
        let Some(locale) = Locale::from_tag(tag) else {
            continue;
        };
        let mut weight: u16 = 1000;
        for param in parts {
            let Some((k, v)) = param.trim().split_once('=') else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case("q")
                && let Ok(parsed) = v.trim().parse::<f32>()
            {
                if !(0.0..=1.0).contains(&parsed) {
                    weight = 0;
                } else {
                    weight = (parsed * 1000.0).round() as u16;
                }
            }
        }
        if weight == 0 {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_weight, best_index, _)) => {
                weight > best_weight || (weight == best_weight && index < best_index)
            }
        };
        if replace {
            best = Some((weight, index, locale));
        }
    }
    best.map(|(_, _, locale)| locale)
}

struct Catalogs {
    en: BTreeMap<String, String>,
    ja: BTreeMap<String, String>,
    zh_cn: BTreeMap<String, String>,
}

fn catalogs() -> &'static Catalogs {
    static CATALOGS: OnceLock<Catalogs> = OnceLock::new();
    CATALOGS.get_or_init(|| Catalogs {
        en: parse_catalog(EN_CATALOG_RAW).expect("valid locales/en.toml"),
        ja: parse_catalog(JA_CATALOG_RAW).expect("valid locales/ja.toml"),
        zh_cn: parse_catalog(ZH_CN_CATALOG_RAW).expect("valid locales/zh-CN.toml"),
    })
}

/// Minimal flat `key = "value"` catalog parser (TOML subset) with `#` comments
/// and standard double-quoted string escapes (`\"`, `\\`, `\n`, `\t`).
fn parse_catalog(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (line_no, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(format!("line {}: expected `key = \"value\"`", line_no + 1));
        };
        let key = key_raw.trim().trim_matches('"');
        if key.is_empty() {
            return Err(format!("line {}: empty key", line_no + 1));
        }
        let val_trimmed = val_raw.trim();
        if !val_trimmed.starts_with('"') || !val_trimmed.ends_with('"') || val_trimmed.len() < 2 {
            return Err(format!(
                "line {}: value for `{key}` must be double-quoted",
                line_no + 1
            ));
        }
        let inner = &val_trimmed[1..val_trimmed.len() - 1];
        let mut unescaped = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => unescaped.push('"'),
                    Some('\\') => unescaped.push('\\'),
                    Some('n') => unescaped.push('\n'),
                    Some('t') => unescaped.push('\t'),
                    Some(other) => {
                        return Err(format!(
                            "line {}: unsupported escape `\\{other}` in `{key}`",
                            line_no + 1
                        ));
                    }
                    None => {
                        return Err(format!(
                            "line {}: trailing backslash in `{key}`",
                            line_no + 1
                        ));
                    }
                }
            } else {
                unescaped.push(ch);
            }
        }
        if map.insert(key.to_owned(), unescaped).is_some() {
            return Err(format!("line {}: duplicate key `{key}`", line_no + 1));
        }
    }
    Ok(map)
}

#[cfg(test)]
fn extract_placeholders(text: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        let name = &after[..end];
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            out.insert(name.to_owned());
        }
        rest = &after[end + 1..];
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn accept_language_picks_highest_weighted_supported_locale() {
        assert_eq!(
            parse_accept_language("ja-JP,ja;q=0.9,en;q=0.8"),
            Some(Locale::Ja)
        );
        assert_eq!(
            parse_accept_language("fr-FR,fr;q=0.9,ja;q=0.7,en;q=0.8"),
            Some(Locale::En)
        );
        assert_eq!(
            parse_accept_language("fr-FR,fr;q=0.9,ja;q=0.8,en;q=0.5"),
            Some(Locale::Ja)
        );
        assert_eq!(parse_accept_language("ja;q=0"), None);
        assert_eq!(parse_accept_language("de-DE,fr-FR"), None);
    }

    #[test]
    fn cookie_overrides_accept_language() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("ja-JP,ja;q=0.9"),
        );
        assert_eq!(Locale::from_headers(&headers), Locale::Ja);

        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("foo=bar; codewire_locale=en"),
        );
        assert_eq!(Locale::from_headers(&headers), Locale::En);
    }

    #[test]
    fn country_header_is_fallback_after_accept_language() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-ipcountry", HeaderValue::from_static("JP"));
        assert_eq!(Locale::from_headers(&headers), Locale::Ja);

        headers.insert(
            header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("en-US,en;q=0.9"),
        );
        assert_eq!(Locale::from_headers(&headers), Locale::En);
    }

    #[test]
    fn catalogs_have_matching_keys_and_placeholders() {
        let catalogs = catalogs();
        let en_keys: BTreeSet<&String> = catalogs.en.keys().collect();
        for (name, map) in [("ja.toml", &catalogs.ja), ("zh-CN.toml", &catalogs.zh_cn)] {
            let keys: BTreeSet<&String> = map.keys().collect();
            let missing: Vec<&&String> = en_keys.difference(&keys).collect();
            assert!(
                missing.is_empty(),
                "keys present in en.toml but missing in {name}: {missing:?}"
            );
            let extra: Vec<&&String> = keys.difference(&en_keys).collect();
            assert!(
                extra.is_empty(),
                "keys present in {name} but missing in en.toml: {extra:?}"
            );
            for (key, en_val) in &catalogs.en {
                let val = &map[key];
                assert!(
                    !val.trim().is_empty(),
                    "empty translation in {name} for `{key}`"
                );
                assert_eq!(
                    extract_placeholders(en_val),
                    extract_placeholders(val),
                    "placeholder mismatch in {name} for `{key}`"
                );
            }
        }
    }

    #[test]
    fn template_i18n_keys_exist_in_catalog() {
        let catalogs = catalogs();
        let templates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut missing = Vec::new();
        for entry in std::fs::read_dir(&templates_dir).expect("read templates dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("html") {
                continue;
            }
            let content = std::fs::read_to_string(&path).expect("read template");
            for pattern in [
                ".i18n.t(\"",
                "i18n.t(\"",
                ".i18n.t1(\"",
                "i18n.t1(\"",
                ".i18n.t2(\"",
                "i18n.t2(\"",
                ".i18n.fmt(\"",
                "i18n.fmt(\"",
            ] {
                let mut rest = content.as_str();
                while let Some(idx) = rest.find(pattern) {
                    rest = &rest[idx + pattern.len()..];
                    if let Some(end) = rest.find('"') {
                        let key = &rest[..end];
                        if !catalogs.en.contains_key(key) {
                            missing.push(format!(
                                "{}: {key}",
                                path.file_name().unwrap().to_string_lossy()
                            ));
                        }
                        rest = &rest[end + 1..];
                    }
                }
            }
        }
        assert!(
            missing.is_empty(),
            "template i18n keys missing from en.toml: {missing:#?}"
        );
    }
}

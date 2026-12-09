// file: src/policy.rs
// 20261127 (NE): Explicit crawl boundaries and expected outcomes.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub url: String,
    pub status: u16,
    #[serde(default)]
    pub challenge: bool,
    #[serde(default)]
    pub allow_initial_document_429: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub url: String,
    #[serde(default)]
    pub min_images: usize,
    #[serde(default)]
    pub min_charts: usize,
    #[serde(default)]
    pub required_resources: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub seeds: Vec<String>,
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub resource_origins: Vec<String>,
    #[serde(default)]
    pub frame_url_prefixes: Vec<String>,
    pub excluded_prefixes: Vec<String>,
    pub max_pages: usize,
    pub max_depth: usize,
    pub max_seconds: u64,
    pub page_seconds: u64,
    pub settle_seconds: u64,
    pub delay_ms: u64,
    pub max_requests_per_page: usize,
    pub max_bytes_per_page: u64,
    #[serde(default)]
    pub expected: Vec<Expected>,
    #[serde(default)]
    pub assertions: Vec<Assertion>,
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.seeds.is_empty() || self.allowed_origins.is_empty() {
            bail!("Seeds and allowed_origins cannot be empty");
        }
        if self.max_pages == 0
            || self.max_pages > 10000
            || self.max_depth > 20
            || self.max_seconds == 0
            || self.page_seconds < 5
            || self.page_seconds > 300
            || self.settle_seconds >= self.page_seconds
            || self.max_requests_per_page == 0
            || self.max_bytes_per_page == 0
        {
            bail!("Invalid crawl limits");
        }
        for origin in self
            .allowed_origins
            .iter()
            .chain(self.resource_origins.iter())
        {
            let u = Url::parse(origin)?;
            if !matches!(u.scheme(), "http" | "https")
                || u.origin().ascii_serialization() != *origin
                || !u.username().is_empty()
                || u.password().is_some()
            {
                bail!("Use exact HTTP(S) origins without trailing slash: {origin}");
            }
        }
        for prefix in &self.frame_url_prefixes {
            let u = Url::parse(prefix)?;
            if !matches!(u.scheme(), "https" | "http")
                || !u.username().is_empty()
                || u.password().is_some()
                || u.query().is_some()
                || u.fragment().is_some()
            {
                bail!("Frame prefixes must be HTTP(S) URL paths without credentials, query or fragment");
            }
        }
        for assertion in &self.assertions {
            if canonical(&assertion.url).is_none() || !self.in_scope(&assertion.url) {
                bail!("Assertion outside page scope");
            }
            if assertion
                .required_resources
                .iter()
                .any(|r| !r.starts_with('/'))
            {
                bail!("Required resources must be absolute URL paths");
            }
        }
        for seed in &self.seeds {
            if !self.in_scope(seed) || canonical(seed).is_none() {
                bail!("Seed outside permitted page scope: {seed}");
            }
        }
        for e in &self.expected {
            if e.allow_initial_document_429 && (e.challenge || e.status == 429) {
                bail!("Initial document flow needs an expected final non-challenge outcome");
            }
            if !(100..=599).contains(&e.status)
                || !self.in_scope(&e.url)
                || canonical(&e.url).is_none()
            {
                bail!("Invalid expected outcome");
            }
        }
        Ok(())
    }
    pub fn in_scope(&self, raw: &str) -> bool {
        Url::parse(raw)
            .ok()
            .map(|u| {
                self.allowed_origins
                    .contains(&u.origin().ascii_serialization())
                    && u.username().is_empty()
                    && u.password().is_none()
            })
            .unwrap_or(false)
    }
    // Third-party origins may serve dependencies, but never gain crawl or
    // document-navigation permissions from this separate list.
    pub fn resource_allowed(&self, raw: &str, kind: &str) -> bool {
        if self.in_scope(raw) {
            return true;
        }
        if !matches!(
            kind,
            "Script" | "Stylesheet" | "Image" | "Font" | "XHR" | "Fetch"
        ) {
            return false;
        }
        Url::parse(raw)
            .ok()
            .map(|u| {
                self.resource_origins
                    .contains(&u.origin().ascii_serialization())
                    && u.username().is_empty()
                    && u.password().is_none()
            })
            .unwrap_or(false)
    }
    // Approved embedded frames never become approved top-level navigation.
    pub fn embedded_frame_allowed(&self, raw: &str) -> bool {
        let Ok(u) = Url::parse(raw) else {
            return false;
        };
        if !u.username().is_empty() || u.password().is_some() {
            return false;
        }
        self.frame_url_prefixes
            .iter()
            .filter_map(|p| Url::parse(p).ok())
            .any(|p| {
                p.origin() == u.origin()
                    && (u.path() == p.path()
                        || (p.path().ends_with('/') && u.path().starts_with(p.path())))
            })
    }
    pub fn expected(&self, raw: &str) -> Option<&Expected> {
        self.expected
            .iter()
            .find(|e| canonical(&e.url) == canonical(raw))
    }
    pub fn excluded(&self, raw: &str) -> bool {
        self.excluded_prefixes.iter().any(|p| raw.starts_with(p))
    }
}
// Query-bearing links are deliberately excluded to prevent calendars/search traps.
pub fn canonical(raw: &str) -> Option<String> {
    let mut u = Url::parse(raw).ok()?;
    if !matches!(u.scheme(), "http" | "https")
        || u.query().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return None;
    }
    u.set_fragment(None);
    Some(u.to_string())
}
pub fn downloadable(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return true;
    };
    let path = u.path().to_ascii_lowercase();
    [
        ".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar", ".iso", ".edf", ".pdf",
        ".dat", ".npy", ".mp4", ".mp3", ".exe", ".dmg", ".csv", ".txt",
    ]
    .iter()
    .any(|x| path.ends_with(x))
}
pub fn page_link(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return false;
    };
    let last = u
        .path()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    last.is_empty()
        || !last.contains('.')
        || [".html", ".htm", ".shtml"]
            .iter()
            .any(|x| last.ends_with(x))
}
// Normalize only the configured document-flow outcome, never asset errors.
pub fn resolved_initial_429(expected: &Expected, observed: Option<u16>, challenge: bool) -> bool {
    expected.allow_initial_document_429
        && expected.status != 429
        && observed == Some(expected.status)
        && challenge == expected.challenge
        && !challenge
}

// Automatic browser favicon discovery is optional page chrome. Explicit required
// resources still go through their independent successful-response assertions.
pub fn optional_missing_favicon(raw: &str, kind: &str, status: u16) -> bool {
    kind == "Other"
        && status == 404
        && Url::parse(raw)
            .ok()
            .map(|u| u.path() == "/favicon.ico")
            .unwrap_or(false)
}

// An automatic favicon can be blocked by Chromium before exposing a response.
// Record this cosmetic failure as a warning without inventing an HTTP status.
pub fn optional_favicon_transport(raw: &str, kind: &str, error: &str) -> bool {
    kind == "Other"
        && error == "net::ERR_BLOCKED_BY_ORB"
        && Url::parse(raw)
            .ok()
            .map(|u| u.path() == "/favicon.ico")
            .unwrap_or(false)
}

// Only an explicit, actually observed 401 on this document explains this exact
// Chromium transport error. Never forgive an asset failure or an unknown status.
pub fn expected_auth_error(
    error: &str,
    failed_url: &str,
    seed: &str,
    final_url: &str,
    expected: Option<u16>,
    observed: Option<u16>,
) -> bool {
    error == "net::ERR_INVALID_AUTH_CREDENTIALS"
        && expected == Some(401)
        && observed == Some(401)
        && canonical(failed_url).is_some()
        && (canonical(failed_url) == canonical(seed)
            || canonical(failed_url) == canonical(final_url))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize() {
        assert_eq!(canonical("https://a.test/x#y").unwrap(), "https://a.test/x");
        assert!(canonical("https://a.test/x?q=1").is_none());
        assert!(canonical("javascript:alert(1)").is_none());
        assert!(canonical("https://user:pass@a.test/").is_none());
    }
    #[test]
    fn classify() {
        assert!(downloadable("https://a.test/A.EDF?q=1"));
        assert!(!page_link("https://a.test/a.js"));
        assert!(page_link("https://a.test/a/_index.shtml"));
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    #[test]
    fn initial_document_flow_requires_explicit_successful_outcome() {
        let mut e: Expected = serde_json::from_str(
            r#"{"url":"https://a.test/","status":200,"allow_initial_document_429":true}"#,
        )
        .unwrap();
        assert!(resolved_initial_429(&e, Some(200), false));
        assert!(!resolved_initial_429(&e, Some(429), true));
        assert!(!resolved_initial_429(&e, Some(404), false));
        assert!(!resolved_initial_429(&e, None, false));
        e.allow_initial_document_429 = false;
        assert!(!resolved_initial_429(&e, Some(200), false));
    }
    #[test]
    fn embedded_frame_permissions_are_path_bounded() {
        let mut c: Config = serde_json::from_str(include_str!("../config/smoke.example.json")).unwrap();
        c.frame_url_prefixes = vec!["https://www.google.com/maps/embed".into()];
        assert!(c.embedded_frame_allowed("https://www.google.com/maps/embed?pb=1"));
        assert!(!c.embedded_frame_allowed("https://www.google.com/maps/embed.evil"));
        assert!(!c.embedded_frame_allowed("https://www.google.com.evil.test/maps/embed"));
        assert!(!c.in_scope("https://www.google.com/maps/embed"));
    }
    #[test]
    fn optional_favicon_transport_does_not_hide_asset_failures() {
        assert!(optional_favicon_transport(
            "https://a.test/favicon.ico",
            "Other",
            "net::ERR_BLOCKED_BY_ORB"
        ));
        assert!(!optional_favicon_transport(
            "https://a.test/a.js",
            "Other",
            "net::ERR_BLOCKED_BY_ORB"
        ));
        assert!(!optional_favicon_transport(
            "https://a.test/favicon.ico",
            "Script",
            "net::ERR_BLOCKED_BY_ORB"
        ));
        assert!(!optional_favicon_transport(
            "https://a.test/favicon.ico",
            "Other",
            "net::ERR_CONNECTION_REFUSED"
        ));
    }
    #[test]
    fn favicon_warning_is_narrow() {
        assert!(optional_missing_favicon(
            "https://a.test/favicon.ico",
            "Other",
            404
        ));
        assert!(!optional_missing_favicon(
            "https://a.test/favicon.ico",
            "Script",
            404
        ));
        assert!(!optional_missing_favicon(
            "https://a.test/main.css",
            "Other",
            404
        ));
        assert!(!optional_missing_favicon(
            "https://a.test/favicon.ico",
            "Other",
            429
        ));
    }
    #[test]
    fn dependencies_do_not_expand_crawl_scope() {
        let mut c: Config = serde_json::from_str(include_str!("../config/smoke.example.json")).unwrap();
        c.resource_origins = vec!["https://cdn.example.test".into()];
        assert!(c.resource_allowed("https://cdn.example.test/lib.js", "Script"));
        assert!(c.resource_allowed("https://cdn.example.test/font.woff2", "Font"));
        assert!(!c.in_scope("https://cdn.example.test/page/"));
        assert!(!c.resource_allowed("https://cdn.example.test/page/", "Document"));
        assert!(!c.resource_allowed("https://cdn.example.test.evil.test/lib.js", "Script"));
        assert!(!c.resource_allowed("https://user:pass@cdn.example.test/lib.js", "Script"));
    }
    #[test]
    fn windows_auth_error_requires_observed_expected_document_denial() {
        let url = "https://example.test/restricted/";
        let error = "net::ERR_INVALID_AUTH_CREDENTIALS";
        assert!(expected_auth_error(
            error,
            url,
            url,
            url,
            Some(401),
            Some(401)
        ));
        assert!(!expected_auth_error(error, url, url, url, Some(401), None));
        assert!(!expected_auth_error(error, url, url, url, None, Some(401)));
        assert!(!expected_auth_error(
            error,
            url,
            url,
            url,
            Some(401),
            Some(403)
        ));
        assert!(!expected_auth_error(
            "net::ERR_CONNECTION_REFUSED",
            url,
            url,
            url,
            Some(401),
            Some(401)
        ));
        assert!(!expected_auth_error(
            error,
            "https://example.test/script.js",
            url,
            url,
            Some(401),
            Some(401)
        ));
    }
}

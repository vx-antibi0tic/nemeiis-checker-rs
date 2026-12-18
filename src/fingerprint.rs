//! Fingerprinting: what classic ASP.NET looks like from outside.
//!
//! "Strong" signals only appear when classic ASP.NET handled the request.
//! "Weak" signals (for example the X-Powered-By header, which IIS adds by
//! default) only hint at it.

use regex::Regex;
use std::sync::LazyLock;

/// Error page footer, e.g. "ASP.NET Version:4.8.4797.0". This is the build number.
pub static RX_FOOTER: LazyLock<Regex> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"ASP\.NET\s+Version:\s*([0-9]+(?:\.[0-9]+){2,3})")
        .case_insensitive(true)
        .build()
        .unwrap()
});

/// CLR version line in error footers.
pub static RX_CLR: LazyLock<Regex> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"\.NET\s+Framework\s+Version:\s*([0-9]+(?:\.[0-9]+){2,3})")
        .case_insensitive(true)
        .build()
        .unwrap()
});

/// IIS version from the Server header.
pub static RX_IIS: LazyLock<Regex> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"Microsoft-IIS/([0-9.]+)")
        .case_insensitive(true)
        .build()
        .unwrap()
});

/// Classic ASP.NET handler extensions in a URL path.
pub static RX_HANDLER_EXT: LazyLock<Regex> = LazyLock::new(|| {
    regex::RegexBuilder::new(r"\.(aspx|ashx|asmx|axd|svc)(?:[?/]|$)")
        .case_insensitive(true)
        .build()
        .unwrap()
});

/// Cookies only classic ASP.NET sets (ASP.NET Core uses ".AspNetCore." names).
pub const CLASSIC_COOKIES: &[&str] = &[
    "asp.net_sessionid",
    ".aspxauth",
    ".aspxanonymous",
    ".aspxroles",
    ".aspxformsauth",
];

/// Text in a response body that proves classic ASP.NET produced it.
pub static BODY_SIGNALS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let ci = |p: &str| regex::RegexBuilder::new(p).case_insensitive(true).build().unwrap();
    vec![
        (
            ci(r"Server Error in '[^']*' Application"),
            "ASP.NET error page",
        ),
        (ci(r#"name="__VIEWSTATE""#), "WebForms __VIEWSTATE"),
        (ci(r#"name="__EVENTVALIDATION""#), "WebForms __EVENTVALIDATION"),
        (ci(r"(?:Web|Script)Resource\.axd\?d="), "WebResource.axd reference"),
        (ci(r"potentially dangerous Request\.Path"), "ASP.NET request validation"),
        (
            ci(r"invalid (?:webresource|script resource) request"),
            "WebResource.axd handler answered",
        ),
        (
            regex::RegexBuilder::new(r"Trace Error|trace\.axd[\s\S]{0,80}(?:disabled|not enabled)")
                .case_insensitive(true)
                .build()
                .unwrap(),
            "trace.axd handler answered",
        ),
        (ci(r"System\.Web\.Http(?:Exception|Runtime)"), "System.Web type in error"),
    ]
});

/// IIS version -> (Windows release, has_fix). The IIS version in the Server
/// header identifies the Windows release. `has_fix == false` means Microsoft
/// has published no fix for that platform.
pub fn iis_os(iis: &str) -> (String, bool) {
    match iis {
        "5.0" => ("Windows 2000".into(), false),
        "5.1" => ("Windows XP".into(), false),
        "6.0" => ("Server 2003".into(), false),
        "7.0" => ("Server 2008".into(), false),
        "7.5" => ("Server 2008 R2".into(), false),
        "8.0" => ("Server 2012".into(), false),
        "8.5" => ("Server 2012 R2".into(), false),
        "10.0" => ("Server 2016 or later".into(), true),
        other => (format!("IIS {other}"), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn footer_and_clr() {
        let caps = RX_FOOTER
            .captures("Some text ASP.NET Version:4.8.4797.0 more")
            .unwrap();
        assert_eq!(caps.get(1).unwrap().as_str(), "4.8.4797.0");
        assert!(RX_FOOTER.find("Version:4.8.4797").is_none());
        assert!(RX_FOOTER.find("ASP.NET Version: 4.8.4797.12").is_some());
    }

    #[test]
    fn iis_header() {
        let caps = RX_IIS.captures("Microsoft-IIS/10.0; ASP.NET").unwrap();
        assert_eq!(caps.get(1).unwrap().as_str(), "10.0");
    }

    #[test]
    fn handler_ext() {
        assert!(RX_HANDLER_EXT.find("/foo.aspx").is_some());
        assert!(RX_HANDLER_EXT.find("/foo.aspx?q=1").is_some());
        assert!(RX_HANDLER_EXT.find("/foo.aspx/").is_some());
        assert!(RX_HANDLER_EXT.find("/foo.aspxx").is_none());
    }

    #[test]
    fn iis_os_table() {
        assert_eq!(iis_os("8.5"), ("Server 2012 R2".to_string(), false));
        assert_eq!(iis_os("10.0"), ("Server 2016 or later".to_string(), true));
        assert_eq!(iis_os("9.9"), ("IIS 9.9".to_string(), true));
    }

    #[test]
    fn body_signals() {
        let hits = BODY_SIGNALS
            .iter()
            .filter(|(rx, _)| rx.is_match("Server Error in '/App' Application"))
            .count();
        assert_eq!(hits, 1);
    }
}

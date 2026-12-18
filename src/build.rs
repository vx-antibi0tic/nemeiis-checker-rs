//! Fixed builds and build comparison.
//!
//! The ASP.NET build each .NET Framework line was fixed in. A host showing a
//! lower build is treated as unpatched. UNVERIFIED against the Microsoft
//! advisory (inherited caveat from the upstream Python tool).

/// .NET Framework 4.8 fixed build.
pub const FIX_48: (u32, u32, u32) = (4, 8, 4813);
/// .NET Framework 4.8.1 fixed build.
pub const FIX_481: (u32, u32, u32) = (4, 8, 9366);
/// .NET Framework 4.8.1 on Windows 11 26H2.
pub const FIX_481_26H2: (u32, u32, u32) = (4, 8, 10011);
/// .NET Framework 4.6.2 to 4.7.2 fixed build.
pub const FIX_47: (u32, u32, u32) = (4, 7, 4152);
/// 2.0.50727.x, Server 2016 / Win10 1607.
pub const FIX_35_LOW: u32 = 8990;
/// 2.0.50727.x, Server 2019 / Win10 1809.
pub const FIX_35_MID: u32 = 9077;
/// 2.0.50727.x, newer platforms.
pub const FIX_35_HIGH: u32 = 9192;

/// Compare a leaked ASP.NET build to the fixed build for its .NET line.
///
/// Returns `(state, fixed_build, note)`. `state` is BELOW (unpatched),
/// AT_OR_ABOVE (patched) or UNKNOWN (cannot tell from the build alone).
pub fn assess_build(build: &str) -> (&'static str, String, String) {
    let p: Vec<u32> = build
        .split('.')
        .map(|x| x.parse::<u32>())
        .collect::<Result<_, _>>()
        .unwrap_or_default();
    if p.len() < 3 {
        return (
            "UNKNOWN",
            String::new(),
            if build.split('.').any(|x| x.parse::<u32>().is_err()) {
                format!("unparseable build {build}")
            } else {
                "CLR version only, no build number".to_string()
            },
        );
    }
    let fmt = |t: (u32, u32, u32)| format!("{}.{}.{}.0", t.0, t.1, t.2);
    let triple = |i: usize| (p[i], p[i + 1], p[i + 2]);
    let (a, b, c) = (p[0], p[1], p[2]);

    // .NET 3.5 (shown as 2.0.50727.x): the fixed revision differs by Windows release.
    if (a, b, c) == (2, 0, 50727) {
        let rev = p.get(3).copied().unwrap_or(0);
        if rev < FIX_35_LOW {
            return ("BELOW", format!("2.0.50727.{FIX_35_LOW}+"), ".NET 3.5 line".into());
        }
        if rev >= FIX_35_HIGH {
            return (
                "AT_OR_ABOVE",
                format!("2.0.50727.{FIX_35_HIGH}"),
                ".NET 3.5 line".into(),
            );
        }
        return (
            "UNKNOWN",
            format!("2.0.50727.{FIX_35_LOW}/{FIX_35_MID}/{FIX_35_HIGH}"),
            ".NET 3.5 line: fixed build depends on the Windows release, check the host".into(),
        );
    }
    if a < 4 {
        return ("BELOW", "none".into(), "unsupported framework, no fix".into());
    }
    // .NET 4.0 to 4.7.2: everything below the 4.7 fixed build is unpatched.
    if (a, b, c) == (4, 0, 30319) || (a, b) < (4, 7) || ((a, b) == (4, 7) && triple(0) < FIX_47) {
        let note = if (a, b, c) == (4, 0, 30319) || triple(0) < (4, 6, 1586) {
            "framework older than 4.6.2, out of support"
        } else {
            ".NET 4.6.2 to 4.7.2 line"
        };
        return ("BELOW", fmt(FIX_47), note.into());
    }
    if (a, b) == (4, 7) {
        return ("AT_OR_ABOVE", fmt(FIX_47), ".NET 4.6.2 to 4.7.2 line".into());
    }
    // .NET 4.8 and 4.8.1 share "4.8" and are told apart by the build range.
    if (a, b) == (4, 8) {
        let (fix, note) = if c >= 10000 {
            (FIX_481_26H2, ".NET 4.8.1 line (Windows 11 26H2)")
        } else if c >= 9000 {
            (FIX_481, ".NET 4.8.1 line")
        } else {
            (FIX_48, ".NET 4.8 line")
        };
        let state = if triple(0) >= fix { "AT_OR_ABOVE" } else { "BELOW" };
        return (state, fmt(fix), note.into());
    }
    (
        "UNKNOWN",
        String::new(),
        "build newer than any line this script knows".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn below_fix_48() {
        let (s, f, _) = assess_build("4.8.4797.0");
        assert_eq!((s, f.as_str()), ("BELOW", "4.8.4813.0"));
    }

    #[test]
    fn at_or_above_48() {
        let (s, f, _) = assess_build("4.8.4813.0");
        assert_eq!((s, f.as_str()), ("AT_OR_ABOVE", "4.8.4813.0"));
    }

    #[test]
    fn fixed_481() {
        let (s, f, n) = assess_build("4.8.9366.0");
        assert_eq!((s, f.as_str(), n.as_str()), ("AT_OR_ABOVE", "4.8.9366.0", ".NET 4.8.1 line"));
    }

    #[test]
    fn below_481() {
        let (s, f, _) = assess_build("4.8.9300.0");
        assert_eq!((s, f.as_str()), ("BELOW", "4.8.9366.0"));
    }

    #[test]
    fn win11_26h2() {
        let (s, f, n) = assess_build("4.8.10011.0");
        assert_eq!(
            (s, f.as_str(), n.as_str()),
            ("AT_OR_ABOVE", "4.8.10011.0", ".NET 4.8.1 line (Windows 11 26H2)")
        );
        let (s, _, n) = assess_build("4.8.10000.0");
        assert_eq!((s, n.as_str()), ("BELOW", ".NET 4.8.1 line (Windows 11 26H2)"));
    }

    #[test]
    fn net47_lines() {
        assert_eq!(assess_build("4.7.4151.0").0, "BELOW");
        assert_eq!(assess_build("4.7.4152.0").0, "AT_OR_ABOVE");
        assert_eq!(assess_build("4.6.1586.0").0, "BELOW");
    }

    #[test]
    fn net35_lines() {
        assert_eq!(assess_build("2.0.50727.8989").0, "BELOW");
        assert_eq!(assess_build("2.0.50727.9192").0, "AT_OR_ABOVE");
        assert_eq!(assess_build("2.0.50727.9077").0, "UNKNOWN");
    }

    #[test]
    fn legacy_and_unknown() {
        assert_eq!(assess_build("4.0.30319.0").0, "BELOW");
        assert_eq!(assess_build("3.0.4562.0").0, "BELOW");
        assert_eq!(assess_build("5.0.425.0").0, "UNKNOWN");
        assert_eq!(assess_build("4.8").0, "UNKNOWN");
        assert_eq!(assess_build("x.y.z").0, "UNKNOWN");
    }
}

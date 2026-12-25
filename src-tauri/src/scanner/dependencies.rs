use crate::models::{Category, Finding, Severity};
use regex::Regex;
use scraper::{Html, Selector};
use std::sync::LazyLock;

struct CompiledLibRule {
    name: &'static str,
    regex: &'static LazyLock<Regex>,
    vulnerable_check: fn(
        major: u32,
        minor: u32,
        patch: u32,
    ) -> Option<(
        &'static str,
        f32,
        Severity,
        &'static str,
        &'static str,
        &'static str,
    )>,
}

static SCRIPT_SELECTOR: LazyLock<Selector> = LazyLock::new(|| Selector::parse("script").unwrap());

static JQUERY_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:jquery[.-]|jquery/)([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap());
static ANGULAR_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:angular[.-]|angular/)([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap());
static BOOTSTRAP_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:bootstrap[.-]|bootstrap/)([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap()
});
static LODASH_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:lodash[.-]|lodash/)([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap());
static MOMENT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:moment[.-]|moment/)([0-9]+\.[0-9]+(?:\.[0-9]+)?)").unwrap());

static COMPILED_RULES: [CompiledLibRule; 5] = [
    CompiledLibRule {
        name: "jQuery",
        regex: &JQUERY_REGEX,
        vulnerable_check: |major, minor, patch| {
            if (major == 1 || major == 2)
                || (major == 3 && (minor < 5 || (minor == 5 && patch == 0)))
            {
                Some((
                    "CVE-2020-11022 / CVE-2020-11023",
                    6.1,
                    Severity::High,
                    "Passing HTML from untrusted sources to jQuery's DOM manipulation methods (e.g. $.htmlPrefilter) leads to Cross-Site Scripting (XSS).",
                    "Upgrade jQuery to version 3.5.0 or later (currently 3.7.1+ recommended).",
                    "https://nvd.nist.gov/vuln/detail/CVE-2020-11022",
                ))
            } else if major < 3 {
                Some((
                    "CVE-2015-9251",
                    6.1,
                    Severity::Medium,
                    "3rd-party CORS requests may execute unintended scripts.",
                    "Upgrade jQuery to version 3.5.0+",
                    "https://nvd.nist.gov/vuln/detail/CVE-2015-9251",
                ))
            } else {
                None
            }
        },
    },
    CompiledLibRule {
        name: "AngularJS",
        regex: &ANGULAR_REGEX,
        vulnerable_check: |major, _minor, _patch| {
            if major == 1 {
                Some((
                    "CVE-2020-7674 / EOL",
                    6.1,
                    Severity::High,
                    "AngularJS 1.x reached End-of-Life (EOL) and contains multiple unpatched client-side template injection and XSS vulnerabilities.",
                    "Migrate to modern Angular (v18+) or a supported framework (React, Vue, Svelte).",
                    "https://blog.angular.io/discontinued-long-term-support-for-angularjs-cc066b82e65a",
                ))
            } else {
                None
            }
        },
    },
    CompiledLibRule {
        name: "Bootstrap",
        regex: &BOOTSTRAP_REGEX,
        vulnerable_check: |major, minor, patch| {
            if major < 4 || (major == 4 && (minor < 3 || (minor == 3 && patch < 1))) {
                Some((
                    "CVE-2019-8331 / CVE-2018-14041",
                    6.1,
                    Severity::Medium,
                    "Cross-Site Scripting (XSS) in Bootstrap tooltip, popover, and scrollspy components via data-template / data-container attributes.",
                    "Upgrade Bootstrap to 4.3.1 or Bootstrap 5.3+.",
                    "https://nvd.nist.gov/vuln/detail/CVE-2019-8331",
                ))
            } else {
                None
            }
        },
    },
    CompiledLibRule {
        name: "Lodash",
        regex: &LODASH_REGEX,
        vulnerable_check: |major, minor, patch| {
            if major < 4 || (major == 4 && (minor < 17 || (minor == 17 && patch < 21))) {
                Some((
                    "CVE-2021-23337 / CVE-2020-8203",
                    7.2,
                    Severity::High,
                    "Prototype pollution and command injection vulnerabilities via template / zipObjectDeep methods.",
                    "Upgrade Lodash to version 4.17.21 or later.",
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
                ))
            } else {
                None
            }
        },
    },
    CompiledLibRule {
        name: "Moment.js",
        regex: &MOMENT_REGEX,
        vulnerable_check: |major, minor, patch| {
            if major < 2 || (major == 2 && (minor < 29 || (minor == 29 && patch < 4))) {
                Some((
                    "CVE-2022-31129 / CVE-2022-24785",
                    7.5,
                    Severity::High,
                    "Path traversal and Regular Expression Denial of Service (ReDoS) when parsing crafted user date inputs.",
                    "Upgrade Moment.js to version 2.29.4 or migrate to Luxon / date-fns.",
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-31129",
                ))
            } else {
                None
            }
        },
    },
];

fn parse_semver(ver_str: &str) -> Option<(u32, u32, u32)> {
    let mut parts = ver_str.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    Some((major, minor, patch))
}

pub fn analyze_dependencies(document: &Html, detected_tech: &mut Vec<String>) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Extract script src attributes
    let script_sources: Vec<&str> = document
        .select(&SCRIPT_SELECTOR)
        .filter_map(|element| element.value().attr("src"))
        .collect();

    for rule in &COMPILED_RULES {
        let re = &rule.regex;
        for &src in &script_sources {
            if let Some(caps) = re.captures(src) {
                if let Some(ver_match) = caps.get(1) {
                    let version_str = ver_match.as_str();
                    let tech_entry = format!("{} v{}", rule.name, version_str);
                    if !detected_tech.contains(&tech_entry) {
                        detected_tech.push(tech_entry);
                    }

                    if let Some((major, minor, patch)) = parse_semver(version_str) {
                        if let Some((cve, cvss, severity, impact, remediation, ref_url)) =
                            (rule.vulnerable_check)(major, minor, patch)
                        {
                            findings.push(
                                Finding::new(
                                    format!("vulnerable-lib-{}-{}", rule.name.to_lowercase(), version_str),
                                    format!("Outdated & Vulnerable Library: {} v{} ({})", rule.name, version_str, cve),
                                    severity,
                                    Category::VulnerableDependency,
                                    format!("The application is loading {} version {}, which has known public security vulnerabilities.", rule.name, version_str),
                                    impact,
                                    remediation,
                                    "A06:2021-Vulnerable and Outdated Components",
                                )
                                .with_evidence(format!("Script source: {}", src))
                                .with_cve(cve)
                                .with_cvss(cvss)
                                .with_refs(&[ref_url]),
                            );
                        }
                    }
                }
            }
        }
    }

    findings
}

pub fn attach_repro_commands(findings: &mut [Finding], target_url: &str) {
    let cmd = format!("curl -s -k -L {}", crate::scanner::shell_quote(target_url));
    for finding in findings {
        if finding.repro_command.is_none() {
            finding.repro_command = Some(cmd.clone());
        }
    }
}

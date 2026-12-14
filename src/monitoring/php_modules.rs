//! PHP extension (module) auditing.
//!
//! A malicious PHP extension runs inside every PHP request and survives a
//! web-root cleanup. Two checks:
//!
//! 1. **Extension loading** — `extension=` / `zend_extension=` lines in any
//!    PHP ini that load a module by absolute path from outside the standard
//!    extension directories.
//! 2. **Extension binaries** — every `.so` in the extension directories that
//!    no package owns, or whose package checksum no longer matches.
//!
//! Other ini settings (allow_url_include, auto_prepend_file, ...) are judged
//! by `webserver_config`, and webshells by `anti_persistence::webshells`;
//! this module used to repeat both with different severities.

use std::path::{Path, PathBuf};

use crate::core::{DefenderContext, Finding, Result, Severity};

// ── Constants ─────────────────────────────────────────────────────────────────

/// PHP config trees outside the `/etc/php*` family (which is listed from
/// `/etc` so new versions are found too): Remi's SCL builds, and source or
/// container builds that keep `conf.d` under `/usr/local/etc/php`.
const PHP_EXTRA_INI_DIRS: &[&str] = &["/etc/opt/remi", "/usr/local/etc/php"];

/// Flat ini files to check directly.
const PHP_INI_DIRECT: &[&str] = &["/etc/php.ini", "/usr/local/etc/php.ini"];

/// Directories where PHP extension `.so` files are expected.
const PHP_EXT_DIRS: &[&str] = &["/usr/lib/php", "/usr/lib64/php", "/usr/local/lib/php"];

/// Extensions considered to ship with standard PHP packages.
const KNOWN_SAFE_EXTENSIONS: &[&str] = &[
    "bcmath",
    "bz2",
    "calendar",
    "ctype",
    "curl",
    "dba",
    "dom",
    "enchant",
    "exif",
    "ffi",
    "fileinfo",
    "filter",
    "ftp",
    "gd",
    "gettext",
    "gmp",
    "hash",
    "iconv",
    "igbinary",
    "imagick",
    "imap",
    "intl",
    "json",
    "ldap",
    "mbstring",
    "memcache",
    "memcached",
    "msgpack",
    "mysqli",
    "mysqlnd",
    "opcache",
    "pcntl",
    "pdo",
    "pdo_mysql",
    "pdo_pgsql",
    "pdo_sqlite",
    "pgsql",
    "phar",
    "posix",
    "pspell",
    "readline",
    "redis",
    "shmop",
    "simplexml",
    "snmp",
    "soap",
    "sockets",
    "sodium",
    "sqlite3",
    "sysvmsg",
    "sysvsem",
    "sysvshm",
    "tidy",
    "tokenizer",
    "uuid",
    "xdebug",
    "xhprof",
    "xml",
    "xmlreader",
    "xmlrpc",
    "xmlwriter",
    "xsl",
    "yaml",
    "zip",
    "zlib",
];

// ── Public entry point ────────────────────────────────────────────────────────

/// Run all three PHP detection passes and emit findings.
pub fn run(ctx: &DefenderContext) -> Result {
    ctx.log_msg("[+] Auditing PHP extensions...");
    check_php_ini(ctx);
    check_extension_dirs(ctx);
    ctx.log_msg("[✓] PHP module scan complete");
    Ok(())
}

// ── 1. PHP ini auditing ───────────────────────────────────────────────────────

/// Every PHP ini file: the flat ones plus every `*.ini` anywhere under each
/// `/etc/php*` directory (`/etc/php/<ver>/<sapi>/` on Debian, `/etc/php.d`
/// on RHEL, `/etc/php8.4` and later included) and [`PHP_EXTRA_INI_DIRS`].
///
/// Shared with `webserver_config`, so the persistence settings it judges
/// (`auto_prepend_file`, `allow_url_include`, ...) are read from the same
/// files whatever distro or build installed PHP.
pub(crate) fn collect_ini_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = PHP_INI_DIRECT
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect();
    let etc_php_dirs: Vec<PathBuf> = std::fs::read_dir("/etc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("php"))
        .map(|e| e.path())
        .filter(|p| p.is_dir() && !p.is_symlink())
        .collect();
    for base in etc_php_dirs
        .iter()
        .map(PathBuf::as_path)
        .chain(PHP_EXTRA_INI_DIRS.iter().map(Path::new))
    {
        paths.extend(
            walkdir(base)
                .into_iter()
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ini")),
        );
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Parse a single non-comment ini line into a `(key, value)` pair.
///
/// Returns `None` for blank lines, section headers (`[…]`), and comments.
pub fn parse_ini_setting(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
        return None;
    }
    if trimmed.starts_with('[') {
        return None;
    }
    let eq = trimmed.find('=')?;
    let key = trimmed[..eq].trim().to_ascii_lowercase();
    let val = trimmed[eq + 1..]
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_string();
    Some((key, val))
}

/// Determine whether a PHP extension path is in an expected system directory.
fn is_standard_ext_path(path: &str) -> bool {
    path.starts_with("/usr/lib/php")
        || path.starts_with("/usr/lib64/php")
        || path.starts_with("/usr/local/lib/php")
        || path.starts_with("/usr/lib/x86_64-linux-gnu/php")
        || path.starts_with("/usr/lib/aarch64-linux-gnu/php")
}

/// Report `extension=` lines that load a module from outside the standard
/// extension directories.
fn check_php_ini(ctx: &DefenderContext) {
    for path in collect_ini_paths() {
        let Some(contents) = crate::core::scan::read_text_lossy(&path) else {
            continue;
        };
        for line in contents.lines() {
            let Some((key, val)) = parse_ini_setting(line) else {
                continue;
            };
            if (key == "extension" || key == "zend_extension")
                && val.starts_with('/')
                && !is_standard_ext_path(&val)
            {
                ctx.emit(
                    Finding::new(
                        Severity::High,
                        "php_modules",
                        format!("PHP loads an extension from {val}"),
                        format!("file: {}\nline: {line}", path.display()),
                    )
                    .with_path(path.clone()),
                );
            }
        }
    }
}

// ── 2. Extension binary auditing ─────────────────────────────────────────────

/// Return the canonical base name of a PHP extension `.so` file.
///
/// Strips the `.so` suffix plus any version tags like `-20230831` or `.7.4`.
fn extension_base_name(filename: &str) -> String {
    let without_so = filename.strip_suffix(".so").unwrap_or(filename);
    // Strip trailing version suffix: -YYYYMMDD or .N.N
    let base = without_so
        .split('-')
        .next()
        .unwrap_or(without_so)
        .split('.')
        .next()
        .unwrap_or(without_so);
    base.to_ascii_lowercase()
}

/// Check whether a `.so` file name matches a known-safe PHP extension.
pub fn is_known_extension(filename: &str) -> bool {
    let base = extension_base_name(filename);
    KNOWN_SAFE_EXTENSIONS.contains(&base.as_str())
}

/// Flag extension `.so` files no package owns, or that changed since
/// install. A name allow-list cannot tell a trojaned `mysqli.so` from the
/// real one; the package database can.
fn check_extension_dirs(ctx: &DefenderContext) {
    use crate::core::pkg::{PkgManager, PkgVerifier, detect_package_manager, owning_package};
    let pm = detect_package_manager();
    let verifier = PkgVerifier::with_manager(pm);
    for dir in PHP_EXT_DIRS {
        for entry in walkdir(Path::new(dir)) {
            let Some(name) = entry
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| n.ends_with(".so"))
            else {
                continue;
            };
            let path_str = entry.display().to_string();
            let (severity, why) = if pm == PkgManager::Unknown {
                if is_known_extension(name) {
                    continue;
                }
                (
                    Severity::Medium,
                    "not a standard extension name (no package manager to check)",
                )
            } else if owning_package(&path_str, pm).is_none() {
                (Severity::High, "no package owns this extension")
            } else if !verifier.is_pristine(&entry) {
                (
                    Severity::Critical,
                    "package-owned but modified since install",
                )
            } else {
                continue;
            };
            ctx.emit(
                Finding::new(
                    severity,
                    "php_modules",
                    format!("PHP extension {name}: {why}"),
                    format!("file: {path_str}"),
                )
                .with_path(entry.clone()),
            );
        }
    }
}

/// Walk a directory recursively, yielding all regular file paths.
fn walkdir(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            out.extend(walkdir(&p));
        } else if p.is_file() {
            out.push(p);
        }
    }
    out
}

// ── 3. Webshell pattern scan ──────────────────────────────────────────────────

/// A webshell pattern: a substring to search for (case-insensitive) and its
/// associated severity.
struct WebshellPattern {
    /// Needle to search for in PHP file contents (lowercased for comparison).
    needle: &'static str,
    /// Severity to emit when the pattern matches.
    severity: Severity,
    /// Human-readable label for the finding summary.
    label: &'static str,
}

/// Known malicious PHP patterns, ordered from most to least severe.
const WEBSHELL_PATTERNS: &[WebshellPattern] = &[
    WebshellPattern {
        needle: "eval(base64_decode",
        severity: Severity::Critical,
        label: "eval(base64_decode …) — obfuscated code execution",
    },
    WebshellPattern {
        needle: "eval(gzinflate",
        severity: Severity::Critical,
        label: "eval(gzinflate …) — compressed code execution",
    },
    WebshellPattern {
        needle: "eval(str_rot13",
        severity: Severity::Critical,
        label: "eval(str_rot13 …) — obfuscated code execution",
    },
    WebshellPattern {
        needle: "eval(gzuncompress",
        severity: Severity::Critical,
        label: "eval(gzuncompress …) — compressed code execution",
    },
    WebshellPattern {
        needle: "assert($_",
        severity: Severity::Critical,
        label: "assert($_…) — assert-based webshell",
    },
    WebshellPattern {
        needle: "system($_",
        severity: Severity::High,
        label: "system($_…) — command execution via superglobal",
    },
    WebshellPattern {
        needle: "passthru($_",
        severity: Severity::High,
        label: "passthru($_…) — command execution via superglobal",
    },
    WebshellPattern {
        needle: "shell_exec($_",
        severity: Severity::High,
        label: "shell_exec($_…) — command execution via superglobal",
    },
    WebshellPattern {
        needle: "exec($_",
        severity: Severity::High,
        label: "exec($_…) — command execution via superglobal",
    },
    WebshellPattern {
        needle: "$_get['cmd']",
        severity: Severity::High,
        label: "$_GET['cmd'] parameter — classic webshell trigger",
    },
    WebshellPattern {
        needle: "$_post['cmd']",
        severity: Severity::High,
        label: "$_POST['cmd'] parameter — classic webshell trigger",
    },
    WebshellPattern {
        needle: "$_request['cmd']",
        severity: Severity::High,
        label: "$_REQUEST['cmd'] parameter — classic webshell trigger",
    },
    WebshellPattern {
        needle: "base64_decode($_",
        severity: Severity::Medium,
        label: "base64_decode($_…) — possibly obfuscated input",
    },
];

/// Check a PHP file's contents against all known webshell patterns.
///
/// Returns the most severe match found, or `None` if no pattern matched.
pub fn contains_webshell_pattern(contents: &str) -> Option<(Severity, &'static str)> {
    let lower = contents.to_ascii_lowercase();
    // preg_replace /e is tricky — check separately
    let has_preg_e = lower.contains("preg_replace") && {
        // look for /e flag in the pattern argument: very rough heuristic
        lower.contains("/e\"") || lower.contains("/e'") || lower.contains("/e,")
    };
    if has_preg_e {
        return Some((
            Severity::Critical,
            "preg_replace with /e modifier — code execution",
        ));
    }
    for pat in WEBSHELL_PATTERNS {
        if lower.contains(pat.needle) {
            return Some((pat.severity, pat.label));
        }
    }
    None
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ini_setting_basic() {
        assert_eq!(
            parse_ini_setting("allow_url_include = On"),
            Some(("allow_url_include".into(), "On".into()))
        );
    }

    #[test]
    fn parse_ini_setting_skips_comment() {
        assert_eq!(parse_ini_setting("; this is a comment"), None);
        assert_eq!(parse_ini_setting("# also a comment"), None);
    }

    #[test]
    fn parse_ini_setting_skips_blank() {
        assert_eq!(parse_ini_setting(""), None);
        assert_eq!(parse_ini_setting("   "), None);
    }

    #[test]
    fn parse_ini_setting_skips_section() {
        assert_eq!(parse_ini_setting("[PHP]"), None);
    }

    #[test]
    fn parse_ini_setting_strips_quotes() {
        let result = parse_ini_setting(r#"auto_prepend_file = "/tmp/evil.php""#);
        assert_eq!(
            result,
            Some(("auto_prepend_file".into(), "/tmp/evil.php".into()))
        );
    }

    #[test]
    fn parse_ini_setting_extension() {
        assert_eq!(
            parse_ini_setting("extension=/tmp/evil.so"),
            Some(("extension".into(), "/tmp/evil.so".into()))
        );
    }

    #[test]
    fn is_known_extension_safe_names() {
        assert!(is_known_extension("curl.so"));
        assert!(is_known_extension("mysqli.so"));
        assert!(is_known_extension("opcache.so"));
        assert!(is_known_extension("pdo_mysql.so"));
        assert!(is_known_extension("xdebug.so"));
    }

    #[test]
    fn is_known_extension_with_version_suffix() {
        assert!(is_known_extension("curl-20230831.so"));
        assert!(is_known_extension("mbstring-20210902.so"));
    }

    #[test]
    fn is_known_extension_unknown() {
        assert!(!is_known_extension("evilmod.so"));
        assert!(!is_known_extension("backdoor-20231001.so"));
        assert!(!is_known_extension("custom_logger.so"));
    }

    #[test]
    fn contains_webshell_eval_base64() {
        let code = r#"<?php eval(base64_decode($_POST['x'])); ?>"#;
        let result = contains_webshell_pattern(code);
        assert!(matches!(result, Some((Severity::Critical, _))));
    }

    #[test]
    fn contains_webshell_eval_gzinflate() {
        let code = "<?php eval(gzinflate(base64_decode($x))); ?>";
        let result = contains_webshell_pattern(code);
        assert!(matches!(result, Some((Severity::Critical, _))));
    }

    #[test]
    fn contains_webshell_assert() {
        let code = r#"<?php assert($_POST['cmd']); ?>"#;
        assert!(matches!(
            contains_webshell_pattern(code),
            Some((Severity::Critical, _))
        ));
    }

    #[test]
    fn contains_webshell_system() {
        let code = r#"<?php system($_GET['c']); ?>"#;
        assert!(matches!(
            contains_webshell_pattern(code),
            Some((Severity::High, _))
        ));
    }

    #[test]
    fn contains_webshell_cmd_param() {
        let code = r#"<?php system($_GET['cmd']); ?>"#;
        assert!(matches!(
            contains_webshell_pattern(code),
            Some((Severity::High, _))
        ));
    }

    #[test]
    fn contains_webshell_base64_decode_superglobal() {
        let code = r#"<?php echo base64_decode($_POST['x']); ?>"#;
        assert!(matches!(
            contains_webshell_pattern(code),
            Some((Severity::Medium, _))
        ));
    }

    #[test]
    fn contains_webshell_preg_replace_e() {
        let code = r#"<?php preg_replace("/.*/e", $_POST['cmd'], ""); ?>"#;
        assert!(matches!(
            contains_webshell_pattern(code),
            Some((Severity::Critical, _))
        ));
    }

    #[test]
    fn contains_webshell_clean_file() {
        let code = r#"<?php echo "Hello, world!"; ?>"#;
        assert!(contains_webshell_pattern(code).is_none());
    }

    #[test]
    fn contains_webshell_case_insensitive() {
        let code = r#"<?php EVAL(BASE64_DECODE($_POST['x'])); ?>"#;
        assert!(contains_webshell_pattern(code).is_some());
    }
}

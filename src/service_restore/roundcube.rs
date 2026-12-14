//! Reinstall Roundcube webmail and restart Apache.
//!
//! The mail box scores port 80.  A bare `apt install roundcube` puts the
//! application back; restoring the backed-up config brings the DB connection
//! and IMAP host settings back without manual re-integration.
//!
//! Package sets per distro family:
//!   - Debian/Ubuntu: `roundcube roundcube-core roundcube-mysql apache2`
//!   - RHEL/Fedora:   `roundcubemail httpd`
//!   - Arch:          `roundcubemail apache`
//!   - openSUSE:      `roundcubemail apache2`
//!   - Alpine:        `roundcubemail apache2`

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::{DefenderContext, DefenderError, Result, prompt_yes};

use super::distro::{Distro, enable_and_restart, restore_config_from_backup};
use super::webserver::{app_database_sql, run_mysql_root, validate_sql_identifier};

/// Return the Roundcube package set for `distro`.
fn roundcube_packages(distro: Distro) -> &'static [&'static str] {
    match distro {
        Distro::Debian => &[
            "roundcube",
            "roundcube-core",
            "roundcube-mysql",
            "mariadb-server",
            "apache2",
        ],
        Distro::Rhel => &["roundcubemail", "httpd"],
        Distro::Arch => &["roundcubemail", "apache"],
        Distro::Suse => &["roundcubemail", "apache2"],
        Distro::Alpine => &["roundcubemail", "apache2"],
    }
}

/// Return the Apache service unit name for `distro`.
fn apache_service(distro: Distro) -> &'static str {
    match distro {
        Distro::Rhel => "httpd",
        _ => "apache2",
    }
}

/// Reinstall Roundcube, wire up Apache, initialise the database, and start Apache.
///
/// When Apache serves a tarball install (Roundcube 1.6 under `/opt` on the
/// competition's mail box), that install is what gets restored, by
/// `run_tarball`; the package path only runs when the served install is
/// the package's own tree or none is found.
pub fn run(ctx: &DefenderContext) -> Result {
    if let Some(live) = find_live_install()
        && !live.is_package()
    {
        return run_tarball(ctx, &live);
    }
    let distro = Distro::detect()?;
    ctx.debug(&format!("detected distro: {}", distro.name()));

    let pkgs = roundcube_packages(distro);

    if ctx.interactive()
        && !prompt_yes(&format!(
            "[?] Reinstall Roundcube + Apache via {} and restart? (y/N)",
            distro.name()
        ))?
    {
        ctx.progress("[-] Skipping Roundcube restore");
        return Ok(());
    }

    ctx.progress(&format!(
        "[+] Installing {} ({})...",
        pkgs.join(" "),
        distro.name()
    ));
    // Reinstall, not install: install is a no-op for packages that are
    // already present, which leaves tampered roundcube files in place.
    // `dnf reinstall` refuses packages that are missing, so fall back.
    let mut output = distro
        .reinstall_cmd(pkgs)
        .output()
        .map_err(|e| DefenderError::Command(format!("package manager: {e}")))?;
    if !output.status.success() {
        output = distro
            .install_cmd(pkgs)
            .output()
            .map_err(|e| DefenderError::Command(format!("package manager: {e}")))?;
    }

    if !output.status.success() {
        return Err(DefenderError::Command(format!(
            "install failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    ctx.progress(&format!("[✓] Installed {}", pkgs.join(", ")));

    // Restore config — try both Debian (/etc/roundcube) and RHEL (/etc/roundcubemail).
    let restored = restore_config_from_backup("/etc/roundcube", ctx)?
        || restore_config_from_backup("/etc/roundcubemail", ctx)?;
    if !restored {
        ctx.progress("[!] No roundcube config backup found — using fresh defaults");
    }

    if matches!(distro, Distro::Debian) {
        // Find where the roundcube web files actually landed — Ubuntu and Debian
        // differ between /usr/share/roundcube and /var/lib/roundcube/public_html.
        let webroot = if std::path::Path::new("/var/lib/roundcube/public_html").exists() {
            "/var/lib/roundcube/public_html"
        } else {
            "/usr/share/roundcube"
        };
        ctx.progress(&format!(
            "[+] Writing Apache alias for roundcube at {webroot}..."
        ));
        let conf = format!(
            "Alias /roundcube {webroot}\n\
             <Directory {webroot}>\n\
             Options +FollowSymLinks\n\
             AllowOverride All\n\
             Require all granted\n\
             </Directory>\n"
        );
        let conf_path = "/etc/apache2/conf-available/roundcube-alias.conf";
        if let Err(e) = std::fs::write(conf_path, &conf) {
            ctx.progress(&format!("[!] Could not write Apache conf: {e}"));
        } else {
            let _ = Command::new("a2enconf").arg("roundcube-alias").output();
            let _ = Command::new("a2enmod").arg("rewrite").output();
            ctx.progress("[✓] Apache roundcube alias enabled");
        }
    }

    // Ensure MariaDB is running and the roundcube database + schema exist.
    // dpkg-reconfigure roundcube-core sets up the DB automatically, but only
    // if it can reach the server.  We start the service first, then run the
    // roundcube SQL init script manually as a reliable fallback.
    if matches!(distro, Distro::Debian) {
        enable_and_restart("mariadb", ctx).unwrap_or(());
        // Read credentials from the package-managed include file.
        let db_conf = "/etc/roundcube/debian-db.php";
        if std::path::Path::new(db_conf).exists() {
            ctx.progress("[+] Initialising roundcube database...");
            // Parse user/pass/name from the PHP include (simple grep approach).
            let text = std::fs::read_to_string(db_conf).unwrap_or_default();
            let grab = |key: &str| -> String {
                text.lines()
                    .find(|l| l.contains(&format!("${key}=")))
                    .and_then(|l| {
                        let s = l.find('\'')?;
                        let e = l.rfind('\'')?;
                        if s < e {
                            Some(l[s + 1..e].to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default()
            };
            let dbuser = grab("dbuser");
            let dbpass = grab("dbpass");
            let dbname = grab("dbname");
            // These values come from a file on a possibly compromised box:
            // validate the identifiers, escape the password, and never hand
            // them to a shell.
            let ids_ok = validate_sql_identifier(&dbname, "roundcube database name").is_ok()
                && validate_sql_identifier(&dbuser, "roundcube database user").is_ok();
            if !ids_ok {
                ctx.progress(&format!(
                    "[!] {db_conf} has an unusable dbname/dbuser; database NOT initialised"
                ));
            } else {
                match run_mysql_root(&app_database_sql(&dbname, &dbuser, &dbpass)) {
                    Ok(o) if o.status.success() => {}
                    Ok(o) => ctx.progress(&format!(
                        "[!] roundcube database setup failed: {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) => ctx.progress(&format!("[!] roundcube database setup failed: {e}")),
                }
                // Initialize schema (errors if tables exist, which is fine).
                let schema = "/usr/share/roundcube/SQL/mysql.initial.sql";
                if let Ok(schema_file) = std::fs::File::open(schema) {
                    let _ = Command::new("mysql")
                        .args(["-u", "root", "--", &dbname])
                        .stdin(schema_file)
                        .output();
                }
                ctx.progress(&format!("[✓] Database '{dbname}' ready"));
            }
        }
        // Ensure IMAP host is set so the login form is usable.
        let cfg = "/etc/roundcube/config.inc.php";
        if std::path::Path::new(cfg).exists() {
            let _ = Command::new("sed")
                .args([
                    "-i",
                    r"s/\$config\['default_host'\] = '';/\$config['default_host'] = 'localhost';/",
                    cfg,
                ])
                .output();
        }
    }

    enable_and_restart(apache_service(distro), ctx)?;

    ctx.log("[ok] roundcube installed and apache restarted")?;
    Ok(())
}

// ── Tarball installs (the live install, not the distro package) ─────────────

/// Complete tarballs we can reinstall, pinned: (version, URL, SHA-256 from
/// the GitHub release's published asset digest).
pub const PINNED_TARBALLS: &[(&str, &str, &str)] = &[(
    "1.6.19",
    "https://github.com/roundcube/roundcubemail/releases/download/1.6.19/roundcubemail-1.6.19-complete.tar.gz",
    "c47fd99cd7cbb7aee2557d8ca614a4c51e91f6fa3767ca4ce32c6126f9ebff5b",
)];

/// Where Apache's vhosts and confs live.
const APACHE_CONF_DIRS: &[&str] = &[
    "/etc/apache2/sites-enabled",
    "/etc/apache2/conf-enabled",
    "/etc/httpd/conf.d",
];

/// Install roots the distro packages use; those go through the package path.
const PACKAGE_ROOTS: &[&str] = &[
    "/usr/share/roundcube",
    "/var/lib/roundcube",
    "/usr/share/roundcubemail",
];

/// A Roundcube install Apache serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveInstall {
    /// The install root (holds `program/`, `config/`, `public_html/`).
    pub root: PathBuf,
    /// Whether it is a vhost's DocumentRoot (served at `/`) rather than an
    /// `Alias`.
    pub at_root: bool,
    /// The vhost's `ServerName`, if any.
    pub server_name: Option<String>,
    /// PHP version of the FPM socket the vhost hands `.php` to (`8.4`).
    pub php_fpm: Option<String>,
}

impl LiveInstall {
    /// Whether this is the distro package's tree.
    pub fn is_package(&self) -> bool {
        PACKAGE_ROOTS.iter().any(|p| self.root.starts_with(p))
    }
}

/// The Roundcube root for a served directory: the directory itself or its
/// parent (for the 1.5+ `public_html` layout), whichever holds
/// `program/include/iniset.php`.
fn roundcube_root(served: &Path, exists: &dyn Fn(&Path) -> bool) -> Option<PathBuf> {
    [Some(served), served.parent()]
        .into_iter()
        .flatten()
        .find(|d| exists(&d.join("program/include/iniset.php")))
        .map(Path::to_path_buf)
}

/// Roundcube installs named in Apache config `texts` (DocumentRoot or
/// Alias). `exists` is the filesystem probe, injectable for tests.
pub fn installs_in(texts: &[String], exists: &dyn Fn(&Path) -> bool) -> Vec<LiveInstall> {
    let mut out: Vec<LiveInstall> = Vec::new();
    for text in texts {
        let mut server_name = None;
        let mut php_fpm = None;
        let mut found: Vec<(PathBuf, bool)> = Vec::new();
        for line in text.lines() {
            let w: Vec<&str> = line.split_whitespace().collect();
            match w.as_slice() {
                [k, v, ..] if k.eq_ignore_ascii_case("ServerName") => {
                    server_name = Some(v.to_string());
                }
                [k, dir, ..] if k.eq_ignore_ascii_case("DocumentRoot") => {
                    found.push((PathBuf::from(dir.trim_matches('"')), true));
                }
                [k, _, dir, ..] if k.eq_ignore_ascii_case("Alias") => {
                    found.push((PathBuf::from(dir.trim_matches('"')), false));
                }
                _ => {}
            }
            // `.../run/php/php8.4-fpm.sock` -> `8.4`
            if let Some(end) = line.find("-fpm.sock")
                && let Some(start) = line[..end].rfind("php")
            {
                php_fpm = Some(line[start + 3..end].to_string());
            }
        }
        for (served, at_root) in found {
            if let Some(root) = roundcube_root(&served, exists)
                && !out.iter().any(|i| i.root == root)
            {
                out.push(LiveInstall {
                    root,
                    at_root,
                    server_name: server_name.clone(),
                    php_fpm: php_fpm.clone(),
                });
            }
        }
    }
    out
}

/// The Roundcube install Apache serves, preferring a non-package one.
pub fn find_live_install() -> Option<LiveInstall> {
    let texts: Vec<String> = APACHE_CONF_DIRS
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flat_map(|rd| rd.filter_map(|e| e.ok()))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .collect();
    let mut found = installs_in(&texts, &|p: &Path| p.exists());
    found.sort_by_key(|i| i.is_package());
    found.into_iter().next()
}

/// `RCMAIL_VERSION` from `program/include/iniset.php`.
pub fn parse_version(iniset: &str) -> Option<String> {
    let i = iniset.find("RCMAIL_VERSION")?;
    // Past the comma: the name's own closing quote comes first.
    let rest = &iniset[i + "RCMAIL_VERSION".len()..];
    let rest = &rest[rest.find(',')? + 1..];
    let start = rest.find(['\'', '"'])? + 1;
    let rest = &rest[start..];
    let end = rest.find(['\'', '"'])?;
    Some(rest[..end].to_string())
}

/// `$config['db_dsnw']` from config.inc.php.
pub fn parse_dsn(config: &str) -> Option<String> {
    let i = config.find("$config['db_dsnw']")?;
    let rest = &config[i..];
    let rest = &rest[rest.find('=')? + 1..];
    let start = rest.find(['\'', '"'])? + 1;
    let rest = &rest[start..];
    Some(rest[..rest.find(['\'', '"'])?].to_string())
}

/// Scheme, host and port of a Roundcube DSN
/// (`sqlsrv://user:pass@mssql,1433/roundcube`, `mysql://u:p@host/db`).
pub fn dsn_endpoint(dsn: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = dsn.split_once("://")?;
    let hostpart = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    let hostport = hostpart.split('/').next()?;
    let (host, port) = match hostport.split_once([',', ':']) {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (
            hostport,
            match scheme {
                "sqlsrv" => 1433,
                "pgsql" => 5432,
                _ => 3306,
            },
        ),
    };
    Some((scheme.to_string(), host.to_string(), port))
}

/// Plugin names listed in config.inc.php's `$config['plugins']`.
pub fn configured_plugins(config: &str) -> Vec<String> {
    let key = "$config['plugins']";
    let Some(i) = config.find(key) else {
        return Vec::new();
    };
    let rest = &config[i + key.len()..];
    let list = rest.find(';').map_or(rest, |end| &rest[..end]);
    list.split(['\'', '"'])
        .skip(1)
        .step_by(2)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether every entry of a `tar -tzf` listing sits under `top/` with no
/// `..` component, so extraction cannot write outside its directory.
pub fn tar_listing_is_contained(listing: &str, top: &str) -> bool {
    let prefix = format!("{top}/");
    let mut any = false;
    for entry in listing.lines().filter(|l| !l.is_empty()) {
        any = true;
        if !(entry == top || entry.starts_with(&prefix)) || entry.split('/').any(|c| c == "..") {
            return false;
        }
    }
    any
}

/// Run a command; error with its stderr if it fails.
fn run_checked(cmd: &mut Command, what: &str) -> Result<String> {
    let out = cmd
        .output()
        .map_err(|e| DefenderError::Command(format!("{what}: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(DefenderError::Command(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Reinstall the tarball install at `live` with the same version, keeping
/// its config (DSN, `des_key`) and logs.
fn run_tarball(ctx: &DefenderContext, live: &LiveInstall) -> Result {
    use std::os::unix::fs::MetadataExt;
    let root = &live.root;
    let version = std::fs::read_to_string(root.join("program/include/iniset.php"))
        .ok()
        .and_then(|t| parse_version(&t))
        .ok_or_else(|| {
            DefenderError::Command(format!(
                "cannot read the Roundcube version under {}",
                root.display()
            ))
        })?;
    ctx.progress(&format!(
        "[+] Apache serves Roundcube {version} from {} (tarball install)",
        root.display()
    ));
    let Some((_, url, sha)) = PINNED_TARBALLS.iter().find(|(v, _, _)| *v == version) else {
        return Err(DefenderError::Command(format!(
            "no pinned tarball for Roundcube {version}; reinstall it by hand (pinned: {})",
            PINNED_TARBALLS
                .iter()
                .map(|p| p.0)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };
    if ctx.interactive()
        && !prompt_yes(&format!(
            "[?] Reinstall Roundcube {version} over {} (config and logs kept)? (y/N)",
            root.display()
        ))?
    {
        ctx.progress("[-] Skipping Roundcube restore");
        return Ok(());
    }

    let meta = std::fs::metadata(root)?;
    let owner = format!("{}:{}", meta.uid(), meta.gid());

    ctx.progress(&format!("[+] Downloading {url}"));
    let bytes = crate::tools::downloader::fetch_pinned(&[url], sha, 300)?;
    ctx.progress("[✓] SHA-256 matches the pin");
    let downloads = Path::new(super::webserver::DOWNLOAD_DIR);
    std::fs::create_dir_all(downloads)?;
    let work = tempfile::Builder::new()
        .prefix("roundcube-")
        .tempdir_in(downloads)?;
    let tarball = work
        .path()
        .join(format!("roundcubemail-{version}-complete.tar.gz"));
    std::fs::write(&tarball, &bytes)?;
    let top = format!("roundcubemail-{version}");
    let listing = run_checked(Command::new("tar").arg("-tzf").arg(&tarball), "tar -tzf")?;
    if !tar_listing_is_contained(&listing, &top) {
        return Err(DefenderError::Command(format!(
            "the tarball has entries outside {top}/; refusing to extract"
        )));
    }
    run_checked(
        Command::new("tar")
            .arg("-xzf")
            .arg(&tarball)
            .arg("--no-same-owner")
            .arg("-C")
            .arg(work.path()),
        "tar -xzf",
    )?;
    let fresh = work.path().join(&top);

    // Swap trees: the old one stays beside it, as evidence and fallback.
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let old = PathBuf::from(format!("{}.pre-restore-{stamp}", root.display()));
    std::fs::rename(root, &old)?;
    if let Err(e) = run_checked(Command::new("cp").arg("-aT").arg(&fresh).arg(root), "cp") {
        let _ = std::fs::remove_dir_all(root);
        std::fs::rename(&old, root)?;
        return Err(e);
    }
    // Config: the operator's files back; the release's own files (defaults,
    // samples) stay as shipped.
    for entry in std::fs::read_dir(old.join("config"))?.filter_map(|e| e.ok()) {
        let dest = root.join("config").join(entry.file_name());
        if !dest.exists() || entry.file_name() == "config.inc.php" {
            run_checked(
                Command::new("cp").arg("-a").arg(entry.path()).arg(&dest),
                "cp config",
            )?;
        }
    }
    if old.join("logs").is_dir() {
        run_checked(
            Command::new("cp")
                .arg("-aT")
                .arg(old.join("logs"))
                .arg(root.join("logs")),
            "cp logs",
        )?;
    }
    run_checked(
        Command::new("chown").args(["-R", &owner]).arg(root),
        "chown",
    )?;
    ctx.progress(&format!(
        "[✓] Reinstalled {version}; the previous tree is at {}",
        old.display()
    ));

    let config = std::fs::read_to_string(root.join("config/config.inc.php")).unwrap_or_default();
    for plugin in configured_plugins(&config) {
        if !root.join("plugins").join(&plugin).is_dir() {
            ctx.progress(&format!(
                "[!] Plugin {plugin} is enabled but not in the release; copy it from {}",
                old.join("plugins").join(&plugin).display()
            ));
        }
    }

    let dsn = parse_dsn(&config);
    if let Some(php) = &live.php_fpm {
        let fpm = format!("php{php}-fpm");
        let active = Command::new("systemctl")
            .args(["is-active", "--quiet", &fpm])
            .status()
            .is_ok_and(|s| s.success());
        if !active {
            enable_and_restart(&fpm, ctx)?;
        }
        if dsn.as_deref().is_some_and(|d| d.starts_with("sqlsrv://")) {
            ensure_sqlsrv(ctx, php)?;
        }
    }
    enable_and_restart(apache_service(Distro::detect()?), ctx)?;
    verify_tarball(ctx, live, dsn.as_deref());
    Ok(())
}

/// Make sure PHP `php` loads `sqlsrv` and `pdo_sqlsrv`, installing them only
/// if they are missing; report the ODBC driver they need.
fn ensure_sqlsrv(ctx: &DefenderContext, php: &str) -> Result {
    let modules = |php: &str| {
        Command::new(format!("php{php}"))
            .arg("-m")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase())
            .unwrap_or_default()
    };
    let has_all = |m: &str| {
        m.lines().any(|l| l.trim() == "sqlsrv") && m.lines().any(|l| l.trim() == "pdo_sqlsrv")
    };
    if has_all(&modules(php)) {
        ctx.progress(&format!("[✓] PHP {php} loads sqlsrv and pdo_sqlsrv"));
    } else {
        ctx.progress(&format!(
            "[+] Installing php{php}-sqlsrv and php{php}-pdo-sqlsrv"
        ));
        let distro = Distro::detect()?;
        let pkgs = [format!("php{php}-sqlsrv"), format!("php{php}-pdo-sqlsrv")];
        let pkgs: Vec<&str> = pkgs.iter().map(String::as_str).collect();
        let installed = distro
            .install_cmd(&pkgs)
            .output()
            .is_ok_and(|o| o.status.success());
        if installed && has_all(&modules(php)) {
            enable_and_restart(&format!("php{php}-fpm"), ctx)?;
        } else {
            ctx.progress(&format!(
                "[X] PHP {php} cannot load sqlsrv: install it by hand (pecl install sqlsrv pdo_sqlsrv, \
                 then enable both for php{php}-fpm); Roundcube cannot reach its database until then"
            ));
        }
    }
    let drivers = Command::new("odbcinst")
        .args(["-q", "-d"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    if !drivers.contains("SQL Server") {
        ctx.progress("[X] No Microsoft ODBC driver for SQL Server (msodbcsql18) is registered");
    }
    Ok(())
}

/// Login page, database host reachable, and a real database connection
/// through Roundcube's own code (as the web server user, so no root-owned
/// log files are left behind).
fn verify_tarball(ctx: &DefenderContext, live: &LiveInstall, dsn: Option<&str>) {
    let mut curl = Command::new("curl");
    curl.args(["-sk", "--max-time", "10"]);
    if let Some(name) = &live.server_name {
        curl.args(["-H", &format!("Host: {name}")]);
    }
    let page = curl
        .arg("http://127.0.0.1/")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let login = page.contains("rcmloginuser") || page.contains("roundcube");
    ctx.progress(&format!(
        "{} login page on http://127.0.0.1/",
        if login { "[✓]" } else { "[X]" }
    ));

    let Some((_, host, port)) = dsn.and_then(dsn_endpoint) else {
        ctx.progress("[!] No db_dsnw in config.inc.php");
        return;
    };
    use std::net::ToSocketAddrs;
    let reach = (host.as_str(), port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .map(|a| {
            std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(3)).is_ok()
        });
    ctx.progress(&match reach {
        None => format!("[X] {host} does not resolve (Roundcube's DB host; check /etc/hosts)"),
        Some(true) => format!("[✓] {host}:{port} resolves and accepts connections"),
        Some(false) => format!("[X] {host}:{port} resolves but does not accept connections"),
    });

    let php = live
        .php_fpm
        .as_ref()
        .map(|v| format!("php{v}"))
        .unwrap_or_else(|| "php".into());
    let code = format!(
        "define('INSTALL_PATH', '{}/'); require INSTALL_PATH.'program/include/iniset.php'; \
         $db = rcube::get_instance()->get_dbh(); $db->db_connect('r'); \
         echo $db->is_error() ? 'ERR '.$db->is_error() : 'OK';",
        live.root.display()
    );
    let user = std::fs::metadata(&live.root)
        .ok()
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid()
        })
        .and_then(|uid| nix::unistd::User::from_uid(uid.into()).ok().flatten())
        .map(|u| u.name)
        .unwrap_or_else(|| "www-data".into());
    let out = Command::new("runuser")
        .args(["-u", &user, "--", &php, "-r", &code])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    ctx.progress(&if out == "OK" {
        "[✓] Roundcube connects to its database".to_string()
    } else {
        format!("[X] Roundcube cannot connect to its database: {out}")
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The webmail box's vhost (abridged), 2026-12-11.
    const CAPTURED_VHOST: &str = r#"<VirtualHost *:80>
    ServerName webmail.underpressure.local
    DocumentRoot /opt/roundcube/public_html
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:/run/php/php8.4-fpm.sock|fcgi://localhost"
    </FilesMatch>
</VirtualHost>
"#;

    /// The Debian package's Apache alias.
    const PACKAGE_ALIAS: &str = "Alias /roundcube /var/lib/roundcube/public_html\n";

    #[test]
    fn the_served_install_is_found_from_the_vhost() {
        let exists = |p: &Path| {
            p == Path::new("/opt/roundcube/program/include/iniset.php")
                || p == Path::new("/var/lib/roundcube/program/include/iniset.php")
        };
        let found = installs_in(
            &[PACKAGE_ALIAS.to_string(), CAPTURED_VHOST.to_string()],
            &exists,
        );
        assert_eq!(found.len(), 2);
        let live = found.iter().find(|i| !i.is_package()).unwrap();
        assert_eq!(live.root, PathBuf::from("/opt/roundcube"));
        assert!(live.at_root);
        assert_eq!(
            live.server_name.as_deref(),
            Some("webmail.underpressure.local")
        );
        assert_eq!(live.php_fpm.as_deref(), Some("8.4"));
        let pkg = found.iter().find(|i| i.is_package()).unwrap();
        assert!(!pkg.at_root, "the package is an alias");
        assert!(installs_in(&[CAPTURED_VHOST.to_string()], &|_: &Path| false).is_empty());
    }

    #[test]
    fn version_dsn_and_plugins_come_from_the_install() {
        assert_eq!(
            parse_version("<?php\ndefine('RCMAIL_VERSION', '1.6.19');\n").as_deref(),
            Some("1.6.19")
        );
        let config = "$config = [];\n$config['db_dsnw'] = 'sqlsrv://roundcube:p%40ss@mssql,1433/roundcube';\n\
                      $config['plugins'] = [\n    'archive',\n    'zipdownload',\n];\n$config['skin'] = 'elastic';\n";
        let dsn = parse_dsn(config).unwrap();
        assert_eq!(dsn, "sqlsrv://roundcube:p%40ss@mssql,1433/roundcube");
        assert_eq!(
            dsn_endpoint(&dsn),
            Some(("sqlsrv".into(), "mssql".into(), 1433))
        );
        assert_eq!(
            dsn_endpoint("mysql://rc:pw@localhost/roundcube"),
            Some(("mysql".into(), "localhost".into(), 3306))
        );
        assert_eq!(configured_plugins(config), vec!["archive", "zipdownload"]);
        assert_eq!(
            configured_plugins("$config['plugins'] = array('managesieve');"),
            vec!["managesieve"]
        );
    }

    #[test]
    fn a_tarball_must_stay_inside_its_top_directory() {
        let top = "roundcubemail-1.6.19";
        assert!(tar_listing_is_contained(
            "roundcubemail-1.6.19/\nroundcubemail-1.6.19/index.php\nroundcubemail-1.6.19/config/defaults.inc.php\n",
            top
        ));
        assert!(!tar_listing_is_contained(
            "roundcubemail-1.6.19/../../etc/cron.d/x\n",
            top
        ));
        assert!(!tar_listing_is_contained("/etc/passwd\n", top));
        assert!(!tar_listing_is_contained("roundcubemail-1.6.190/x\n", top));
        assert!(!tar_listing_is_contained("", top), "empty listing");
    }

    #[test]
    fn the_pinned_tarball_is_the_captured_version() {
        assert!(PINNED_TARBALLS.iter().any(|(v, url, sha)| *v == "1.6.19"
            && url.ends_with("roundcubemail-1.6.19-complete.tar.gz")
            && sha.len() == 64));
    }
}

//! nopCommerce on the Ecom box (`service-restore --nopcommerce`): check it,
//! repair what drifted, or reinstall it, including its link to MSSQL.
//!
//! The baseline is what Ecomm ran on 2026-12-11: nopCommerce 5.00.1, the
//! self-contained linux-x64 release, at `/var/www/nopCommerce` owned by
//! `nop:nop` (directories 0700, files 0600), run by `nopCommerce.service`
//! on 127.0.0.1:5000 behind nginx (TLS with `/etc/pki/nginx/nop.{crt,key}`),
//! SELinux enforcing with `httpd_can_network_connect` on, firewalld
//! allowing http and https, and the database on MSSQL through SQL
//! authentication, named in `App_Data/appsettings.json`.
//!
//! Repairs put back only what drifted, from the backup when it has the file
//! and from the captured file otherwise. A reinstall keeps `App_Data`
//! (connection string, `DataProtectionKeys`, `plugins.json`) and
//! `wwwroot/images`, and lays the pinned release under them.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::core::{DefenderContext, DefenderError, Result, prompt_yes};

use super::distro::{enable_and_restart, restore_config_from_backup};

/// Default install root.
pub const DEFAULT_PATH: &str = "/var/www/nopCommerce";
/// The systemd unit.
pub const UNIT: &str = "nopCommerce";
/// Its file.
pub const UNIT_PATH: &str = "/etc/systemd/system/nopCommerce.service";
/// The nginx site.
pub const NGINX_CONF: &str = "/etc/nginx/conf.d/nopcommerce.conf";
/// TLS certificate and key nginx serves.
pub const TLS_FILES: [&str; 2] = ["/etc/pki/nginx/nop.crt", "/etc/pki/nginx/nop.key"];
/// The version Ecom ran.
pub const DEFAULT_VERSION: &str = "5.00.1";

/// Pinned `NoSource_linux_x64` release zips: (version, URL, SHA-256 from the
/// GitHub release's published asset digest). Every 5.00.x ships the same
/// upgrade script, so any of them runs against the same database.
pub const PINNED_RELEASES: &[(&str, &str, &str)] = &[
    (
        "5.00.1",
        "https://github.com/nopSolutions/nopCommerce/releases/download/release-5.00.1/nopCommerce_5.00.1_NoSource_linux_x64.zip",
        "0d810fe641a1661409fe16550a47cac5003834fc1a9876b4c87346d93dd1e6e0",
    ),
    (
        "5.00.0",
        "https://github.com/nopSolutions/nopCommerce/releases/download/release-5.00.0/nopCommerce_5.00.0_NoSource_linux_x64.zip",
        "24fc239e4b2c4b0bf4baf1e6e11fedb1f6cf2e313e1434a96bcb5868e008d7e1",
    ),
    (
        "5.00.2",
        "https://github.com/nopSolutions/nopCommerce/releases/download/release-5.00.2/nopCommerce_5.00.2_NoSource_linux_x64.zip",
        "3e76c667970669749c0b5086f948479423271c1f354e0e21d0196476d67d31f5",
    ),
];

/// What [`run`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Report drift, change nothing.
    Check,
    /// Put back what drifted.
    Repair,
    /// Reinstall the release, then repair.
    Reinstall,
}

/// Options for [`run`].
#[derive(Debug, Clone)]
pub struct Options {
    /// What to do.
    pub mode: Mode,
    /// Install root.
    pub path: PathBuf,
    /// Release to reinstall.
    pub version: String,
    /// Another URL for the release zip (still checked against the pin).
    pub url: Option<String>,
    /// Prompt for new database connection values (interactive only).
    pub set_db: bool,
}

/// The parts of the connection string the checks need.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbLink {
    /// Server (host, optionally `,port`).
    pub server: String,
    /// Database.
    pub database: String,
    /// SQL login.
    pub user: String,
    /// Its password.
    pub password: String,
}

impl DbLink {
    /// Host and port of the server.
    pub fn endpoint(&self) -> (String, u16) {
        match self.server.split_once(',') {
            Some((h, p)) => (h.trim().to_string(), p.trim().parse().unwrap_or(1433)),
            None => (self.server.trim().to_string(), 1433),
        }
    }
}

/// The `ConnectionString` value in appsettings.json.
pub fn connection_string(appsettings: &str) -> Option<String> {
    let re = regex::Regex::new(r#""ConnectionString"\s*:\s*"((?:[^"\\]|\\.)*)""#).ok()?;
    re.captures(appsettings).map(|c| c[1].replace("\\\\", "\\"))
}

/// Parse a SQL Server connection string.
pub fn parse_connection_string(cs: &str) -> DbLink {
    let mut link = DbLink::default();
    for part in cs.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let v = v.trim().to_string();
        match k.trim().to_ascii_lowercase().as_str() {
            "data source" | "server" | "address" | "addr" => link.server = v,
            "initial catalog" | "database" => link.database = v,
            "user id" | "uid" | "user" => link.user = v,
            "password" | "pwd" => link.password = v,
            _ => {}
        }
    }
    link
}

/// The unit Ecom ran, for an install at `root`. `DOTNET_ROOT` stays as it
/// shipped even though the runtime is elsewhere: the restore puts back what
/// was there, it does not tidy it.
pub fn unit_template(root: &Path) -> String {
    format!(
        "[Unit]\nDescription=nopCommerce\nAfter=network-online.target\nWants=network-online.target\n\n\
         [Service]\nWorkingDirectory={r}\nExecStart=/usr/bin/dotnet {r}/Nop.Web.dll\nRestart=always\n\
         RestartSec=10\nKillSignal=SIGINT\nSyslogIdentifier=nopCommerce\nUser=nop\n\
         Environment=ASPNETCORE_ENVIRONMENT=Production\nEnvironment=ASPNETCORE_URLS=http://127.0.0.1:5000\n\
         Environment=DOTNET_PRINT_TELEMETRY_MESSAGE=false\nEnvironment=DOTNET_CLI_HOME=/tmp\n\
         Environment=DOTNET_ROOT=/usr/share/dotnet\nNoNewPrivileges=true\nPrivateTmp=true\n\n\
         [Install]\nWantedBy=multi-user.target\n",
        r = root.display()
    )
}

/// The nginx site Ecom ran.
pub const NGINX_TEMPLATE: &str = "\
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_certificate     /etc/pki/nginx/nop.crt;
    ssl_certificate_key /etc/pki/nginx/nop.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    client_max_body_size 50m;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;
    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection keep-alive;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
        proxy_read_timeout 120s;
    }
}
";

/// How a unit file differs from what runs the install at `root`.
pub fn unit_drift(text: Option<&str>, root: &Path) -> Vec<String> {
    let Some(text) = text else {
        return vec![format!("{UNIT_PATH} is missing")];
    };
    let r = root.display();
    let want = [
        format!("WorkingDirectory={r}"),
        format!("ExecStart=/usr/bin/dotnet {r}/Nop.Web.dll"),
        "User=nop".to_string(),
        "Environment=ASPNETCORE_URLS=http://127.0.0.1:5000".to_string(),
    ];
    want.into_iter()
        .filter(|w| !text.lines().any(|l| l.trim() == w))
        .map(|w| format!("unit lacks {w}"))
        .collect()
}

/// How the nginx site differs: it must proxy to Kestrel and serve the cert.
pub fn nginx_drift(text: Option<&str>) -> Vec<String> {
    let Some(text) = text else {
        return vec![format!("{NGINX_CONF} is missing")];
    };
    [
        "proxy_pass http://127.0.0.1:5000;",
        "ssl_certificate     /etc/pki/nginx/nop.crt;",
        "ssl_certificate_key /etc/pki/nginx/nop.key;",
        "listen 443 ssl default_server;",
    ]
    .iter()
    .filter(|w| {
        let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        !text.lines().any(|l| norm(l) == norm(w))
    })
    .map(|w| {
        format!(
            "nginx site lacks `{}`",
            w.split_whitespace().collect::<Vec<_>>().join(" ")
        )
    })
    .collect()
}

/// `SystemName`s in plugins.json's `InstalledPlugins`.
pub fn installed_plugins(plugins_json: &str) -> Vec<String> {
    let re = regex::Regex::new(r#""SystemName"\s*:\s*"([^"]+)""#).expect("static regex");
    re.captures_iter(plugins_json)
        .map(|c| c[1].to_string())
        .collect()
}

/// One way the box differs from the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    /// The unit file.
    Unit,
    /// The unit is not running.
    Stopped,
    /// The nginx site.
    Nginx,
    /// TLS files.
    Tls,
    /// The SELinux boolean.
    Selinux,
    /// firewalld services.
    Firewall,
    /// Owner or modes of the install.
    Ownership,
    /// MSSQL missing from the nftbuild dependency list.
    Dependency,
    /// Reported only: the store, the DB, nginx -t.
    Report,
}

/// stdout of a command (empty on failure) and whether it succeeded.
fn cmd(args: &[&str]) -> (bool, String) {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|o| {
            (
                o.status.success(),
                String::from_utf8_lossy(&o.stdout).into_owned(),
            )
        })
        .unwrap_or((false, String::new()))
}

/// `sqlcmd`, from PATH or mssql-tools18.
fn sqlcmd() -> Option<String> {
    [
        "/opt/mssql-tools18/bin/sqlcmd",
        "/opt/mssql-tools/bin/sqlcmd",
    ]
    .iter()
    .find(|p| Path::new(p).exists())
    .map(|p| p.to_string())
    .or_else(|| {
        cmd(&["sh", "-c", "command -v sqlcmd"])
            .0
            .then(|| "sqlcmd".into())
    })
}

/// Log in to the database the way the store does, password in the
/// environment (`SQLCMDPASSWORD`), never on the command line.
fn db_login(link: &DbLink) -> (bool, String) {
    let Some(bin) = sqlcmd() else {
        return (false, "sqlcmd not installed (mssql-tools18)".into());
    };
    let out = Command::new(bin)
        .args([
            "-C",
            "-b",
            "-l",
            "5",
            "-S",
            &link.server,
            "-U",
            &link.user,
            "-d",
            &link.database,
        ])
        .args(["-Q", "SELECT 1"])
        .env("SQLCMDPASSWORD", &link.password)
        .output();
    match out {
        Ok(o) if o.status.success() => (
            true,
            format!("logged in to {} as {}", link.database, link.user),
        ),
        Ok(o) => (
            false,
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&o.stderr).lines())
                .find(|l| !l.trim().is_empty())
                .unwrap_or("login failed")
                .trim()
                .to_string(),
        ),
        Err(e) => (false, e.to_string()),
    }
}

/// Check everything; report each finding and return what a repair can fix.
fn check(ctx: &DefenderContext, root: &Path) -> Vec<Item> {
    let mut found = Vec::new();
    let mut flag = |item: Item, ok: bool, msg: String| {
        ctx.progress(&format!("{} {msg}", if ok { "[✓]" } else { "[X]" }));
        if !ok {
            found.push(item);
        }
    };

    let unit = std::fs::read_to_string(UNIT_PATH).ok();
    let drift = unit_drift(unit.as_deref(), root);
    flag(
        Item::Unit,
        drift.is_empty(),
        if drift.is_empty() {
            "unit file".into()
        } else {
            drift.join("; ")
        },
    );
    let active = cmd(&["systemctl", "is-active", "--quiet", UNIT]).0;
    flag(
        Item::Stopped,
        active,
        format!(
            "{UNIT} {}",
            if active {
                "is running"
            } else {
                "is not running"
            }
        ),
    );

    let (code_ok, code) = cmd(&[
        "curl",
        "-sk",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--max-time",
        "15",
        "https://127.0.0.1/",
    ]);
    let store_ok = code_ok && code.trim() == "200";
    flag(
        Item::Report,
        store_ok,
        format!("store on https://127.0.0.1/ answers {}", code.trim()),
    );

    let nginx = std::fs::read_to_string(NGINX_CONF).ok();
    let drift = nginx_drift(nginx.as_deref());
    flag(
        Item::Nginx,
        drift.is_empty(),
        if drift.is_empty() {
            "nginx site".into()
        } else {
            drift.join("; ")
        },
    );
    let syntax = Command::new("nginx")
        .arg("-t")
        .output()
        .is_ok_and(|o| o.status.success());
    flag(Item::Report, syntax, "nginx -t".into());
    let tls = TLS_FILES.iter().all(|p| Path::new(p).exists());
    flag(
        Item::Tls,
        tls,
        format!("TLS files {}", TLS_FILES.join(", ")),
    );

    if cmd(&["getenforce"]).1.trim() == "Enforcing" {
        let on = cmd(&["getsebool", "httpd_can_network_connect"])
            .1
            .contains("--> on");
        flag(
            Item::Selinux,
            on,
            "SELinux httpd_can_network_connect (nginx to Kestrel)".into(),
        );
    }
    if cmd(&["systemctl", "is-active", "--quiet", "firewalld"]).0 {
        let services = cmd(&["firewall-cmd", "--list-services"]).1;
        let ok = ["http", "https"]
            .iter()
            .all(|s| services.split_whitespace().any(|x| x == *s));
        flag(Item::Firewall, ok, "firewalld allows http and https".into());
    }

    match std::fs::metadata(root) {
        Ok(meta) => {
            let owner_ok = nix::unistd::User::from_uid(meta.uid().into())
                .ok()
                .flatten()
                .is_some_and(|u| u.name == "nop");
            let mode_ok = meta.permissions().mode() & 0o777 == 0o700;
            flag(
                Item::Ownership,
                owner_ok && mode_ok,
                format!("{} owned by nop, mode 0700", root.display()),
            );
        }
        Err(e) => flag(
            Item::Report,
            false,
            format!("{}: {e} (reinstall needed)", root.display()),
        ),
    }

    let link = std::fs::read_to_string(root.join("App_Data/appsettings.json"))
        .ok()
        .and_then(|t| connection_string(&t))
        .map(|cs| parse_connection_string(&cs));
    match link {
        Some(link) => {
            let (host, port) = link.endpoint();
            let tcp = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
                .ok()
                .and_then(|mut a| a.next())
                .is_some_and(|a| {
                    std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(3))
                        .is_ok()
                });
            flag(
                Item::Report,
                tcp,
                format!("MSSQL {host}:{port} accepts connections"),
            );
            let (ok, msg) = db_login(&link);
            flag(Item::Report, ok, format!("database login: {msg}"));
            let deps = std::fs::read_to_string(crate::tools::nftbuild::DEPENDENCIES_FILE)
                .unwrap_or_default();
            let listed = crate::tools::nftbuild::parse_dependencies_file(&deps)
                .iter()
                .any(|d| d.addr.to_string() == host && d.port == port);
            flag(
                Item::Dependency,
                listed || host.parse::<std::net::IpAddr>().is_err(),
                format!(
                    "{host}:{port} in {}",
                    crate::tools::nftbuild::DEPENDENCIES_FILE
                ),
            );
        }
        None => flag(
            Item::Report,
            false,
            "no ConnectionString in App_Data/appsettings.json".into(),
        ),
    }
    found
}

/// Run the check, repair or reinstall.
pub fn run(ctx: &DefenderContext, opts: &Options) -> Result<()> {
    let root = opts.path.as_path();
    if opts.mode == Mode::Reinstall {
        reinstall(ctx, opts)?;
    }
    if opts.set_db {
        set_db(ctx, root)?;
    }
    ctx.progress(&format!("[+] Checking nopCommerce at {}", root.display()));
    let found = check(ctx, root);
    if opts.mode == Mode::Check {
        return Ok(());
    }
    let fixable: Vec<Item> = found.into_iter().filter(|i| *i != Item::Report).collect();
    if fixable.is_empty() {
        ctx.progress("[✓] Nothing to repair");
        return Ok(());
    }
    repair(ctx, root, &fixable)?;
    ctx.progress("[+] Re-checking");
    check(ctx, root);
    Ok(())
}

/// Write `contents` to `path`, keeping a quarantine copy of the old file.
fn put_file(ctx: &DefenderContext, path: &str, contents: &str) -> Result<()> {
    let p = Path::new(path);
    if p.exists() {
        let saved = crate::core::context::quarantine_copy(p)?;
        ctx.progress(&format!("    previous {path} saved to {}", saved.display()));
        crate::core::context::write_replacing(p, contents)?;
    } else {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(p, contents)?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Run a command; error with its stderr if it fails.
fn run_ok(args: &[&str]) -> Result<()> {
    let out = Command::new(args[0])
        .args(&args[1..])
        .output()
        .map_err(|e| DefenderError::Command(format!("{}: {e}", args[0])))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(DefenderError::Command(format!(
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Put back each drifted item.
fn repair(ctx: &DefenderContext, root: &Path, items: &[Item]) -> Result<()> {
    let has = |i: Item| items.contains(&i);
    let mut restart_unit = has(Item::Stopped);
    let mut restart_nginx = false;
    if has(Item::Unit) {
        if !restore_config_from_backup(UNIT_PATH, ctx)? {
            put_file(ctx, UNIT_PATH, &unit_template(root))?;
            ctx.progress("[+] Wrote the captured unit file");
        }
        run_ok(&["systemctl", "daemon-reload"])?;
        restart_unit = true;
    }
    if has(Item::Ownership) {
        ctx.progress("[+] Owner nop:nop, directories 0700, files 0600 (as shipped)");
        let r = root.to_string_lossy();
        run_ok(&["chown", "-R", "nop:nop", &r])?;
        run_ok(&[
            "find", &r, "-type", "d", "-exec", "chmod", "0700", "{}", "+",
        ])?;
        run_ok(&[
            "find", &r, "-type", "f", "-exec", "chmod", "0600", "{}", "+",
        ])?;
        restart_unit = true;
    }
    if has(Item::Tls) && !restore_config_from_backup("/etc/pki/nginx", ctx)? {
        ctx.progress("[!] No backup of /etc/pki/nginx: making a new self-signed pair");
        std::fs::create_dir_all("/etc/pki/nginx")?;
        run_ok(&[
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-days",
            "825",
            "-subj",
            "/CN=nopcommerce",
            "-keyout",
            TLS_FILES[1],
            "-out",
            TLS_FILES[0],
        ])?;
        std::fs::set_permissions(TLS_FILES[1], std::fs::Permissions::from_mode(0o600))?;
        restart_nginx = true;
    } else if has(Item::Tls) {
        restart_nginx = true;
    }
    if has(Item::Nginx) {
        if !restore_config_from_backup(NGINX_CONF, ctx)? {
            put_file(ctx, NGINX_CONF, NGINX_TEMPLATE)?;
            ctx.progress("[+] Wrote the captured nginx site");
        }
        restart_nginx = true;
    }
    if has(Item::Selinux) {
        run_ok(&["setsebool", "-P", "httpd_can_network_connect", "on"])?;
        ctx.progress("[+] httpd_can_network_connect on");
    }
    if has(Item::Firewall) {
        for s in ["http", "https"] {
            run_ok(&["firewall-cmd", "--permanent", &format!("--add-service={s}")])?;
        }
        run_ok(&["firewall-cmd", "--reload"])?;
        ctx.progress("[+] firewalld allows http and https again");
    }
    if has(Item::Dependency)
        && let Some(link) = std::fs::read_to_string(root.join("App_Data/appsettings.json"))
            .ok()
            .and_then(|t| connection_string(&t))
            .map(|cs| parse_connection_string(&cs))
    {
        let (host, port) = link.endpoint();
        use std::io::Write;
        let path = crate::tools::nftbuild::DEPENDENCIES_FILE;
        if let Some(dir) = Path::new(path).parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(f, "{host}:{port} # nopCommerce database")?;
        ctx.progress(&format!(
            "[+] Listed {host}:{port} in {path} so nftbuild keeps it open"
        ));
    }
    if restart_nginx {
        run_ok(&["nginx", "-t"])?;
        enable_and_restart("nginx", ctx)?;
    }
    if restart_unit {
        enable_and_restart(UNIT, ctx)?;
    }
    Ok(())
}

/// Reinstall the pinned release under the existing `App_Data` and images.
fn reinstall(ctx: &DefenderContext, opts: &Options) -> Result<()> {
    let root = opts.path.as_path();
    let Some((version, pinned_url, sha)) =
        PINNED_RELEASES.iter().find(|(v, _, _)| *v == opts.version)
    else {
        return Err(DefenderError::Command(format!(
            "no pinned release {}; pinned: {}",
            opts.version,
            PINNED_RELEASES
                .iter()
                .map(|p| p.0)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };
    if ctx.interactive()
        && !prompt_yes(&format!(
            "[?] Reinstall nopCommerce {version} at {} (App_Data and wwwroot/images kept)? (y/N)",
            root.display()
        ))?
    {
        return Err(DefenderError::Command("reinstall cancelled".into()));
    }
    let url = opts.url.as_deref().unwrap_or(pinned_url);
    ctx.progress(&format!("[+] Downloading {url} (about 150 MB)"));
    let bytes = crate::tools::downloader::fetch_pinned(&[url], sha, 1800)?;
    ctx.progress("[✓] SHA-256 matches the pin");
    let downloads = Path::new(super::webserver::DOWNLOAD_DIR);
    std::fs::create_dir_all(downloads)?;
    let work = tempfile::Builder::new()
        .prefix("nopcommerce-")
        .tempdir_in(downloads)?;
    let zip = work
        .path()
        .join(format!("nopCommerce_{version}_NoSource_linux_x64.zip"));
    std::fs::write(&zip, &bytes)?;
    drop(bytes);

    let _ = Command::new("systemctl").args(["stop", UNIT]).output();
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let old = PathBuf::from(format!("{}.pre-restore-{stamp}", root.display()));
    let had_install = root.exists();
    if had_install {
        std::fs::rename(root, &old)?;
    }
    std::fs::create_dir_all(root)?;
    if let Err(e) = super::webserver::extract_zip(&zip, root, &[], ctx) {
        let _ = std::fs::remove_dir_all(root);
        if had_install {
            std::fs::rename(&old, root)?;
        }
        return Err(e);
    }
    if had_install {
        for keep in ["App_Data", "wwwroot/images"] {
            if old.join(keep).exists() {
                run_ok(&[
                    "cp",
                    "-aT",
                    &old.join(keep).to_string_lossy(),
                    &root.join(keep).to_string_lossy(),
                ])?;
                ctx.progress(&format!("[+] Kept {keep}"));
            }
        }
        ctx.progress(&format!(
            "[✓] Reinstalled {version}; the previous tree is at {}",
            old.display()
        ));
    } else {
        ctx.progress(&format!(
            "[!] Installed {version} with no previous App_Data: set the database with --nopcommerce-set-db"
        ));
    }
    let plugins = std::fs::read_to_string(root.join("App_Data/plugins.json")).unwrap_or_default();
    for name in installed_plugins(&plugins) {
        let shipped = std::fs::read_dir(root.join("Plugins"))
            .map(|rd| {
                rd.filter_map(|e| e.ok()).any(|e| {
                    std::fs::read_to_string(e.path().join("plugin.json"))
                        .is_ok_and(|t| installed_plugins(&t).contains(&name))
                })
            })
            .unwrap_or(false);
        if !shipped {
            ctx.progress(&format!(
                "[!] Plugin {name} is installed but not in the release; copy it from {}",
                old.join("Plugins").display()
            ));
        }
    }
    let r = root.to_string_lossy();
    run_ok(&["chown", "-R", "nop:nop", &r])?;
    run_ok(&[
        "find", &r, "-type", "d", "-exec", "chmod", "0700", "{}", "+",
    ])?;
    run_ok(&[
        "find", &r, "-type", "f", "-exec", "chmod", "0600", "{}", "+",
    ])?;
    enable_and_restart(UNIT, ctx)?;
    Ok(())
}

/// Replace the connection string with values the operator types in. Only
/// on request, only interactively, and with no defaults for credentials.
fn set_db(ctx: &DefenderContext, root: &Path) -> Result<()> {
    if !ctx.interactive() {
        return Err(DefenderError::Command(
            "--nopcommerce-set-db needs a terminal".into(),
        ));
    }
    let path = root.join("App_Data/appsettings.json");
    let text = std::fs::read_to_string(&path)?;
    let old = connection_string(&text)
        .ok_or_else(|| DefenderError::Command("no ConnectionString in appsettings.json".into()))?;
    let current = parse_connection_string(&old);
    let server = crate::core::prompt_string_default("Database server", &current.server)?;
    let database = crate::core::prompt_string_default("Database", &current.database)?;
    let user = crate::core::prompt_string("SQL login")?;
    let password = crate::core::utils::prompt_password("SQL password")?;
    let link = DbLink {
        server,
        database,
        user,
        password,
    };
    let (ok, msg) = db_login(&link);
    if !ok {
        return Err(DefenderError::Command(format!(
            "those values do not log in ({msg}); nothing changed"
        )));
    }
    let cs = format!(
        "Data Source={};Initial Catalog={};Integrated Security=False;Persist Security Info=False;User ID={};Password={};Trust Server Certificate=True",
        link.server, link.database, link.user, link.password
    );
    let escaped = cs.replace('\\', "\\\\").replace('"', "\\\"");
    let updated = text.replacen(
        &format!("\"{}\"", old.replace('\\', "\\\\")),
        &format!("\"{escaped}\""),
        1,
    );
    crate::core::context::quarantine_copy(&path)?;
    crate::core::context::write_replacing(&path, updated)?;
    ctx.progress("[✓] Connection string updated (old file quarantined); restarting");
    enable_and_restart(UNIT, ctx)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// appsettings.json as captured on Ecomm (password replaced).
    const CAPTURED_APPSETTINGS: &str = r#"{
  "HostingConfig": { "UseProxy": true },
  "ConnectionStrings": {
    "ConnectionString": "Data Source=172.20.240.120;Initial Catalog=ShellSurgeDB;Integrated Security=False;Persist Security Info=False;User ID=nopuser;Password=p;w\"d;Trust Server Certificate=True",
    "DataProvider": "sqlserver"
  }
}"#;

    #[test]
    fn the_database_link_comes_from_appsettings() {
        let cs = connection_string(CAPTURED_APPSETTINGS).unwrap();
        let link = parse_connection_string(&cs);
        assert_eq!(link.server, "172.20.240.120");
        assert_eq!(link.database, "ShellSurgeDB");
        assert_eq!(link.user, "nopuser");
        assert_eq!(link.endpoint(), ("172.20.240.120".to_string(), 1433));
        assert_eq!(
            parse_connection_string("Server=mssql,14330;Database=d;UID=u;PWD=x").endpoint(),
            ("mssql".to_string(), 14330)
        );
        assert!(connection_string("{}").is_none());
    }

    #[test]
    fn the_captured_unit_and_site_are_the_baseline() {
        let root = Path::new(DEFAULT_PATH);
        assert!(unit_drift(Some(&unit_template(root)), root).is_empty());
        assert!(nginx_drift(Some(NGINX_TEMPLATE)).is_empty());
        let moved = unit_template(root).replace("User=nop", "User=root");
        assert_eq!(unit_drift(Some(&moved), root), vec!["unit lacks User=nop"]);
        let elsewhere = NGINX_TEMPLATE.replace("127.0.0.1:5000", "10.6.6.6:80");
        assert_eq!(nginx_drift(Some(&elsewhere)).len(), 1);
        assert_eq!(unit_drift(None, root).len(), 1);
    }

    #[test]
    fn plugin_names_are_read_from_both_json_shapes() {
        let plugins = r#"{ "InstalledPlugins": [ { "SystemName": "Payments.PayPalCommerce", "Version": "5.00.7" }, { "SystemName": "Misc.Forums", "Version": "5.00.9" } ] }"#;
        assert_eq!(
            installed_plugins(plugins),
            vec!["Payments.PayPalCommerce", "Misc.Forums"]
        );
        let manifest = "\u{feff}{\n  \"SystemName\": \"Payments.CheckMoneyOrder\",\n  \"Version\": \"5.00.3\"\n}";
        assert_eq!(
            installed_plugins(manifest),
            vec!["Payments.CheckMoneyOrder"]
        );
    }

    #[test]
    fn the_default_release_is_pinned() {
        assert!(
            PINNED_RELEASES
                .iter()
                .any(|(v, url, sha)| *v == DEFAULT_VERSION
                    && url.contains(&format!("release-{v}/"))
                    && url.ends_with("_NoSource_linux_x64.zip")
                    && sha.len() == 64)
        );
    }
}

//! Mail box AD integration (`service-restore --sssd-mail`): check it
//! against the known-good setup, repair what drifted, rejoin only if the
//! machine account is broken.
//!
//! The baseline is what the webmail box ran on 2026-12-11: joined with
//! adcli and realmd, SSSD as the client (`id_provider = ad`, short names,
//! GPO access control off, cached credentials), `pam_sss` after `pam_unix`
//! with mkhomedir, `sss` in nsswitch, Dovecot authenticating through PAM
//! with `vmail` owning the mail, and Postfix asking Dovecot for SASL. The
//! realm and domain controller are discovered on the box, never stored.
//!
//! Repairs converge on that baseline and nothing more: a drifted file comes
//! back from the backup when there is one, else from the baseline template.
//! The keytab is never restored from a backup (a rejoin since then would
//! make it stale); a broken join is fixed by rejoining.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

use crate::core::topology::{Role, Topology};
use crate::core::{DefenderContext, DefenderError, Result};

/// Packages the baseline uses.
pub const PACKAGES: &[&str] = &[
    "realmd",
    "sssd",
    "sssd-tools",
    "libnss-sss",
    "libpam-sss",
    "adcli",
    "krb5-user",
    "samba-common-bin",
];
/// Environment variable carrying the AD admin password for a rejoin.
pub const ADMIN_PASSWORD_ENV: &str = "LINUX_DEFENDER_AD_PASSWORD";
/// Environment variable carrying the test user's password for the IMAP check.
pub const TEST_PASSWORD_ENV: &str = "LINUX_DEFENDER_TEST_PASSWORD";

/// Most clock skew Kerberos tolerates by default, in seconds.
pub const MAX_SKEW_SECS: f64 = 300.0;

/// SSSD configuration.
const SSSD_CONF: &str = "/etc/sssd/sssd.conf";
/// Kerberos client configuration.
const KRB5_CONF: &str = "/etc/krb5.conf";
/// Name service switch configuration.
const NSSWITCH: &str = "/etc/nsswitch.conf";

/// Options for [`run`].
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Report drift and change nothing.
    pub check_only: bool,
    /// AD account allowed to join machines, for a rejoin.
    pub admin: Option<String>,
    /// An AD user to verify lookups and IMAP login with.
    pub test_user: Option<String>,
}

/// The AD domain as found on the box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain {
    /// DNS name, lower case (`underpressure.local`).
    pub name: String,
    /// Kerberos realm, upper case (`UNDERPRESSURE.LOCAL`).
    pub realm: String,
    /// The KDC to name in krb5.conf.
    pub dc: String,
}

impl Domain {
    /// A domain named `name` served by `dc`.
    pub fn new(name: &str, dc: &str) -> Self {
        Self {
            name: name.to_lowercase(),
            realm: name.to_uppercase(),
            dc: dc.to_string(),
        }
    }
}

/// A part of the integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    /// Baseline packages installed.
    Packages,
    /// Machine account joined and valid.
    Join,
    /// `/etc/sssd/sssd.conf`.
    Sssd,
    /// `/etc/krb5.conf`.
    Krb5,
    /// `/etc/nsswitch.conf`.
    Nsswitch,
    /// PAM `common-*`.
    Pam,
    /// Dovecot auth.
    Dovecot,
    /// Postfix SASL.
    Postfix,
    /// Clock offset to the DC.
    Clock,
}

/// One way the box differs from the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    /// Which part.
    pub piece: Piece,
    /// What is wrong.
    pub what: String,
}

/// `[section] key = value` lookup over INI-style text (keys lower-cased).
fn ini_get<'a>(text: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut current = "";
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            current = name.trim();
            continue;
        }
        if current.eq_ignore_ascii_case(section)
            && let Some((k, v)) = l.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return Some(v.trim());
        }
    }
    None
}

/// How `sssd.conf` differs from the baseline for `d`.
pub fn sssd_drift(text: Option<&str>, d: &Domain) -> Vec<String> {
    let Some(text) = text else {
        return vec![format!("{SSSD_CONF} is missing")];
    };
    let mut out = Vec::new();
    let services = ini_get(text, "sssd", "services").unwrap_or("");
    for s in ["nss", "pam"] {
        if !services.split(',').any(|x| x.trim() == s) {
            out.push(format!("[sssd] services lacks {s}"));
        }
    }
    if !ini_get(text, "sssd", "domains")
        .unwrap_or("")
        .split(',')
        .any(|x| x.trim().eq_ignore_ascii_case(&d.realm))
    {
        out.push(format!("[sssd] domains does not list {}", d.realm));
    }
    let section = format!("domain/{}", d.realm);
    let want: [(&str, &str); 10] = [
        ("id_provider", "ad"),
        ("access_provider", "ad"),
        ("use_fully_qualified_names", "false"),
        ("ad_gpo_access_control", "disabled"),
        ("cache_credentials", "true"),
        ("krb5_store_password_if_offline", "true"),
        ("fallback_homedir", "/home/%u"),
        ("dyndns_update", "false"),
        ("ad_domain", &d.name),
        ("krb5_realm", &d.realm),
    ];
    for (key, value) in want {
        match ini_get(text, &section, key) {
            Some(v) if v.eq_ignore_ascii_case(value) => {}
            Some(v) => out.push(format!("[{section}] {key} = {v}, want {value}")),
            None => out.push(format!("[{section}] {key} missing, want {value}")),
        }
    }
    out
}

/// The baseline `sssd.conf` for `d`.
pub fn render_sssd(d: &Domain) -> String {
    format!(
        "[sssd]\n\
         domains = {realm}\n\
         config_file_version = 2\n\
         services = nss, pam\n\
         \n\
         [domain/{realm}]\n\
         default_shell = /bin/bash\n\
         krb5_store_password_if_offline = True\n\
         cache_credentials = True\n\
         krb5_realm = {realm}\n\
         realmd_tags = manages-system joined-with-adcli\n\
         id_provider = ad\n\
         fallback_homedir = /home/%u\n\
         ad_domain = {name}\n\
         ldap_id_mapping = True\n\
         access_provider = ad\n\
         use_fully_qualified_names = False\n\
         ad_gpo_access_control = disabled\n\
         dyndns_update = false\n",
        realm = d.realm,
        name = d.name
    )
}

/// The `kdc` of `realm`'s block in krb5.conf, if there is one.
fn krb5_kdc(text: &str, realm: &str) -> Option<String> {
    let mut inside = false;
    for line in text.lines() {
        let l = line.trim();
        if !inside {
            if let Some((name, rest)) = l.split_once('=')
                && name.trim().eq_ignore_ascii_case(realm)
                && rest.trim() == "{"
            {
                inside = true;
            }
        } else if l == "}" {
            return None;
        } else if let Some(v) = l
            .strip_prefix("kdc")
            .and_then(|r| r.trim_start().strip_prefix('='))
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// How krb5.conf differs from the baseline for `d`.
pub fn krb5_drift(text: Option<&str>, d: &Domain) -> Vec<String> {
    let Some(text) = text else {
        return vec![format!("{KRB5_CONF} is missing")];
    };
    let mut out = Vec::new();
    match ini_get(text, "libdefaults", "default_realm") {
        Some(r) if r.eq_ignore_ascii_case(&d.realm) => {}
        Some(r) => out.push(format!("default_realm = {r}, want {}", d.realm)),
        None => out.push(format!("default_realm missing, want {}", d.realm)),
    }
    if ini_get(text, "libdefaults", "udp_preference_limit") != Some("0") {
        out.push("udp_preference_limit = 0 missing".into());
    }
    if krb5_kdc(text, &d.realm).is_none() {
        out.push(format!("no [realms] {} block with a kdc", d.realm));
    }
    out
}

/// krb5.conf with the baseline's default realm, UDP limit and realm block
/// for `d`; everything else (the distro's example realms) left as it was.
pub fn edit_krb5(text: &str, d: &Domain) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut skip_block = false;
    let mut have_libdefaults = false;
    for line in text.lines() {
        let l = line.trim();
        if skip_block {
            if l == "}" {
                skip_block = false;
            }
            continue;
        }
        if let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            section = name.to_string();
            out.push(line.to_string());
            if section == "libdefaults" {
                have_libdefaults = true;
                out.push(format!("default_realm = {}", d.realm));
                out.push("udp_preference_limit = 0".into());
            }
            if section == "realms" {
                out.extend(realm_block(d));
            }
            continue;
        }
        let key = l.split('=').next().unwrap_or("").trim();
        if section == "libdefaults" && (key == "default_realm" || key == "udp_preference_limit") {
            continue;
        }
        if section == "realms" && key.eq_ignore_ascii_case(&d.realm) && l.ends_with('{') {
            skip_block = true;
            continue;
        }
        out.push(line.to_string());
    }
    if !have_libdefaults {
        out.insert(0, "udp_preference_limit = 0".into());
        out.insert(0, format!("default_realm = {}", d.realm));
        out.insert(0, "[libdefaults]".into());
    }
    if !out.iter().any(|l| l.trim() == "[realms]") {
        out.push("[realms]".into());
        out.extend(realm_block(d));
    }
    out.join("\n") + "\n"
}

/// The `[realms]` block for `d`.
fn realm_block(d: &Domain) -> Vec<String> {
    vec![
        format!("    {} = {{", d.realm),
        format!("        kdc = {}", d.dc),
        format!("        admin_server = {}", d.dc),
        "    }".into(),
    ]
}

/// The nsswitch databases the baseline resolves through SSSD.
const NSS_DBS: &[&str] = &["passwd", "group", "shadow"];

/// How nsswitch.conf differs from the baseline.
pub fn nsswitch_drift(text: Option<&str>) -> Vec<String> {
    let text = text.unwrap_or("");
    NSS_DBS
        .iter()
        .filter(|db| {
            !text.lines().any(|l| {
                l.trim_start()
                    .strip_prefix(*db)
                    .and_then(|r| r.trim_start().strip_prefix(':'))
                    .is_some_and(|srcs| srcs.split_whitespace().any(|s| s == "sss"))
            })
        })
        .map(|db| format!("{db}: does not use sss"))
        .collect()
}

/// nsswitch.conf with `sss` added to the baseline databases.
pub fn edit_nsswitch(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for line in text.lines() {
        let db = NSS_DBS.iter().find(|db| {
            line.trim_start()
                .strip_prefix(**db)
                .is_some_and(|r| r.trim_start().starts_with(':'))
        });
        match db {
            Some(db) => {
                seen.push(db);
                if line.split_whitespace().any(|s| s == "sss") {
                    out.push(line.to_string());
                } else {
                    out.push(format!("{} sss", line.trim_end()));
                }
            }
            None => out.push(line.to_string()),
        }
    }
    for db in NSS_DBS {
        if !seen.contains(db) {
            out.push(format!("{db}:{}files sss", " ".repeat(16 - db.len())));
        }
    }
    out.join("\n") + "\n"
}

/// How the PAM stack differs from the baseline (`pam_sss` in auth, account
/// and session; mkhomedir in session).
pub fn pam_drift(auth: &str, account: &str, session: &str) -> Vec<String> {
    let has = |text: &str, module: &str| {
        text.lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains(module))
    };
    let mut out = Vec::new();
    for (name, text) in [
        ("common-auth", auth),
        ("common-account", account),
        ("common-session", session),
    ] {
        if !has(text, "pam_sss.so") {
            out.push(format!("{name} lacks pam_sss"));
        }
    }
    if !has(session, "pam_mkhomedir.so") {
        out.push("common-session lacks pam_mkhomedir".into());
    }
    out
}

/// The `name { ... }` blocks of `doveconf -n` output, as their bodies.
fn conf_blocks<'a>(text: &'a str, name: &str) -> Vec<Vec<&'a str>> {
    let mut blocks = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    let mut depth = 0usize;
    for line in text.lines() {
        let l = line.trim();
        if current.is_none() {
            if l == format!("{name} {{") {
                current = Some(Vec::new());
                depth = 1;
            }
            continue;
        }
        if l.ends_with('{') {
            depth += 1;
        } else if l == "}" {
            depth -= 1;
            if depth == 0 {
                blocks.extend(current.take());
                continue;
            }
        }
        if let Some(b) = current.as_mut() {
            b.push(l);
        }
    }
    blocks
}

/// How Dovecot's auth (from `doveconf -n`) differs from the baseline.
pub fn dovecot_drift(doveconf: &str) -> Vec<String> {
    let mut out = Vec::new();
    let passdbs = conf_blocks(doveconf, "passdb");
    if passdbs.len() != 1 || !passdbs[0].contains(&"driver = pam") {
        out.push(format!(
            "passdb should be exactly one `driver = pam` (found {})",
            passdbs.len()
        ));
    }
    let userdbs = conf_blocks(doveconf, "userdb");
    let userdb_ok = userdbs.len() == 1
        && userdbs[0].contains(&"driver = passwd")
        && userdbs[0].contains(&"override_fields = uid=vmail gid=vmail home=/var/vmail/%u");
    if !userdb_ok {
        out.push(
            "userdb should be `driver = passwd` with override_fields = uid=vmail gid=vmail home=/var/vmail/%u"
                .into(),
        );
    }
    if !doveconf
        .lines()
        .any(|l| l.trim() == "auth_username_format = %Ln")
    {
        out.push("auth_username_format should be %Ln".into());
    }
    out
}

/// Postfix SASL settings the baseline uses.
pub const POSTFIX_SASL: &[(&str, &str)] = &[
    ("smtpd_sasl_type", "dovecot"),
    ("smtpd_sasl_path", "private/auth"),
    ("smtpd_sasl_auth_enable", "yes"),
];

/// How Postfix (from `postconf -n`) differs from the baseline.
pub fn postfix_drift(postconf: &str) -> Vec<String> {
    POSTFIX_SASL
        .iter()
        .filter(|(k, v)| {
            !postconf.lines().any(|l| {
                l.split_once('=')
                    .is_some_and(|(a, b)| a.trim() == *k && b.trim() == *v)
            })
        })
        .map(|(k, v)| format!("{k} should be {v}"))
        .collect()
}

/// Whether `realm list` output shows `realm` configured as a member.
pub fn realm_joined(realm_list: &str, realm: &str) -> bool {
    let mut current = false;
    for line in realm_list.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            current = line.trim().eq_ignore_ascii_case(realm);
        } else if current && line.trim() == "configured: kerberos-member" {
            return true;
        }
    }
    false
}

/// The domain controller in `adcli info` output.
pub fn adcli_dc(info: &str) -> Option<String> {
    info.lines().find_map(|l| {
        l.trim()
            .strip_prefix("domain-controller")
            .and_then(|r| r.trim_start().strip_prefix('='))
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// Seconds since the Unix epoch in an NTP reply's transmit timestamp.
pub fn ntp_transmit_time(reply: &[u8]) -> Option<f64> {
    /// Seconds from 1900 (NTP era 0) to 1970.
    const NTP_UNIX_DELTA: f64 = 2_208_988_800.0;
    let secs = u32::from_be_bytes(reply.get(40..44)?.try_into().ok()?);
    let frac = u32::from_be_bytes(reply.get(44..48)?.try_into().ok()?);
    (secs != 0).then(|| f64::from(secs) - NTP_UNIX_DELTA + f64::from(frac) / 4_294_967_296.0)
}

/// Clock offset to `server` (positive: the server is ahead), by one SNTP
/// query. AD domain controllers answer NTP.
fn clock_offset(server: Ipv4Addr) -> Option<f64> {
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs_f64())
    };
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x1b; // LI 0, version 3, client mode
    let t1 = now()?;
    sock.send_to(&req, (server, 123)).ok()?;
    let mut buf = [0u8; 48];
    let n = sock.recv(&mut buf).ok()?;
    let t4 = now()?;
    Some(ntp_transmit_time(&buf[..n])? - (t1 + t4) / 2.0)
}

/// Find the domain: SSSD, then krb5.conf, then the resolver search list;
/// the DC from krb5.conf, then `adcli info`, then the topology's AD address.
fn discover(topo: &Topology) -> Option<Domain> {
    let sssd = std::fs::read_to_string(SSSD_CONF).unwrap_or_default();
    let krb5 = std::fs::read_to_string(KRB5_CONF).unwrap_or_default();
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let section_domain = sssd.lines().find_map(|l| {
        l.trim()
            .strip_prefix("[domain/")
            .and_then(|r| r.strip_suffix(']'))
            .map(str::to_string)
    });
    let name = ini_get(
        &sssd,
        &format!("domain/{}", section_domain.clone().unwrap_or_default()),
        "ad_domain",
    )
    .map(str::to_string)
    .or(section_domain)
    .or_else(|| ini_get(&krb5, "libdefaults", "default_realm").map(str::to_string))
    .or_else(|| {
        crate::core::netconfig::resolv_search(&resolv)
            .into_iter()
            .next()
    })?;
    let dc = krb5_kdc(&krb5, &name.to_uppercase())
        .or_else(|| {
            Command::new("adcli")
                .args(["info", &name.to_lowercase()])
                .output()
                .ok()
                .and_then(|o| adcli_dc(&String::from_utf8_lossy(&o.stdout)))
        })
        .unwrap_or_else(|| topo.host(Role::Ad).to_string());
    Some(Domain::new(&name, &dc))
}

/// Everything that differs from the baseline right now.
pub fn check(ctx: &DefenderContext, topo: &Topology, d: &Domain) -> Vec<Drift> {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let out_of = |args: &[&str]| {
        Command::new(args[0])
            .args(&args[1..])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let mut drift = Vec::new();
    let mut add = |piece, items: Vec<String>| {
        drift.extend(items.into_iter().map(|what| Drift { piece, what }));
    };

    let missing: Vec<String> = PACKAGES
        .iter()
        .filter(|p| {
            !Command::new("dpkg")
                .args(["-s", p])
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .map(|p| format!("package {p} not installed"))
        .collect();
    add(Piece::Packages, missing);

    let joined = realm_joined(&out_of(&["realm", "list"]), &d.realm);
    let testjoin = Command::new("adcli")
        .args(["testjoin", "-D", &d.name])
        .output()
        .is_ok_and(|o| o.status.success());
    if !joined {
        add(
            Piece::Join,
            vec![format!("realm list does not show {} as joined", d.realm)],
        );
    } else if !testjoin {
        add(
            Piece::Join,
            vec!["adcli testjoin fails: the machine account is broken".into()],
        );
    }

    add(Piece::Sssd, sssd_drift(read(SSSD_CONF).as_deref(), d));
    add(Piece::Krb5, krb5_drift(read(KRB5_CONF).as_deref(), d));
    add(Piece::Nsswitch, nsswitch_drift(read(NSSWITCH).as_deref()));
    add(
        Piece::Pam,
        pam_drift(
            &read("/etc/pam.d/common-auth").unwrap_or_default(),
            &read("/etc/pam.d/common-account").unwrap_or_default(),
            &read("/etc/pam.d/common-session").unwrap_or_default(),
        ),
    );
    add(Piece::Dovecot, dovecot_drift(&out_of(&["doveconf", "-n"])));
    add(Piece::Postfix, postfix_drift(&out_of(&["postconf", "-n"])));

    match clock_offset(topo.host(Role::Ad)) {
        Some(off) if off.abs() > MAX_SKEW_SECS => add(
            Piece::Clock,
            vec![format!(
                "clock is {off:.0}s off the DC: Kerberos (and a rejoin) will fail; fix time sync first"
            )],
        ),
        Some(off) => ctx.progress(&format!("[✓] Clock within {:.1}s of the DC", off.abs())),
        None => ctx.progress("[!] Could not ask the DC for the time (NTP)"),
    }
    drift
}

/// Print `drift` grouped by piece.
fn report(ctx: &DefenderContext, drift: &[Drift]) {
    if drift.is_empty() {
        ctx.progress("[✓] Matches the baseline");
        return;
    }
    for d in drift {
        ctx.progress(&format!("[X] {:?}: {}", d.piece, d.what));
    }
}

/// Write `contents` to `path`, keeping a quarantine copy of the old file.
fn replace_file(ctx: &DefenderContext, path: &str, contents: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let p = Path::new(path);
    if p.exists() {
        let saved = crate::core::context::quarantine_copy(p)?;
        ctx.progress(&format!("    previous {path} saved to {}", saved.display()));
        crate::core::context::write_replacing(p, contents)?;
    } else {
        std::fs::write(p, contents)?;
    }
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// A password from `env`, else a hidden prompt when there is a terminal.
fn password(ctx: &DefenderContext, env: &str, question: &str) -> Option<String> {
    std::env::var(env)
        .ok()
        .or_else(|| {
            ctx.interactive()
                .then(|| crate::core::utils::prompt_password(question).ok())
                .flatten()
        })
        .filter(|p| !p.is_empty())
}

/// Run a command; error with its stderr if it fails.
fn run_ok(cmd: &mut Command, what: &str) -> Result<()> {
    let out = cmd
        .output()
        .map_err(|e| DefenderError::Command(format!("{what}: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(DefenderError::Command(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Check, and unless `opts.check_only`, repair.
pub fn run(ctx: &DefenderContext, opts: &Options) -> Result<()> {
    let (topo, _) = Topology::load();
    let d = discover(&topo).ok_or_else(|| {
        DefenderError::Command(
            "cannot tell the AD domain: no sssd.conf, krb5.conf default_realm or resolv.conf search domain"
                .into(),
        )
    })?;
    ctx.progress(&format!(
        "[+] Domain {} (realm {}), DC {}",
        d.name, d.realm, d.dc
    ));
    let drift = check(ctx, &topo, &d);
    report(ctx, &drift);
    if opts.check_only || drift.is_empty() {
        return Ok(());
    }
    let has = |p: Piece| drift.iter().any(|x| x.piece == p);
    if has(Piece::Clock) {
        ctx.progress(
            "[!] Fix the clock before trusting a rejoin; continuing with the file repairs",
        );
    }

    if has(Piece::Packages) {
        let missing: Vec<&str> = drift
            .iter()
            .filter(|x| x.piece == Piece::Packages)
            .filter_map(|x| x.what.strip_prefix("package ")?.split_whitespace().next())
            .collect();
        ctx.progress(&format!("[+] Installing {}", missing.join(" ")));
        let distro = super::distro::Distro::detect()?;
        run_ok(&mut distro.install_cmd(&missing), "package install")?;
    }

    // Rejoin first: realm join rewrites sssd.conf with its own defaults,
    // which the file repairs below then bring back to the baseline.
    let mut sssd_dirty = false;
    if has(Piece::Join) {
        match (
            opts.admin.as_deref(),
            password(ctx, ADMIN_PASSWORD_ENV, "AD admin password"),
        ) {
            (Some(admin), Some(pw)) => {
                ctx.progress(&format!("[+] Rejoining {} as {admin}", d.name));
                let _ = Command::new("realm").args(["leave", &d.name]).output();
                let mut join = Command::new("realm")
                    .args(["join", "-U", admin, &d.name])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?;
                if let Some(mut stdin) = join.stdin.take() {
                    use std::io::Write;
                    let _ = writeln!(stdin, "{pw}");
                }
                let out = join.wait_with_output()?;
                if !out.status.success() {
                    return Err(DefenderError::Command(format!(
                        "realm join failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                ctx.progress("[✓] Joined");
                sssd_dirty = true;
            }
            _ => ctx.progress(
                "[!] The join is broken and needs a rejoin: run again with --sssd-admin <user> \
                 (password from the prompt or LINUX_DEFENDER_AD_PASSWORD)",
            ),
        }
    }

    // After a join, re-read: realm join may have changed these files.
    let fresh_sssd = std::fs::read_to_string(SSSD_CONF).ok();
    if has(Piece::Sssd) || (sssd_dirty && !sssd_drift(fresh_sssd.as_deref(), &d).is_empty()) {
        if !super::distro::restore_config_from_backup(SSSD_CONF, ctx)? {
            replace_file(ctx, SSSD_CONF, &render_sssd(&d), 0o600)?;
            ctx.progress("[+] Wrote the baseline sssd.conf");
        }
        sssd_dirty = true;
    }
    if has(Piece::Krb5) {
        if !super::distro::restore_config_from_backup(KRB5_CONF, ctx)? {
            let old = std::fs::read_to_string(KRB5_CONF).unwrap_or_default();
            replace_file(ctx, KRB5_CONF, &edit_krb5(&old, &d), 0o644)?;
            ctx.progress("[+] Put the baseline realm settings into krb5.conf");
        }
        sssd_dirty = true;
    }
    if has(Piece::Nsswitch) {
        if !super::distro::restore_config_from_backup(NSSWITCH, ctx)? {
            let old = std::fs::read_to_string(NSSWITCH).unwrap_or_default();
            replace_file(ctx, NSSWITCH, &edit_nsswitch(&old), 0o644)?;
            ctx.progress("[+] Added sss to nsswitch.conf");
        }
        sssd_dirty = true;
    }
    if has(Piece::Pam) && !super::distro::restore_config_from_backup("/etc/pam.d", ctx)? {
        run_ok(
            Command::new("pam-auth-update")
                .args(["--enable", "sss", "mkhomedir"])
                .env("DEBIAN_FRONTEND", "noninteractive"),
            "pam-auth-update",
        )?;
        ctx.progress("[+] Enabled the sss and mkhomedir PAM profiles");
    }
    if sssd_dirty {
        super::distro::enable_and_restart("sssd", ctx)?;
        let _ = Command::new("sss_cache").arg("-E").output();
    }
    if has(Piece::Dovecot) {
        if super::distro::restore_config_from_backup("/etc/dovecot", ctx)? {
            super::distro::enable_and_restart("dovecot", ctx)?;
        } else {
            ctx.progress(
                "[!] Dovecot auth drifted and there is no backup: set by hand `passdb { driver = pam }`, \
                 `userdb { driver = passwd; override_fields = uid=vmail gid=vmail home=/var/vmail/%u }` \
                 and `auth_username_format = %Ln` (removing any other passdb/userdb), then restart dovecot",
            );
        }
    }
    if has(Piece::Postfix) {
        for (k, v) in POSTFIX_SASL {
            run_ok(
                Command::new("postconf").arg("-e").arg(format!("{k}={v}")),
                "postconf -e",
            )?;
        }
        ctx.progress("[+] Put Postfix's Dovecot SASL settings back");
        super::distro::enable_and_restart("postfix", ctx)?;
    }

    verify(ctx, opts);
    ctx.progress("[+] Re-checking");
    report(ctx, &check(ctx, &topo, &d));
    Ok(())
}

/// Look the test user up and log in to IMAP as them.
fn verify(ctx: &DefenderContext, opts: &Options) {
    let Some(user) = opts.test_user.as_deref() else {
        ctx.progress("[!] No --sssd-test-user: skipping the AD lookup and IMAP login check");
        return;
    };
    let found = Command::new("getent")
        .args(["passwd", user])
        .output()
        .is_ok_and(|o| o.status.success());
    ctx.progress(&format!(
        "{} getent passwd {user}",
        if found { "[✓]" } else { "[X]" }
    ));
    match password(ctx, TEST_PASSWORD_ENV, &format!("Password for {user}")) {
        Some(pw) => {
            let (ok, msg) = crate::score_check::imap_login("127.0.0.1", 143, user, &pw);
            ctx.progress(&format!("{} IMAP: {msg}", if ok { "[✓]" } else { "[X]" }));
        }
        None => ctx.progress("[!] No test password: skipping the IMAP login"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The webmail box's domain.
    fn lab() -> Domain {
        Domain::new("underpressure.local", "AD-DNS")
    }

    /// sssd.conf as captured on the webmail box, 2026-12-11.
    const CAPTURED_SSSD: &str = "\
[sssd]
domains = UNDERPRESSURE.LOCAL
config_file_version = 2
services = nss, pam
[domain/UNDERPRESSURE.LOCAL]
default_shell = /bin/bash
krb5_store_password_if_offline = True
cache_credentials = True
krb5_realm = UNDERPRESSURE.LOCAL
realmd_tags = manages-system joined-with-adcli
id_provider = ad
fallback_homedir = /home/%u
ad_domain = UNDERPRESSURE.LOCAL
ldap_id_mapping = True
access_provider = ad
use_fully_qualified_names = False
ad_gpo_access_control = disabled
dyndns_update = false
";

    #[test]
    fn the_captured_sssd_conf_and_the_template_match_the_baseline() {
        assert_eq!(
            sssd_drift(Some(CAPTURED_SSSD), &lab()),
            Vec::<String>::new()
        );
        assert_eq!(
            sssd_drift(Some(&render_sssd(&lab())), &lab()),
            Vec::<String>::new()
        );
        // What `realm join` writes by default.
        let joined = CAPTURED_SSSD.replace(
            "use_fully_qualified_names = False",
            "use_fully_qualified_names = True",
        );
        assert_eq!(
            sssd_drift(Some(&joined), &lab()),
            vec!["[domain/UNDERPRESSURE.LOCAL] use_fully_qualified_names = True, want false"]
        );
        assert_eq!(sssd_drift(None, &lab()).len(), 1);
    }

    #[test]
    fn krb5_conf_is_checked_and_edited_in_place() {
        let captured = "[libdefaults]\ndefault_realm = UNDERPRESSURE.LOCAL\n    kdc_timesync = 1\nudp_preference_limit = 0\n[realms]\n    UNDERPRESSURE.LOCAL = {\n        kdc = AD-DNS\n        admin_server = AD-DNS\n    }\n    ATHENA.MIT.EDU = {\n        kdc = kerberos.mit.edu\n    }\n";
        assert!(krb5_drift(Some(captured), &lab()).is_empty());
        let stock = "[libdefaults]\n    default_realm = ATHENA.MIT.EDU\n    kdc_timesync = 1\n[realms]\n    ATHENA.MIT.EDU = {\n        kdc = kerberos.mit.edu\n    }\n";
        assert_eq!(krb5_drift(Some(stock), &lab()).len(), 3);
        let edited = edit_krb5(stock, &lab());
        assert!(krb5_drift(Some(&edited), &lab()).is_empty(), "{edited}");
        assert!(edited.contains("ATHENA.MIT.EDU = {"), "other realms kept");
        assert!(edited.contains("kdc_timesync = 1"));
        assert_eq!(edited.matches("default_realm").count(), 1);
        // Editing twice changes nothing more.
        assert_eq!(edit_krb5(&edited, &lab()), edited);
        assert_eq!(
            krb5_kdc(captured, "UNDERPRESSURE.LOCAL").as_deref(),
            Some("AD-DNS")
        );
    }

    #[test]
    fn nsswitch_and_pam() {
        let captured = "passwd:         files systemd sss\ngroup:          files systemd sss\nshadow:         files sss\nhosts:          files dns\n";
        assert!(nsswitch_drift(Some(captured)).is_empty());
        let stock = "passwd:         files systemd\ngroup:          files systemd\nhosts:          files dns\n";
        assert_eq!(
            nsswitch_drift(Some(stock)),
            vec![
                "passwd: does not use sss",
                "group: does not use sss",
                "shadow: does not use sss"
            ]
        );
        let edited = edit_nsswitch(stock);
        assert!(nsswitch_drift(Some(&edited)).is_empty(), "{edited}");
        assert!(edited.contains("hosts:          files dns\n"));

        let auth = "auth [success=2 default=ignore] pam_unix.so nullok\nauth [success=1 default=ignore] pam_sss.so use_first_pass\n";
        let account = "account [default=bad success=ok user_unknown=ignore] pam_sss.so\n";
        let session = "session optional pam_sss.so\nsession optional pam_mkhomedir.so umask=0027\n";
        assert!(pam_drift(auth, account, session).is_empty());
        assert_eq!(
            pam_drift(
                auth,
                "account required pam_unix.so\n",
                "# pam_mkhomedir.so\nsession optional pam_sss.so\n"
            ),
            vec![
                "common-account lacks pam_sss",
                "common-session lacks pam_mkhomedir"
            ]
        );
    }

    /// The auth parts of `doveconf -n` on the webmail box.
    const CAPTURED_DOVECONF: &str = "\
auth_mechanisms = plain login
auth_username_format = %Ln
passdb {
  driver = pam
}
protocols = \" imap lmtp\"
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0666
  }
}
userdb {
  driver = passwd
  override_fields = uid=vmail gid=vmail home=/var/vmail/%u
}
";

    #[test]
    fn dovecot_and_postfix_auth() {
        assert!(dovecot_drift(CAPTURED_DOVECONF).is_empty());
        let backdoored =
            format!("{CAPTURED_DOVECONF}passdb {{\n  driver = static\n  args = nopassword=y\n}}\n");
        assert_eq!(
            dovecot_drift(&backdoored).len(),
            1,
            "a second passdb is drift"
        );
        let postconf = "smtpd_sasl_auth_enable = yes\nsmtpd_sasl_path = private/auth\nsmtpd_sasl_type = dovecot\n";
        assert!(postfix_drift(postconf).is_empty());
        assert_eq!(postfix_drift("smtpd_sasl_type = cyrus\n").len(), 3);
    }

    #[test]
    fn realm_adcli_and_ntp_output() {
        let list = "UNDERPRESSURE.LOCAL\n  type: kerberos\n  realm-name: UNDERPRESSURE.LOCAL\n  configured: kerberos-member\n  client-software: sssd\n";
        assert!(realm_joined(list, "UNDERPRESSURE.LOCAL"));
        assert!(!realm_joined(
            &list.replace("kerberos-member", "no"),
            "UNDERPRESSURE.LOCAL"
        ));
        assert!(!realm_joined(list, "OTHER.LOCAL"));
        assert_eq!(
            adcli_dc("[domain]\ndomain-name = underpressure.local\ndomain-controller = AD-DNS.underpressure.local\n").as_deref(),
            Some("AD-DNS.underpressure.local")
        );
        let mut reply = [0u8; 48];
        // 2026-12-11T03:19:28Z = Unix 1_796_959_168 -> NTP + 2_208_988_800.
        reply[40..44].copy_from_slice(&(1_796_959_168u32 + 2_208_988_800u32).to_be_bytes());
        reply[44..48].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        assert_eq!(ntp_transmit_time(&reply), Some(1_796_959_168.5));
        assert_eq!(ntp_transmit_time(&[0u8; 48]), None);
        assert_eq!(ntp_transmit_time(&[0u8; 10]), None);
    }
}

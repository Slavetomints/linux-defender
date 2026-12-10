# linux-defender

[![CI](https://github.com/UWStout-CCDC/linux-defender/actions/workflows/ci.yml/badge.svg)](https://github.com/UWStout-CCDC/linux-defender/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-38%25-orange)](https://github.com/UWStout-CCDC/linux-defender/actions)
[![MSRV](https://img.shields.io/badge/rustc-1.88%2B-blue)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> Full-screen TUI + traditional CLI for hardening Linux boxes in CCDC competition environments.
> Covers anti-persistence hunting, real-time monitoring, config hardening, targeted backups,
> and service restoration — all runnable with a single binary dropped onto an unknown host.

---

## Quick start

```sh
# build a static binary (no shared libs — drop it anywhere)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
# binary at target/x86_64-unknown-linux-musl/release/linux-defender

# or a normal build
cargo build --release
```

```sh
# interactive TUI (auto-detects box type, runs all scan modules in background)
sudo ./linux-defender

# one-shot CLI
sudo ./linux-defender anti-persistence --all
sudo ./linux-defender monitoring --all
sudo ./linux-defender system-hardening --user-permissions --services --programs --configs
sudo ./linux-defender backups --all --save-location /root/baseline
```

Tagged pushes (`v*`) build and attach both gnu and static musl binaries to a GitHub Release.

---

## Interactive TUI

Launch with no subcommand. Eight tabs, `1`–`8` to switch:

```
┌─[1] Dashboard──[2] Logs──[3] Scan──[4] Hardening──[5] Backups──[6] Monitor──[7] Tools──[8] Svc Restore─┐
│                                                                                                           │
│  ...                                                                                                      │
│                                                                                                           │
├───────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Web  │  5 findings  │  WATCHDOG     [q] quit  [1-8] tabs  [↑↓] select  [Enter] run module               │
└───────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Tab | Key | What it does |
|---|---|---|
| **Dashboard** | `1` | Live service status for all scored ports, sessions, auth events |
| **Logs** | `2` | Tail live log streams across multiple panes |
| **Scan** | `3` | Run any combination of the 56 scan modules; browse findings with detail view |
| **Hardening** | `4` | Apply hardening steps (user perms, services, programs, configs, mounts, kernel modules, package integrity and cleanup, schedulers, shell profiles, sessions, temp files) |
| **Backups** | `5` | Run targeted backups; live output log |
| **Monitor** | `6` | Run any of 28 monitoring modules on demand |
| **Tools** | `7` | Download and run companion tools |
| **Svc Restore** | `8` | Reinstall scored services from scratch (Postfix, Dovecot, Splunk, OpenCart, PrestaShop) |

On a Router box the tabs are Dashboard, **Router** (VyOS audit, hardening phases and commit-confirm), Logs, Scan, Hardening, Backups, Monitor and Tools; Svc Restore is hidden.

The status bar shows box type, finding count, services-down alert, scan/watchdog state, and context-sensitive keybinds — all color-coded.

Keys that work the same on every tab:

- **Output panes** (Hardening, Backups, Monitor, Svc Restore, Router): `PgUp`/`PgDn` or `[`/`]` scroll, `Home` jumps to the oldest line, `End` back to following. Each pane keeps the last 5000 lines.
- **Logs**: `Tab`/`Shift+Tab` switch pane, `↑↓` scroll, `End` follows again, `p` pauses. The journal pane follows `journalctl -f`.
- **Risky actions** (quitting with a job running, `S` to run every scan module, `x` on a finding, applying nftbuild) need the same key twice within 5 seconds; the prompt shows above the status bar.

Logs the TUI tails are also copied under `/etc/linux-defender/logs/` (owner-only): `snapshots/<time>/` at startup and `live/` as lines arrive, each named after its full source path (`var_log_auth.log`). Control bytes in the copies are escaped as `\xNN` (and `\` as `\\`) so `cat` is safe; `printf '%b' "$(cat FILE)"` restores the exact original bytes. A log path that is a symlink, hard link, FIFO, or goes through a symlinked directory is not followed.

---

## CLI reference

Every run appends to `defender-report-<timestamp>.txt` in the working directory.

### `anti-persistence`

Hunts for Red Team persistence mechanisms. Every destructive action prompts `y/N` first.

| Flag | Mode | What it does |
|---|---|---|
| `--cron` | prompts | Reviews each user's crontab entry by entry, rewrites keeping only approved lines |
| `--cron-system` | prompts | Checks `/etc/cron.d` and periodic script directories for malicious jobs |
| `--systemd` | prompts | Walks all systemd units, stops + disables ones you flag |
| `--systemd-timers` | prompts | Scans systemd timer units for suspicious intervals or malicious `ExecStart` |
| `--users` | prompts | Reviews every account in `/etc/passwd`, `userdel`s ones you flag |
| `--ssh-keys` | prompts | Finds `authorized_keys` per account, removes on confirmation |
| `--apt-hooks` | prompts | Unpackaged or modified apt hooks (`Pre-Invoke`, `Post-Invoke`, `DPkg::Tools::Options`, `Dir::Bin::*`), matched on the full option path so nested scopes count and shown whole; follows `#include`; offers to quarantine. Reports unpackaged or modified signing keys, apt.conf options that turn signature checks off (`AllowUnauthenticated`, `AllowInsecureRepositories`, ...) and deb822 sources with an inline `Signed-By` key (per-source `[trusted=yes]` and friends are `--apt-sources`'s) |
| `--at-jobs` | prompts | Reviews `atq` jobs, `atrm`s flagged ones |
| `--webshells` | prompts | Scores files under `/var/www/html` against webshell primitives |
| `--ld-preload` | prompts | Checks `/etc/ld.so.preload` and `$LD_PRELOAD` for loader hijacking |
| `--ld-so-conf` | read-only | Loader search directories a non-root user can write to (or whose parent they own or can write to), and unpackaged or modified `ld.so.conf` files; `include` lines are followed like `ldconfig` does |
| `--login-hooks` | read-only | ssh `rc` files, unpackaged or modified `update-motd.d` scripts (run as root), loader variables in `environment.d` / `~/.ssh/environment`, dangerous lines in fish and X session files |
| `--python-startup` | read-only | Unpackaged or modified `.pth` files that run code, and `sitecustomize` / `usercustomize` modules, in system site dirs and in virtualenvs under `/opt`, `/srv` and `/var/www`; pip-installed files are checked against their RECORD hash, and a RECORD only clears a file when root owns it and no one else can write to it |
| `--rc-local` | prompts | Reports boot commands in `rc.local`, offers to blank them |
| `--xdg-autostart` | prompts | Lists autostart `.desktop` entries, offers to remove flagged ones |
| `--immutable` | prompts | Detects immutable/append-only flags on sensitive files |
| `--ssh-config` | read-only | Audits `sshd_config` for dangerous directives (`ForceCommand`, `AuthorizedKeysCommand`, etc.) |
| `--sudoers` | read-only | Audits `/etc/sudoers` and `sudoers.d` for `NOPASSWD`, `LD_PRELOAD`, and wildcard rules |
| `--shell-aliases` | read-only | Detects malicious shell aliases in global and per-user dotfiles |
| `--polkit` | read-only | Audits polkit rules and pkla files for unconditional privilege grants |
| `--pam` | read-only | Finds PAM directives shaped like an auth backdoor |
| `--pam-modules` | read-only | Unpackaged or modified files in PAM module directories (a trojaned `pam_unix.so` keeps its owner), modules `pam.d` names that are missing, locally diverted modules, `pam_tty_audit` |
| `--startup-scripts` | read-only | Scans system and per-user shell dotfiles for dangerous lines |
| `--udev` | read-only | Finds admin-managed udev rules that execute a program |
| `--logrotate` | read-only | Finds logrotate script blocks (run as root on a timer) |
| `--grub` | read-only | Checks kernel parameters and `/etc/grub.d` scripts |
| `--kernel-modules` | read-only | Loaded modules with no file on disk, no owning package or a checksum that no longer matches it, modules hidden from `lsmod` (every file for a module name is checked, so one in `updates/` shadowing `kernel/` is seen), kernel taint flags, eBPF program count (a failing `bpftool` wrapper is reported as not checked), plus boot-load config |
| `--initramfs` | read-only | Custom initramfs hooks, and images newer than their kernel |
| `--capabilities` | read-only | Files carrying dangerous Linux capabilities (slow: sweeps `/`) |
| `--suid` | read-only | Lists SUID binaries (slow: sweeps `/`) |
| `--prompt-command` | read-only | Reports a hijacked `$PROMPT_COMMAND` |
| `--mail-intercept` | read-only | Postfix mail interception: hidden files in system lib dirs, suspicious pipe transports in `master.cf`, immutable Postfix configs |
| `--all` | — | Runs every check |

**prompts** = can modify the system, always asks `y/N` first. **read-only** = never modifies. PAM, udev, and logrotate are intentionally read-only — an automated edit there can lock you out or break devices.

### `monitoring`

Scans the live system for attacker activity and anomalies. All checks are read-only.

| Flag | What it detects |
|---|---|
| `--auth-log-analysis` | Brute-force and credential-stuffing patterns in `auth.log` / `secure` |
| `--access-log` | Web request anomalies: traversal, webshell params, scanner UAs, 404 storms |
| `--error-log` | Nginx/Apache error log: CGI errors, sensitive-path denials, WAF triggers |
| `--auth-log` | 1-hour sliding window: account creation/deletion, password changes, sudo commands, SSH logins |
| `--pspy` | New short-lived processes, deleted binaries still running under `/proc` |
| `--network` | Snapshot of listening ports and active connections, flagging public IPs and suspicious listeners |
| `--php-modules` | Malicious PHP ini settings, unknown extension `.so` files, webshell patterns in PHP files |
| `--port-map` | Maps listening TCP ports to their owning binaries |
| `--hidden-elf` | Hidden ELF binaries in web roots and temp directories |
| `--deleted-binaries` | Processes whose on-disk executable has been deleted |
| `--process-tree` | Parent→child anomalies (web server spawning a shell, etc.) |
| `--recently-modified` | System binaries modified after competition start |
| `--suspicious-services` | Systemd units with suspicious `ExecStart` paths |
| `--world-writable` | World-writable directories and files outside expected locations |
| `--outbound-connections` | Established TCP connections from service accounts to unexpected ports |
| `--fail2ban-status` | fail2ban daemon status, active jails, and recent bans |
| `--elf-disguise` | ELF binaries and scripts masquerading as other file types |
| `--perm-anomalies` | Orphaned UIDs, SUID outside standard paths, permission anomalies |
| `--attacker-tools` | Attacker tools in temp dirs, hidden executables, double-extension files |
| `--c2-detection` | C2 implants and beacons: memfd execution, deleted-temp exe, C2 ports, Go implants |
| `--rootkit-cross-check` | Cross-checks `/proc` PID list and listening ports against `ps`/`ss` |
| `--hidden-pids` | Live PIDs (`kill(pid, 0)`, then `getpgid` / `getsid` in case `kill` is hooked) missing from the `/proc` listing, which `ps` cannot see either |
| `--keyloggers` | Processes traced by a `ptrace` tracer other than this tool, running keystroke/terminal recorders, and processes holding `/dev/input/event*` open that are not a known input consumer running from a system path |
| `--proc-maps` | Anonymous `rwxp` mappings in `/proc/*/maps` (shellcode injection) |
| `--binary-integrity` | SHA-256 hashes of system binaries against a stored baseline |
| `--malicious-binaries` | Critical package files whose checksums no longer match, and unpackaged PHP extension `.so` files |
| `--git-hooks` | Git repositories with malicious hook scripts |
| `--apt-sources` | apt sources pointing at untrusted mirrors or disabling signature verification (`trusted=yes`, `allow-insecure`, `allow-weak`, `allow-downgrade-to-insecure`, one-line or deb822) |
| `--webserver-config` | nginx, Apache, and PHP config for webshell enablers |
| `--bind-mounts` | Bind mounts and overlay/tmpfs hiding system paths |
| `--ai-artifacts` | Scripts and executables for AI-generation tells |
| `--all` | Runs all checks |

### `system-hardening`

Applies hardening in one shot. Steps that require root say so and exit cleanly if unprivileged.

| Flag | Requires root | What it does |
|---|---|---|
| `--user-permissions` | yes | Locks unused accounts, fixes `/etc/passwd` / `/etc/shadow` / `/etc/sudoers` permissions, deploys `umask 027` |
| `--services` | yes | Enumerates enabled systemd units, disables anything not on the box-type allow-list |
| `--programs` | no | `chmod 750` on compilers (`gcc`, `g++`, `clang`, `cc`, `make`) and recon, tunnelling and remote-access tools (`nmap`, `nc`/`ncat`, `socat`, `telnet`, `tmate`, `rsh`, VNC, AnyDesk, TeamViewer), pinned with `dpkg-statoverride` on Debian/Ubuntu so upgrades keep it; `curl`, `wget` and package managers are left alone |
| `--configs` | no | Hardens `sshd_config`, writes and applies (`sysctl -p`, never `--system`) `/etc/sysctl.d/zz-defender-hardening.conf` (34 kernel and network keys, read back after applying; IP forwarding is reported, not changed; `ptrace_scope=2` stops non-root debuggers, `io_uring_disabled=2` stops io_uring users), reports unpackaged or modified sysctl drop-ins with their settings, disables core dumps, locks cron to root only |
| `--package-integrity` | yes | Verifies login, privilege, core-tool and boot packages with `dpkg --verify`/`rpm -V` (conffiles excluded), flags packages whose `md5sums` were deleted, and asks before reinstalling the failing ones (pinned to the installed version, simulated first on dpkg with any other change shown), then verifies again |
| `--verify-signed-packages` | no | Downloads the installed version of each critical package through apt's signed chain and compares every shipped file byte for byte with the disk, catching a binary whose local checksums were rewritten too. Downloads stay in apt's `_apt` sandbox, and nothing is compared while apt signature checking is turned off. dpkg only; needs the mirror |
| `--change-passwords` | yes | Changes root's and the invoking user's passwords: sessions run first if `--kill-sessions` is also given; checks for keystroke capture (ancestor tracers and recorders included), the PAM `password` stack and `chpasswd` itself first, runs `/usr/sbin/chpasswd` by absolute path, reads each password twice from the terminal with echo off and feeds it to `chpasswd` on stdin, never argv or the log. CLI only |
| `--purge-schedulers` | yes | Archives every cron line, `at` job body, timer and lingering user to `~root/scheduled_jobs_archive/<timestamp>/` (0700), then, each on its own yes, stops and masks cron/at/anacron one unit at a time, masks timers outside a keep list (logrotate, tmpfiles, fstrim, certbot) and deletes job files (not directories, and not unchanged packaged ones), custom `.timer`/`.path` units from every home in `/etc/passwd` and linger flags. Nothing changes if the archive fails |
| `--reset-shell-profiles` | yes | For root and regular accounts, replaces `.bashrc`/`.profile`/`.bash_logout` that differ from the default (`/etc/skel`, or base-files' `dot.*` for root on Debian/Ubuntu) and removes `.bash_profile`, `.bash_login`, `.bash_aliases`, `~/.bashrc.d`, `.inputrc`, `.pam_environment` and the zsh startup files, quarantining the originals; leaves home files a package installed unchanged, and never copies a default that `dpkg --verify`/`rpm -V` flags. Also offers to reduce `/etc/environment` to a `PATH` line of root-only directories. Asks per account |
| `--purge-remote-tools` | yes | Purges installed telnet, rsh, inetd, TFTP/FTP, netcat, socat, tmate, VNC, xrdp, Cockpit, Webmin, Samba, NFS, SNMP, OpenVPN, TeamViewer and AnyDesk packages, one yes each. A package that ships a scored or currently running service is reported, not offered, and a purge is refused if `apt-get -s` shows it would also remove a scored package. A metapackage in the collateral is named and its dependencies marked manual first. dpkg only |
| `--remove-snap` | yes | Removes every snap, purges snapd, then holds and pins it; refused while a scored service runs as a snap, or when `apt-get -s purge snapd` would also remove a scored package. dpkg only |
| `--security-upgrade` | yes | Installs pending `-security` updates for kernel, OpenSSH, OpenSSL, sudo, polkit, libc, systemd, PAM and the mail/web stacks with `--only-upgrade`, and lists the rest. Offers `apt-get update` when the lists are over a day old, names the running services that restart, and keeps needrestart to listing. dpkg only |
| `--block-lpe-modules` | yes | Blocks kernel modules with known local privilege escalations (`algif_aead`, `esp4`/`esp6`, `rxrpc`, `rds`, `act_pedit`, `ah6`, `tun`, `pppoe`, `ksmbd`, `sctp`) and nested KVM through `/run/modprobe.d` until reboot, verified with `modprobe -n -v`; leaves VPN and PPP modules alone on a router box. The prompt shows the running kernel and a CVE record link per flaw. Asks before blocking and before each unload |
| `--stop-memory-only` | yes | Finds processes whose executable is a memfd, deleted, or an unpackaged file under `/tmp`, `/var/tmp`, `/dev/shm`, `/home` or `/run/user`, and asks before killing each, saving `/proc/<pid>/exe`, `maps`, `cmdline` and `environ` to the quarantine first. A deleted packaged binary is only reported for restart when a new file is back at its path and its package changed after the process started; runc's memfd re-exec is reported at Info when its parent is the packaged, unmodified container runtime |
| `--clean-temp` | yes | Quarantines the contents of `/tmp`, `/var/tmp`, `/dev/shm`, `/var/crash` and `/root/.cache`, one yes per directory, keeping open or mapped files (reported, since a running payload looks the same), Unix sockets, and service sandboxes and session directories matched by exact name shape and owner; the prompt lists what is kept and why |
| `--mounts` | yes | Remounts `/tmp`, `/var/tmp` and `/dev/shm` `noexec,nosuid,nodev` (listing processes running code from each first) and `/proc` `hidepid=2,gid=proc` (polkitd in the group), points debconf template extraction off a noexec `/tmp`, then adds fstab lines (a bind line for `/var/tmp`) for the ones fstab does not define, replacing fstab atomically; asks before each change, and the TUI only reports |
| `--kill-sessions` | yes | Finds other login sessions in `/proc` (terminals, ttyless `sshd`/`sshd-session` sessions, user tmux/screen servers, outbound `ssh` tunnels including root's) and asks before killing each, showing its tty, start time and ssh source address; the TUI only reports them |
| `--install-tools` | — | Downloads the team's `nftbuild` firewall script |

`--kill-sessions` and `--stop-memory-only` check each process's start time again before killing it, since its pid may have been reused while the prompt waited. Both exempt running package tools only when their executable is the packaged, unmodified binary, never by process name. Steps that run apt wait up to two minutes for the dpkg lock (unattended-upgrades often holds it after first boot) instead of failing at once.

### `backups`

| Flag | What it does |
|---|---|
| `--all` | Copies every known config path and writes a SHA-256 manifest |
| `--compare-hashes` | Re-hashes the system and diffs against a previous manifest |
| `--web` | Backs up nginx / Apache / PHP config |
| `--mail` | Backs up Postfix + Dovecot + Roundcube config |
| `--splunk` | Backs up Splunk local config and apps |
| `--users` | Backs up `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers`, and related files |
| `--ecomm` | Backs up OpenCart + PrestaShop config |
| `--custom <PATH>` | Backs up an arbitrary path with a hash manifest |
| `--restore` | Restores files from a backup directory using its `H@shes.txt` manifest |
| `--save-location <DIR>` | Where to write (or read) the backup. Defaults to `/etc/ccdc-b@ckup-<timestamp>` |

```sh
# At competition start — snapshot the whole system
sudo linux-defender backups --all --save-location /root/baseline

# Later — see what Red Team touched
sudo linux-defender backups --compare-hashes --save-location /root/baseline

# Restore from snapshot
sudo linux-defender backups --restore --save-location /root/baseline
```

### `service-restore`

Reinstalls scored services from scratch when no backup is enough. Uses the host's package manager
for system services; downloads fresh releases from GitHub for web apps.

| Flag | What it does |
|---|---|
| `--postfix` | Reinstalls Postfix via package manager, restarts the service |
| `--dovecot` | Reinstalls Dovecot (splits packages on Debian), restarts the service |
| `--splunk` | Wipes Splunk's local-override layer, restarts the daemon |
| `--opencart` | Downloads a fresh OpenCart release, installs to web root, preserves `config.php` if present |
| `--prestashop` | Downloads a fresh PrestaShop release, installs to web root, preserves `parameters.php` if present |

### `score-check`

Polls all scored ports for the detected box type and displays uptime % and average latency.
Protocol-level checks (SMTP banner, IMAP `* OK`, POP3 `+OK`) go beyond a bare TCP connect.

```sh
linux-defender score-check
```

---

## Persistence test fixtures

`bin/persist/` contains 19 scripts that deploy and clean up real persistence techniques — used to
verify that `anti-persistence` detects each one. `bin/deploy_persistence.sh` is a master script
that prompts for attacker IP/port and deploys any or all of them.

```sh
export ATTACKER_IP=10.0.0.1 ATTACKER_PORT=4444
sudo bin/deploy_persistence.sh         # interactive menu
sudo bin/persist/01_cron.sh deploy     # one at a time
sudo bin/persist/01_cron.sh cleanup
```

Techniques covered: cron user, cron.d, rc.local, at job, SSH key, startup script, XDG autostart,
systemd service, systemd timer, polkit rule, git hook, PROMPT\_COMMAND, shell alias, sudoers drop-in.

---

## Development

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features                            # unit + integration (no root needed)
cargo test --all-features -- --ignored               # root-gated tests (filesystem mutation)
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --document-private-items
```

Or with `just`:

```sh
just ci          # fmt + clippy + build + test + docs (what CI runs)
just test        # cargo test only
just test-root   # --ignored tests (requires root)
```

### CI workflows

| Workflow | Trigger | What it does |
|---|---|---|
| `ci.yml` | push / PR | fmt, clippy, build, test, coverage, docs |
| `msrv.yml` | push / PR (code changes) | Builds and tests on MSRV (currently 1.88) |
| `audit.yml` | weekly + dep changes | `cargo audit` against RUSTSEC advisory DB |
| `cargo-deny.yml` | dep changes | License, advisory, source and duplicate policy |
| `codeql.yml` | push / PR / weekly | CodeQL static analysis |
| `typos.yml` | push / PR | Spell check |
| `actionlint.yml` | workflow changes | Lints workflow files (shellcheck included) |
| `commitlint.yml` | push / PR | Conventional Commit message enforcement |
| `docs.yml` | push to `main` | Publishes rustdoc to GitHub Pages |
| `release.yml` | `v*` tag | Builds gnu + musl binaries, attaches to GitHub Release |

Coverage is gated at 32% lines / 52% functions (currently ~38% / ~61%), measured with the TUI,
wizards, tools, router and `main.rs` excluded. It will never reach 100% —
interactive prompts and root-gated system mutation cannot run in CI.

Enable GitHub Pages (Settings → Pages → source "GitHub Actions") before `docs.yml`'s deploy step.

### Layout

Single crate, library + thin binary. Modules use the sibling-file convention (`backups.rs` +
`backups/`), never `mod.rs`. `tests/` mirrors `src/`.

```
src/                                tests/
├── main.rs                         ├── cli.rs, common.rs
├── lib.rs                          ├── core.rs + core/
├── core.rs                         ├── anti_persistence.rs + anti_persistence/
│   └── core/                       ├── backups.rs + backups/
│       ├── actions.rs              ├── monitoring.rs
│       ├── box_type.rs             ├── system_hardening.rs
│       ├── context.rs              ├── service_restore.rs
│       ├── error.rs, finding.rs    └── router.rs
│       ├── pkg.rs, procnet.rs, scan.rs
│       └── utils.rs
├── anti_persistence.rs             (one file per technique)
│   └── anti_persistence/
├── backups.rs
│   └── backups/
│       ├── all.rs, compare_hashes.rs, custom.rs
│       ├── ecomm.rs, hash.rs, mail.rs
│       ├── paths.rs, restore.rs, splunk.rs, users.rs
├── monitoring.rs
│   └── monitoring/
│       ├── access_log.rs, auth_log_watch.rs, error_log.rs
│       ├── network_watch.rs, php_modules.rs, pspy.rs
│       └── (25+ other modules)
├── system_hardening.rs
│   └── system_hardening/
│       ├── configs.rs, install_tools.rs, lpe_modules.rs, memory_only.rs
│       ├── mounts.rs, package_cleanup.rs, packages.rs, passwords.rs
│       ├── programs.rs, schedulers.rs, services.rs, sessions.rs
│       ├── shell_profiles.rs, temp_cleanup.rs, user_perms.rs
├── service_restore.rs
│   └── service_restore/
│       ├── distro.rs, dovecot.rs, opencart.rs
│       ├── postfix.rs, prestashop.rs, splunk.rs, webserver.rs
├── router.rs                       (VyOS lockdown script runner)
├── score_check.rs
├── tools.rs + tools/
├── wizards.rs + wizards/
├── tui.rs
└── tui/
    ├── app.rs          (App state, event loop, job wiring, chrome)
    ├── app/views.rs + app/views/   (one module per tab + modals; job_tab.rs shared by the step tabs)
    ├── confirm.rs, jobs.rs, text.rs, widgets.rs   (press-twice gate, job runner, sanitize, shared widgets)
    ├── dashboard.rs, tools_view.rs
    ├── logs.rs
    └── logs/           (dashboard.rs, pane.rs, preserve.rs, tail.rs: tailing, journal, preserved copies)
```

Every module exposes `run(&DefenderContext, ...) -> core::Result`. Detection logic is a pure
function over `&str` / `&Path`, unit-tested against fixtures; `run()` handles the system
interaction around it — that split keeps coverage high without root.

### Documentation

Every module has a `//!` header explaining the technique or detection method.
`missing_docs` is enabled crate-wide; CI fails on a gap.

```sh
cargo doc --no-deps --open
```

Rustdoc is published automatically to GitHub Pages on push to `main`.

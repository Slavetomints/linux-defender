use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Local;

use super::tail::open_log;

/// Root directory under which snapshots and live log copies are stored.
const BASE: &str = "/etc/linux-defender/logs";

pub struct PreserveConfig {
    pub snapshot_dir: PathBuf,
    pub live_dir: PathBuf,
}

/// The name a source's copies are stored under: its full path flattened, so
/// `/var/log/nginx/error.log` and `/var/log/apache2/error.log` can't collide.
pub fn preserved_name(source_path: &str) -> String {
    let name = source_path.trim_start_matches('/').replace('/', "_");
    if name.is_empty() {
        "log".to_string()
    } else {
        name
    }
}

impl PreserveConfig {
    pub fn live_path_for(&self, source_path: &str) -> PathBuf {
        self.live_dir.join(preserved_name(source_path))
    }
}

/// Create `dir` (and parents) owner-only, and tighten it if it already existed.
fn private_dir(dir: &Path) {
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

/// Create a new owner-only file at `dest`, never through a symlink.
fn private_file(dest: &Path, append: bool) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    if append {
        opts.create(true).append(true);
    } else {
        opts.create_new(true).write(true);
    }
    opts.open(dest)
}

/// Copy the log at `src` to `dest`, refusing anything `open_log` refuses
/// (symlinks, FIFOs, hard links), so a planted FIFO can't hang startup.
fn snapshot(src: &Path, dest: &Path) -> io::Result<u64> {
    let mut from = open_log(src)?;
    let mut to = private_file(dest, false)?;
    io::copy(&mut from, &mut to)
}

/// Create the preservation directory, snapshot existing logs, and lock the
/// live directory append-only so an attacker cannot truncate our copies.
///
/// Everything under `BASE` is owner-only: the copies hold auth and web logs
/// that are themselves not world-readable.
///
/// Silently skips operations that fail (e.g. insufficient permissions): the
/// tool is still usable without root, it just cannot protect the log copies.
pub fn setup(sources: &[&str]) -> PreserveConfig {
    let ts = Local::now().format("%Y-%m-%dT%H-%M-%S").to_string();
    let base = PathBuf::from(BASE);
    let snapshot_dir = base.join("snapshots").join(&ts);
    let live_dir = base.join("live");

    private_dir(&base);
    private_dir(&base.join("snapshots"));
    private_dir(&snapshot_dir);
    private_dir(&live_dir);

    let sources: BTreeSet<&str> = sources.iter().copied().collect();

    for src in &sources {
        let _ = snapshot(Path::new(src), &snapshot_dir.join(preserved_name(src)));
    }

    for src in &sources {
        let live = live_dir.join(preserved_name(src));
        if private_file(&live, true).is_ok() {
            // chattr +a: append-only; even root cannot truncate.
            let _ = Command::new("chattr")
                .args(["+a", &live.to_string_lossy()])
                .status();
        }
    }
    let _ = Command::new("chattr")
        .args(["+a", &live_dir.to_string_lossy()])
        .status();

    PreserveConfig {
        snapshot_dir,
        live_dir,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_file_names_in_different_dirs_do_not_collide() {
        assert_eq!(
            preserved_name("/var/log/nginx/error.log"),
            "var_log_nginx_error.log"
        );
        assert_ne!(
            preserved_name("/var/log/nginx/error.log"),
            preserved_name("/var/log/apache2/error.log")
        );
    }

    #[test]
    fn snapshots_are_owner_only_and_refuse_fifos() {
        let dir = tempfile::TempDir::new().unwrap();
        let src = dir.path().join("auth.log");
        fs::write(&src, "line\n").unwrap();
        let dest = dir.path().join("copy");
        snapshot(&src, &dest).unwrap();
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let fifo = dir.path().join("fifo.log");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path for the call's duration.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(snapshot(&fifo, &dir.path().join("fifo-copy")).is_err());
    }
}

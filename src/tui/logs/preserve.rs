use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Local;

use super::tail::open_log;

/// Escapes log bytes so a preserved copy is safe to `cat` but loses nothing.
///
/// A log line is attacker-controlled: printed raw to a terminal, escape
/// sequences in it can retitle the window, hide lines or worse. Control
/// bytes (except tab and newline), DEL and the UTF-8 C1 controls become
/// `\xNN`, and `\` becomes `\\`, so the encoding is reversible:
/// `printf '%b' "$(cat copy)"` gives back the original bytes. Everything
/// else, including invalid UTF-8, is copied as is.
#[derive(Default)]
pub(crate) struct Escaper {
    /// The last chunk ended in 0xC2, which starts a C1 control if 0x80..=0x9F follows.
    pending_c2: bool,
}

impl Escaper {
    /// Escape `bytes` into `out`. Chunks may split anywhere.
    pub(crate) fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        for &b in bytes {
            if std::mem::take(&mut self.pending_c2) {
                if (0x80..=0x9f).contains(&b) {
                    push_hex(out, 0xc2);
                    push_hex(out, b);
                    continue;
                }
                out.push(0xc2);
            }
            match b {
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\t' | b'\n' => out.push(b),
                0x00..=0x1f | 0x7f => push_hex(out, b),
                0xc2 => self.pending_c2 = true,
                _ => out.push(b),
            }
        }
    }

    /// Flush a 0xC2 held back at the end of the input.
    pub(crate) fn finish(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.pending_c2) {
            out.push(0xc2);
        }
    }
}

/// Append `\xNN` for `b`.
fn push_hex(out: &mut Vec<u8>, b: u8) {
    out.extend_from_slice(format!("\\x{b:02x}").as_bytes());
}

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
    use std::io::{Read, Write};
    let mut from = open_log(src)?;
    let mut to = io::BufWriter::new(private_file(dest, false)?);
    let mut esc = Escaper::default();
    let (mut buf, mut out) = (vec![0u8; 64 * 1024], Vec::new());
    let mut total = 0u64;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total += n as u64;
        out.clear();
        esc.feed(&buf[..n], &mut out);
        to.write_all(&out)?;
    }
    out.clear();
    esc.finish(&mut out);
    to.write_all(&out)?;
    to.flush()?;
    Ok(total)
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

    /// Decode what [`Escaper`] wrote, the way `printf '%b'` does.
    fn unescape(s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < s.len() {
            if s[i] == b'\\' && s.get(i + 1) == Some(&b'\\') {
                out.push(b'\\');
                i += 2;
            } else if s[i] == b'\\' && s.get(i + 1) == Some(&b'x') {
                let hex = std::str::from_utf8(&s[i + 2..i + 4]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 4;
            } else {
                out.push(s[i]);
                i += 1;
            }
        }
        out
    }

    #[test]
    fn escaping_is_terminal_safe_and_reversible_across_chunks() {
        let raw: &[u8] = b"ok \x1b]0;pwned\x07 \\x41 lit \xc2\x9b2J \xc2\xa9 \xff\x00\r\ttab\nnext";
        for split in 0..=raw.len() {
            let mut esc = Escaper::default();
            let mut out = Vec::new();
            esc.feed(&raw[..split], &mut out);
            esc.feed(&raw[split..], &mut out);
            esc.finish(&mut out);
            assert!(
                !out.iter()
                    .any(|&b| b < 0x20 && b != b'\t' && b != b'\n' || b == 0x7f),
                "control byte left in at split {split}"
            );
            assert!(
                !out.windows(2)
                    .any(|w| w[0] == 0xc2 && (0x80..=0x9f).contains(&w[1]))
            );
            assert_eq!(unescape(&out), raw, "split {split}");
        }
    }

    #[test]
    fn snapshots_are_escaped() {
        let dir = tempfile::TempDir::new().unwrap();
        let src = dir.path().join("auth.log");
        fs::write(&src, b"a\x1b[2Jb\n").unwrap();
        let dest = dir.path().join("copy");
        assert_eq!(snapshot(&src, &dest).unwrap(), 7, "counts source bytes");
        assert_eq!(fs::read(&dest).unwrap(), b"a\\x1b[2Jb\n");
    }
}

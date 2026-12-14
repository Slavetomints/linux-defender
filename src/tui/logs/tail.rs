use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use crate::tui::text::sanitize;

/// How often the tail looks for new data when the file is idle.
const POLL: Duration = Duration::from_millis(200);
/// How long a rotated-away file is still read after the new one appears.
/// logrotate renames and creates the new file before its postrotate HUP, so
/// the daemon keeps writing to the old inode for a moment.
const ROTATE_GRACE: Duration = Duration::from_secs(5);
/// A "line" with no newline after this many bytes is emitted anyway, so a
/// writer that never ends its line can't grow memory without bound.
const MAX_LINE: usize = 64 * 1024;

/// Open a log file for reading without trusting what is at `path`.
///
/// Log directories are often owned by the daemon that writes them (splunk,
/// www-data), and this runs as root. A symlink or hard link planted there
/// would make root read any file into the pane and the preserved copy, and a
/// FIFO would block forever. So: no symlink anywhere in the path (each
/// component opened with `O_NOFOLLOW`, see [`open_no_symlinks`]), no blocking
/// open (`O_NONBLOCK`), only a regular file, and no extra hard links.
pub(crate) fn open_log(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let file = open_no_symlinks(path, libc::O_RDONLY | libc::O_NONBLOCK)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.nlink() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "has more than one hard link",
        ));
    }
    Ok(file)
}

/// An `InvalidInput` error with `msg`.
fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

/// Open `path` with `flags` without following a symlink at any step.
///
/// Each directory is opened with `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW)`
/// relative to the one before, and the file itself relative to its
/// directory. A symlinked directory (`/var/log/nginx -> /root`) fails with
/// `ENOTDIR`, and since every step holds the directory it found, swapping a
/// component after it is checked changes nothing. `..` is refused.
fn open_no_symlinks(path: &Path, flags: libc::c_int) -> io::Result<File> {
    use std::os::fd::OwnedFd;
    use std::path::Component;
    let components: Vec<Component> = path.components().collect();
    let Some((Component::Normal(file_name), dirs)) = components.split_last() else {
        return Err(invalid("not a file path"));
    };
    let mut dir: Option<OwnedFd> = None;
    for c in dirs {
        let name = match c {
            Component::RootDir => std::ffi::OsStr::new("/"),
            Component::Normal(n) => n,
            Component::CurDir => continue,
            _ => return Err(invalid("path contains '..'")),
        };
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        dir = Some(openat(dir.as_ref(), name, flags)?);
    }
    let fd = openat(
        dir.as_ref(),
        file_name,
        flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    Ok(File::from(fd))
}

/// `openat(2)` relative to `dir`, or to the working directory if `None`.
fn openat(
    dir: Option<&std::os::fd::OwnedFd>,
    name: &std::ffi::OsStr,
    flags: libc::c_int,
) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| invalid("NUL in path"))?;
    let dirfd = dir.map_or(libc::AT_FDCWD, |d| d.as_raw_fd());
    // SAFETY: `name` is NUL-terminated and outlives the call; `dirfd` is
    // AT_FDCWD or a descriptor `dir` keeps open for the call's duration.
    let fd = unsafe { libc::openat(dirfd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat just returned `fd`; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Spawn a background thread that tails `path` and sends each new line to
/// every sender in `sinks` (one per pane showing this file).
/// If `preserve_path` is Some, each raw line is also appended there.
pub fn spawn_tail(
    path: impl Into<PathBuf>,
    sinks: Vec<Sender<String>>,
    preserve_path: Option<PathBuf>,
) {
    let path = path.into();
    std::thread::Builder::new()
        .name(format!("tail:{}", path.display()))
        .spawn(move || tail_loop(&path, sinks, preserve_path))
        .ok();
}

/// Spawn a background thread that follows the systemd journal
/// (`journalctl -f`) and sends each new entry to every sender in `sinks`.
///
/// Boxes without rsyslog (Debian 12's default) have no /var/log/syslog, so the
/// journal is the only place their system log can be watched. It is not
/// copied to the preserve directory: journald keeps it itself.
pub fn spawn_journal(sinks: Vec<Sender<String>>) {
    std::thread::Builder::new()
        .name("tail:journal".to_string())
        .spawn(move || journal_loop(sinks))
        .ok();
}

/// Run `journalctl -f` and fan its lines out until it exits or every pane is gone.
fn journal_loop(mut sinks: Vec<Sender<String>>) {
    use std::process::{Command, Stdio};
    let Some(bin) = super::pane::JOURNALCTL
        .iter()
        .find(|p| Path::new(p).exists())
    else {
        return;
    };
    let mut child = match Command::new(bin)
        .args(["-f", "-n", "0", "-o", "short-iso", "--no-pager", "-q"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            send_all(
                &mut sinks,
                &sanitize(&format!("[linux-defender] journalctl failed: {e}")),
            );
            return;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        return;
    };
    let mut reader = BufReader::new(stdout);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let line = String::from_utf8_lossy(&raw);
                if !send_all(&mut sinks, &sanitize(line.trim_end_matches(['\n', '\r']))) {
                    break;
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    send_all(&mut sinks, "[linux-defender] journalctl exited");
}

/// A log file being read, plus the bytes of a line not yet finished.
struct LineReader {
    /// The open log file.
    inner: BufReader<File>,
    /// Bytes of a line whose newline hasn't been written yet.
    pending: Vec<u8>,
}

impl LineReader {
    /// Read `file` from its current offset.
    fn new(file: File) -> Self {
        Self {
            inner: BufReader::new(file),
            pending: Vec::new(),
        }
    }

    /// Append every complete line available now to `out`. A partial line at
    /// EOF stays in `pending` until its newline arrives.
    fn read_lines(&mut self, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        loop {
            // Bytes, not read_line: one invalid UTF-8 byte (binary junk, a
            // Latin-1 username) made read_line fail and ended the tail.
            if self.inner.read_until(b'\n', &mut self.pending)? == 0 {
                return Ok(());
            }
            if self.pending.last() == Some(&b'\n') {
                self.pending.pop();
                if self.pending.last() == Some(&b'\r') {
                    self.pending.pop();
                }
                out.push(std::mem::take(&mut self.pending));
            } else if self.pending.len() >= MAX_LINE {
                out.push(std::mem::take(&mut self.pending));
            }
        }
    }

    /// Emit whatever partial line is left (the file is being abandoned).
    fn flush(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.pending.is_empty() {
            out.push(std::mem::take(&mut self.pending));
        }
    }
}

/// What happened to the file at the tailed path since the last poll.
enum Rotation {
    /// Nothing; keep reading.
    None,
    /// Same file, shorter than our offset (copytruncate).
    Truncated,
    /// A different file now sits at the path (logrotate's rename + create).
    Replaced,
}

/// Compare the open file with what is at `path` now.
fn rotation(reader: &mut LineReader, path: &Path) -> Rotation {
    use std::os::unix::fs::MetadataExt;
    // symlink_metadata: a symlink swapped in at `path` counts as a new file,
    // which `open_log` then refuses.
    let Ok(on_disk) = std::fs::symlink_metadata(path) else {
        return Rotation::None;
    };
    let Ok(open) = reader.inner.get_ref().metadata() else {
        return Rotation::Replaced;
    };
    if open.ino() != on_disk.ino() || open.dev() != on_disk.dev() {
        return Rotation::Replaced;
    }
    if reader
        .inner
        .stream_position()
        .is_ok_and(|pos| pos > on_disk.len())
    {
        Rotation::Truncated
    } else {
        Rotation::None
    }
}

/// Open the preserved copy: append-only, owner-only, never through a symlink.
fn open_preserve(path: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()
}

/// Send `msg` to every live sink, dropping sinks whose pane is gone.
/// Returns false once no sink is left.
fn send_all(sinks: &mut Vec<Sender<String>>, msg: &str) -> bool {
    sinks.retain(|tx| tx.send(msg.to_string()).is_ok());
    !sinks.is_empty()
}

/// Background loop that reads new lines from `path` and fans them out.
fn tail_loop(path: &Path, mut sinks: Vec<Sender<String>>, preserve_path: Option<PathBuf>) {
    let mut current = match open_log(path) {
        Ok(mut f) => {
            if f.seek(SeekFrom::End(0)).is_err() {
                return;
            }
            LineReader::new(f)
        }
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                send_all(&mut sinks, &refusal(path, &e));
            }
            return;
        }
    };
    let mut preserve = preserve_path.as_deref().and_then(open_preserve);
    // The rotated-away file, still drained for ROTATE_GRACE.
    let mut old: Option<(LineReader, Instant)> = None;
    // Last refusal shown, so a planted symlink is reported once, not every poll.
    let mut last_refusal: Option<String> = None;

    loop {
        let mut lines = Vec::new();
        if let Some((reader, since)) = &mut old {
            let failed = reader.read_lines(&mut lines).is_err();
            if failed || since.elapsed() >= ROTATE_GRACE {
                reader.flush(&mut lines);
                old = None;
            }
        }
        if current.read_lines(&mut lines).is_err() {
            break;
        }

        if lines.is_empty() {
            std::thread::sleep(POLL);
            match rotation(&mut current, path) {
                Rotation::None => {}
                Rotation::Truncated => {
                    current.pending.clear();
                    if current.inner.seek(SeekFrom::Start(0)).is_err() {
                        break;
                    }
                }
                Rotation::Replaced => match open_log(path) {
                    Ok(f) => {
                        last_refusal = None;
                        let prev = std::mem::replace(&mut current, LineReader::new(f));
                        if let Some((mut older, _)) = old.take() {
                            let _ = older.read_lines(&mut lines);
                            older.flush(&mut lines);
                        }
                        old = Some((prev, Instant::now()));
                    }
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        let msg = refusal(path, &e);
                        if last_refusal.as_deref() != Some(msg.as_str()) {
                            if !send_all(&mut sinks, &msg) {
                                break;
                            }
                            last_refusal = Some(msg);
                        }
                    }
                    Err(_) => {}
                },
            }
            if lines.is_empty() {
                continue;
            }
        }

        for raw in lines {
            // The preserved copy is evidence: escaped reversibly, so it is
            // safe to cat and still decodes to the exact bytes written.
            if let Some(pf) = &mut preserve {
                let mut out = Vec::with_capacity(raw.len() + 1);
                let mut esc = super::preserve::Escaper::default();
                esc.feed(&raw, &mut out);
                esc.finish(&mut out);
                out.push(b'\n');
                let _ = pf.write_all(&out);
            }
            if !send_all(&mut sinks, &sanitize(&String::from_utf8_lossy(&raw))) {
                return;
            }
        }
    }
}

/// The notice shown in the pane when the file at `path` is refused.
fn refusal(path: &Path, e: &io::Error) -> String {
    sanitize(&format!(
        "[linux-defender] not following {}: {} (possible tampering)",
        path.display(),
        e
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn recv_until(rx: &mpsc::Receiver<String>, want: &str) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
                let done = line.contains(want);
                seen.push(line);
                if done {
                    return seen;
                }
            }
        }
        panic!("never saw {want:?}; got {seen:?}");
    }

    fn append(path: &Path, bytes: &[u8]) {
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(bytes).unwrap();
    }

    fn start(path: &Path) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel();
        spawn_tail(path, vec![tx], None);
        std::thread::sleep(Duration::from_millis(300));
        rx
    }

    #[test]
    fn survives_invalid_utf8_and_rename_rotation() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, "old\n").unwrap();
        let rx = start(&log);

        append(&log, b"bad \xff byte\nafter bad\n");
        recv_until(&rx, "after bad");

        // logrotate default: rename away, create a fresh file.
        std::fs::rename(&log, dir.path().join("auth.log.1")).unwrap();
        std::fs::write(&log, "after rotation\n").unwrap();
        recv_until(&rx, "after rotation");
    }

    #[test]
    fn lines_written_to_the_old_file_after_rotation_are_kept() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("auth.log");
        let rotated = dir.path().join("auth.log.1");
        std::fs::write(&log, "").unwrap();
        let rx = start(&log);

        std::fs::rename(&log, &rotated).unwrap();
        std::fs::write(&log, "").unwrap();
        std::thread::sleep(Duration::from_millis(600));
        // The daemon hasn't had its HUP yet and still writes the old inode.
        append(&rotated, b"late write\n");
        recv_until(&rx, "late write");
    }

    #[test]
    fn partial_lines_are_joined() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("splunkd.log");
        std::fs::write(&log, "").unwrap();
        let rx = start(&log);

        append(&log, b"first half ");
        std::thread::sleep(Duration::from_millis(500));
        append(&log, b"second half\n");
        let seen = recv_until(&rx, "second half");
        assert_eq!(seen.last().unwrap(), "first half second half");
    }

    #[test]
    fn control_characters_never_reach_the_pane() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, "").unwrap();
        let rx = start(&log);

        append(&log, b"x \x1b]52;c;cHduZWQ=\x07 y\n");
        let seen = recv_until(&rx, "y");
        assert_eq!(seen.last().unwrap(), "x  y");
    }

    #[test]
    fn refuses_symlinks_fifos_and_hard_links() {
        let dir = tempfile::TempDir::new().unwrap();
        let secret = dir.path().join("shadow");
        std::fs::write(&secret, "root:hash\n").unwrap();

        let link = dir.path().join("sym.log");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(open_log(&link).is_err());

        let hard = dir.path().join("hard.log");
        std::fs::hard_link(&secret, &hard).unwrap();
        assert!(open_log(&hard).is_err());

        let fifo = dir.path().join("fifo.log");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path for the call's duration.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(open_log(&fifo).is_err());
    }

    #[test]
    fn refuses_a_symlinked_directory_anywhere_in_the_path() {
        let dir = tempfile::TempDir::new().unwrap();
        let private = dir.path().join("root");
        std::fs::create_dir(&private).unwrap();
        std::fs::write(private.join("app.log"), "secret\n").unwrap();
        // A daemon-owned log dir swapped for a link to somewhere private.
        let logs = dir.path().join("logs");
        std::os::unix::fs::symlink(&private, &logs).unwrap();
        assert!(open_log(&logs.join("app.log")).is_err());
        assert!(open_log(&private.join("app.log")).is_ok());
        assert!(open_log(&dir.path().join("logs/../root/app.log")).is_err());
    }

    #[test]
    fn a_symlink_swapped_in_is_reported_not_read() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = dir.path().join("splunkd.log");
        let secret = dir.path().join("shadow");
        std::fs::write(&secret, "root:hash\n").unwrap();
        std::fs::write(&log, "").unwrap();
        let rx = start(&log);

        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(&secret, &log).unwrap();
        let seen = recv_until(&rx, "not following");
        assert!(seen.iter().all(|l| !l.contains("root:hash")), "{seen:?}");
    }
}

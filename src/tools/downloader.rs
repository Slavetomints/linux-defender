/// Tool download, SHA256 verification, and installation.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::core::{DefenderError, Result};

/// Directory where per-tool SHA256 hashes are stored.
pub const HASH_DIR: &str = "/etc/linux-defender/tool-hashes";
/// Directory where tools are installed.
pub const INSTALL_DIR: &str = "/usr/local/bin";

/// How a downloaded binary is installed.
#[derive(Debug, Clone, Copy)]
pub enum InstallMethod {
    /// Copy to `INSTALL_DIR/<name>` and chmod 755.
    Binary,
    /// Run `dpkg -i` on the downloaded bytes; the package owns the final path.
    Deb {
        /// Absolute path of the binary the package installs (for existence checks).
        installed_path: &'static str,
    },
}

/// Metadata describing a downloadable tool.
#[derive(Debug, Clone)]
pub struct ToolDef {
    /// Short identifier, used as the filename.
    pub name: &'static str,
    /// One-line description shown in the Tools tab.
    pub description: &'static str,
    /// Primary download URL.
    pub url: &'static str,
    /// Fallback URLs tried in order if the primary fails.
    pub mirrors: &'static [&'static str],
    /// SHA256 pinned at build time; `None` = no compile-time pin.
    pub known_sha256: Option<&'static str>,
    /// How to install the downloaded bytes.
    pub install: InstallMethod,
}

impl ToolDef {
    /// Absolute path of the installed binary (for existence checks).
    pub fn install_path(&self) -> PathBuf {
        match self.install {
            InstallMethod::Binary => Path::new(INSTALL_DIR).join(self.name),
            InstallMethod::Deb { installed_path } => PathBuf::from(installed_path),
        }
    }
}

/// Result of a successful download-and-install.
pub struct DownloadResult {
    /// Tool name.
    pub tool: &'static str,
    /// Installed path.
    pub path: PathBuf,
    /// SHA256 of the downloaded bytes.
    pub sha256: String,
    /// `true` if the new hash differs from the previously stored hash.
    pub hash_changed: bool,
    /// `true` if no stored hash existed before this download.
    pub hash_new: bool,
}

/// Download `tool`, verify its SHA256 (trust-on-first-use), and install it.
pub fn download(tool: &ToolDef) -> Result<DownloadResult> {
    let dest = Path::new(INSTALL_DIR).join(tool.name); // used by InstallMethod::Binary

    let mut bytes: Option<Vec<u8>> = None;
    let mut last_err = String::new();

    for url in std::iter::once(tool.url).chain(tool.mirrors.iter().copied()) {
        match fetch_bytes(url) {
            Ok(b) => {
                bytes = Some(b);
                break;
            }
            Err(e) => last_err = e,
        }
    }

    let bytes = bytes.ok_or_else(|| {
        DefenderError::Command(format!("failed to download {}: {}", tool.name, last_err))
    })?;

    let sha256 = hex_sha256(&bytes);

    let _ = std::fs::create_dir_all(HASH_DIR);
    let hash_file = Path::new(HASH_DIR).join(format!("{}.sha256", tool.name));
    let stored = std::fs::read_to_string(&hash_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Verify BEFORE anything touches disk: this binary is about to be
    // installed root-owned and executable in /usr/local/bin.
    let skip = std::env::var_os(SKIP_HASH_CHECK_ENV).is_some();
    if let Err(reason) = verify_hash(tool.known_sha256, stored.as_deref(), &sha256)
        && !skip
    {
        return Err(DefenderError::Command(format!(
            "refusing to install {}: {reason}. Nothing was written. If you have verified \
             the new file yourself, re-run with {SKIP_HASH_CHECK_ENV}=1.",
            tool.name
        )));
    }

    let hash_new = stored.is_none();
    let hash_changed = stored.as_deref().is_some_and(|s| s != sha256);

    std::fs::write(&hash_file, &sha256)?;

    let installed_path = match tool.install {
        InstallMethod::Binary => {
            std::fs::write(&dest, &bytes)?;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
            dest
        }
        InstallMethod::Deb { installed_path } => {
            let package = verified_package_file(&std::env::temp_dir(), tool.name, &bytes, &sha256)?;
            let status = Command::new("dpkg")
                .arg("-i")
                .arg(package.path())
                .status()
                .map_err(|e| DefenderError::Command(format!("dpkg not found: {e}")))?;
            // Dropping the handle removes the file.
            drop(package);
            if !status.success() {
                return Err(DefenderError::Command(format!(
                    "dpkg -i exited with status {}",
                    status
                )));
            }
            PathBuf::from(installed_path)
        }
    };

    Ok(DownloadResult {
        tool: tool.name,
        path: installed_path,
        sha256,
        hash_changed,
        hash_new,
    })
}

/// Set to any value to install a download whose hash does not match. For the
/// case where upstream legitimately changed and the operator has checked it.
pub const SKIP_HASH_CHECK_ENV: &str = "LINUX_DEFENDER_SKIP_HASH_CHECK";

/// Decide whether a download with digest `actual` may be installed.
///
/// A tool with a pinned hash must match the pin. A tool without one is
/// trust-on-first-use: it must match the hash recorded the first time it was
/// downloaded on this box.
pub fn verify_hash(
    pinned: Option<&str>,
    stored: Option<&str>,
    actual: &str,
) -> std::result::Result<(), String> {
    if let Some(pin) = pinned {
        return if pin.eq_ignore_ascii_case(actual) {
            Ok(())
        } else {
            Err(format!("SHA-256 {actual} does not match the pinned {pin}"))
        };
    }
    match stored {
        Some(prev) if !prev.eq_ignore_ascii_case(actual) => Err(format!(
            "SHA-256 {actual} differs from the {prev} recorded on first download"
        )),
        _ => Ok(()),
    }
}

/// Return `true` if `name` is already present in `INSTALL_DIR`.
pub fn is_installed(name: &str) -> bool {
    Path::new(INSTALL_DIR).join(name).exists()
}

/// Read the stored SHA256 for `name`, if any.
pub fn stored_sha256(name: &str) -> Option<String> {
    let p = Path::new(HASH_DIR).join(format!("{}.sha256", name));
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

/// Write a downloaded package into `dir` for `dpkg -i`, and confirm the file
/// on disk still hashes to `sha256` (the digest already verified in memory).
///
/// The file gets a random name, is created exclusively with mode 0600, and
/// is removed when the returned handle drops. The old fixed name
/// (`/tmp/linux-defender-<tool>.deb`) let a local user pre-create the file,
/// or a symlink, and swap its contents between root's write and dpkg's read.
fn verified_package_file(
    dir: &Path,
    tool: &str,
    bytes: &[u8],
    sha256: &str,
) -> Result<tempfile::NamedTempFile> {
    use std::io::Write;
    let mut file = tempfile::Builder::new()
        .prefix(&format!("linux-defender-{tool}-"))
        .suffix(".deb")
        .tempfile_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    let on_disk = hex_sha256(&std::fs::read(file.path())?);
    if !on_disk.eq_ignore_ascii_case(sha256) {
        return Err(DefenderError::Command(format!(
            "{} changed between download and install (sha256 {on_disk}, expected {sha256}); \
             not installing",
            file.path().display()
        )));
    }
    Ok(file)
}

/// Download a release artifact pinned by SHA-256 and return its bytes,
/// trying each of `urls` in turn. Anything that does not hash to `sha256`
/// is refused, whatever URL it came from; there is no trust-on-first-use
/// and no skip switch here, because these artifacts get unpacked over a
/// scored service.
pub fn fetch_pinned(urls: &[&str], sha256: &str, max_secs: u32) -> Result<Vec<u8>> {
    let mut errors = Vec::new();
    for url in urls {
        match fetch_bytes_within(url, max_secs) {
            Ok(bytes) => {
                let got = hex_sha256(&bytes);
                if got.eq_ignore_ascii_case(sha256) {
                    return Ok(bytes);
                }
                errors.push(format!("{url}: sha256 {got}, pinned {sha256}"));
            }
            Err(e) => errors.push(format!("{url}: {}", e.trim())),
        }
    }
    Err(DefenderError::Command(format!(
        "no verified download: {}",
        errors.join("; ")
    )))
}

/// Compute a SHA-256 hex digest of `bytes`.
fn hex_sha256(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

/// Fetch the bytes at `url` using `curl`, returning an error string on failure.
fn fetch_bytes(url: &str) -> std::result::Result<Vec<u8>, String> {
    fetch_bytes_within(url, 30)
}

/// Download `url` with curl (wget as fallback), allowing `max_secs` for the
/// whole transfer.
fn fetch_bytes_within(url: &str, max_secs: u32) -> std::result::Result<Vec<u8>, String> {
    let max = max_secs.to_string();
    let curl = Command::new("curl")
        .args(["-fsSL", "--max-time", &max, "-o", "-", url])
        .output();

    if let Ok(out) = curl
        && out.status.success()
    {
        return Ok(out.stdout);
    }

    let wget = Command::new("wget")
        .args(["-qO-", &format!("--timeout={max}"), url])
        .output()
        .map_err(|e| e.to_string())?;

    if wget.status.success() {
        Ok(wget.stdout)
    } else {
        Err(String::from_utf8_lossy(&wget.stderr).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_planted_package_name_is_never_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        // What a local user could pre-create under the old fixed name.
        let planted = dir.path().join("linux-defender-paranoia.deb");
        std::fs::write(&planted, b"evil").unwrap();

        let bytes = b"real package bytes";
        let file =
            verified_package_file(dir.path(), "paranoia", bytes, &hex_sha256(bytes)).unwrap();
        assert_ne!(file.path(), planted);
        assert_eq!(std::fs::read(&planted).unwrap(), b"evil", "left alone");
        assert_eq!(std::fs::read(file.path()).unwrap(), bytes);
        let mode = std::fs::metadata(file.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let path = file.path().to_path_buf();
        drop(file);
        assert!(!path.exists(), "removed after install");
    }

    #[test]
    fn a_package_that_does_not_hash_to_the_verified_digest_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let wrong = hex_sha256(b"something else");
        assert!(verified_package_file(dir.path(), "paranoia", b"bytes", &wrong).is_err());
    }

    #[test]
    fn pinned_hash_must_match() {
        assert!(verify_hash(Some("abc"), None, "abc").is_ok());
        assert!(verify_hash(Some("ABC"), None, "abc").is_ok());
        assert!(verify_hash(Some("abc"), None, "def").is_err());
        // A pin wins over whatever was stored earlier.
        assert!(verify_hash(Some("abc"), Some("def"), "def").is_err());
    }

    #[test]
    fn unpinned_tools_are_trust_on_first_use() {
        assert!(verify_hash(None, None, "abc").is_ok());
        assert!(verify_hash(None, Some("abc"), "abc").is_ok());
        assert!(verify_hash(None, Some("abc"), "def").is_err());
    }
}

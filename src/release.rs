//! Fetching and verifying noissh release archives for upgrades.
//!
//! A release archive (`noissh-<target>.tar.gz`) is trusted only with a valid
//! minisign signature (`.minisig`) from the release-signing key pinned in this
//! binary ([`RELEASE_SIGNING_KEY`]). The key is not hosted next to the
//! archives, so whoever can change the release assets (or the download path)
//! can't make an upgrade accept a different binary. The signature's trusted
//! comment names the version and the asset (`noissh v0.9.0
//! noissh-x86_64-unknown-linux-gnu.tar.gz`), so a valid signature for another
//! platform or another version can't be swapped in either; downgrades are
//! refused separately (see [`check_not_older`]).
//!
//! Downloads use `curl` (as the installer does): integrity comes from the
//! signature, not from the transport.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The release-signing public key (minisign, base64 key line), pinned at build
/// time. `None` in a build made without one: such a build can't verify
/// releases, so it refuses to upgrade anything (install manually instead).
/// Set by the maintainer; see CONTRIBUTING.md, "Release signing".
pub const RELEASE_SIGNING_KEY: Option<&str> = None;

/// Where releases are published.
pub const DEFAULT_RELEASE_BASE: &str = "https://github.com/gedigi/noissh/releases";

/// The release base URL: `$NOISSH_RELEASE_URL` (a mirror, or a local
/// `file://` directory) or GitHub. Changing it changes only where archives
/// come from; they must still carry a valid signature from the pinned key.
pub fn release_base() -> String {
    std::env::var("NOISSH_RELEASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASE_BASE.to_string())
}

/// The release target for an `uname -s` / `uname -m` pair, as named in release
/// assets; `None` for a platform without prebuilt releases.
pub fn target_triple(os: &str, arch: &str) -> Option<String> {
    let os_t = match os.trim() {
        "Linux" => "unknown-linux-gnu",
        "Darwin" => "apple-darwin",
        _ => return None,
    };
    let arch_t = match arch.trim() {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        _ => return None,
    };
    Some(format!("{arch_t}-{os_t}"))
}

/// This machine's release target.
pub fn local_target() -> Option<String> {
    let os = match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Darwin",
        other => other,
    };
    target_triple(os, std::env::consts::ARCH)
}

/// The archive name for a target.
pub fn asset_name(target: &str) -> String {
    format!("noissh-{target}.tar.gz")
}

/// The URL of `asset` in release `tag` (`v0.9.0`), or in the latest release.
pub fn asset_url(base: &str, tag: Option<&str>, asset: &str) -> String {
    let base = base.trim_end_matches('/');
    match tag {
        Some(t) => format!("{base}/download/{t}/{asset}"),
        None => format!("{base}/latest/download/{asset}"),
    }
}

/// The trusted comment a release signature carries for `asset` of `version`.
pub fn trusted_comment(version: &str, asset: &str) -> String {
    format!("noissh v{} {asset}", version.trim_start_matches('v'))
}

/// Verify `data` against the minisign signature `sig` with `pubkey` (base64
/// key line), and that the signature was made for `asset`. Returns the
/// signed version (without a leading `v`).
pub fn verify(data: &[u8], sig: &str, pubkey: &str, asset: &str) -> Result<String, String> {
    let pk = minisign_verify::PublicKey::from_base64(pubkey.trim())
        .map_err(|e| format!("bad release-signing key: {e}"))?;
    let sig =
        minisign_verify::Signature::decode(sig).map_err(|e| format!("malformed signature: {e}"))?;
    // Only the prehashed (current minisign) format; no legacy signatures.
    pk.verify(data, &sig, false)
        .map_err(|e| format!("signature check failed: {e}"))?;
    let tc = sig.trusted_comment();
    let mut parts = tc.split(' ');
    let (Some("noissh"), Some(ver), Some(signed_asset), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("unexpected signed comment {tc:?}"));
    };
    if signed_asset != asset {
        return Err(format!(
            "the signature is for {signed_asset}, not {asset} (wrong platform?)"
        ));
    }
    let ver = ver.strip_prefix('v').unwrap_or(ver);
    if ver.is_empty()
        || !ver.as_bytes()[0].is_ascii_digit()
        || !ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return Err(format!("unexpected version {ver:?} in the signature"));
    }
    Ok(ver.to_string())
}

/// `major.minor.patch` of a version string (missing or non-numeric parts 0).
pub fn version_triple(v: &str) -> (u64, u64, u64) {
    let core = v
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut it = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// Whether `a` is strictly older than `b`.
pub fn is_older(a: &str, b: &str) -> bool {
    version_triple(a) < version_triple(b)
}

/// Refuse a downgrade (an attacker able to serve an older, validly signed
/// release would otherwise roll a fixed bug back in), unless `allow` is set.
pub fn check_not_older(new: &str, current: &str, allow: bool) -> Result<(), String> {
    if is_older(new, current) && !allow {
        return Err(format!(
            "release v{new} is older than the installed v{current}; refusing to downgrade"
        ));
    }
    Ok(())
}

/// A private temporary directory, removed when dropped.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> std::io::Result<Self> {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let p = std::env::temp_dir().join(format!("noissh-{tag}-{name}"));
        crate::config::create_private_dir(&p)?;
        Ok(TempDir(p))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Download `url` to `dest` with curl (https, or file:// for a local mirror).
pub fn fetch(url: &str, dest: &Path) -> Result<(), String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--proto", "=https,file", "--retry", "2", "-o"])
        .arg(dest)
        .arg(url)
        .output()
        .map_err(|e| format!("can't run curl ({e}); install curl to download releases"))?;
    if out.status.success() {
        Ok(())
    } else {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("download of {url} failed: {why}"))
    }
}

/// A verified release archive, extracted.
pub struct Verified {
    /// The signed version (without `v`).
    pub version: String,
    /// The archive itself (for sending elsewhere).
    pub archive: PathBuf,
    /// The extracted `noisshd`.
    pub noisshd: PathBuf,
    /// The extracted `noissh`.
    pub noissh: PathBuf,
    /// Keeps the files alive.
    pub dir: TempDir,
}

/// Download the archive for `target` from release `tag` (or the latest),
/// verify its signature with `pubkey`, and extract it into a private
/// temporary directory. Nothing is extracted unless the signature checks out.
pub fn download_verified(
    base: &str,
    tag: Option<&str>,
    target: &str,
    pubkey: &str,
) -> Result<Verified, String> {
    let dir = TempDir::new("release").map_err(|e| format!("temporary directory: {e}"))?;
    let asset = asset_name(target);
    let archive = dir.path().join(&asset);
    let sig_path = dir.path().join(format!("{asset}.minisig"));
    let url = asset_url(base, tag, &asset);
    fetch(&url, &archive)?;
    fetch(&format!("{url}.minisig"), &sig_path).map_err(|e| {
        format!("{e}\n(releases before 0.9 carry no signature and can't be installed this way)")
    })?;
    let data = std::fs::read(&archive).map_err(|e| e.to_string())?;
    let sig = std::fs::read_to_string(&sig_path).map_err(|e| e.to_string())?;
    let version = verify(&data, &sig, pubkey, &asset)?;
    if let Some(t) = tag
        && t.trim_start_matches('v') != version
    {
        return Err(format!("asked for {t} but the signature says v{version}"));
    }
    let out = dir.path().join("x");
    extract(&archive, &out)?;
    Ok(Verified {
        version,
        archive,
        noisshd: out.join("noisshd"),
        noissh: out.join("noissh"),
        dir,
    })
}

/// Extract a verified archive (it must hold `noissh` and `noisshd` at its top
/// level, as the release workflow packs them).
pub fn extract(archive: &Path, into: &Path) -> Result<(), String> {
    crate::config::create_private_dir(into).map_err(|e| e.to_string())?;
    let out = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(into)
        .args(["noissh", "noisshd"])
        .output()
        .map_err(|e| format!("can't run tar: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "can't unpack the release: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// The pinned release-signing key, or why upgrades can't be verified.
pub fn pinned_key() -> Result<&'static str, String> {
    RELEASE_SIGNING_KEY.ok_or_else(|| {
        "this build has no release-signing key, so it can't verify a release; install the \
         new version manually (see the user guide, \"Upgrading\")"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testsign as sign;

    const ASSET: &str = "noissh-x86_64-unknown-linux-gnu.tar.gz";

    #[test]
    fn targets_follow_uname() {
        assert_eq!(
            target_triple("Linux", "x86_64").as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            target_triple("Linux", "aarch64").as_deref(),
            Some("aarch64-unknown-linux-gnu")
        );
        assert_eq!(
            target_triple("Darwin\n", "arm64\n").as_deref(),
            Some("aarch64-apple-darwin")
        );
        assert_eq!(target_triple("FreeBSD", "amd64"), None);
        assert_eq!(target_triple("Linux", "riscv64"), None);
    }

    #[test]
    fn urls_for_a_tag_and_for_latest() {
        let b = "https://github.com/gedigi/noissh/releases/";
        assert_eq!(
            asset_url(b, Some("v0.9.0"), ASSET),
            format!("https://github.com/gedigi/noissh/releases/download/v0.9.0/{ASSET}")
        );
        assert_eq!(
            asset_url(b, None, ASSET),
            format!("https://github.com/gedigi/noissh/releases/latest/download/{ASSET}")
        );
    }

    #[test]
    fn a_valid_signature_yields_its_version() {
        let k = sign::TestKey::new(1);
        let data = b"archive bytes";
        let sig = k.sign(data, &trusted_comment("0.9.0", ASSET));
        assert_eq!(verify(data, &sig, &k.public_b64(), ASSET).unwrap(), "0.9.0");
    }

    #[test]
    fn tampered_data_or_another_key_is_refused() {
        let k = sign::TestKey::new(1);
        let other = sign::TestKey::new(2);
        let sig = k.sign(b"archive bytes", &trusted_comment("0.9.0", ASSET));
        assert!(verify(b"archive bytez", &sig, &k.public_b64(), ASSET).is_err());
        assert!(verify(b"archive bytes", &sig, &other.public_b64(), ASSET).is_err());
    }

    #[test]
    fn a_signature_for_another_asset_is_refused() {
        let k = sign::TestKey::new(1);
        let sig = k.sign(
            b"x",
            &trusted_comment("0.9.0", "noissh-aarch64-apple-darwin.tar.gz"),
        );
        let err = verify(b"x", &sig, &k.public_b64(), ASSET).unwrap_err();
        assert!(err.contains("wrong platform"), "{err}");
    }

    #[test]
    fn an_edited_trusted_comment_is_refused() {
        // The trusted comment is covered by the global signature: changing
        // the version in it must break verification.
        let k = sign::TestKey::new(1);
        let sig = k.sign(b"x", &trusted_comment("0.9.0", ASSET));
        let forged = sig.replace("v0.9.0", "v9.9.9");
        assert!(verify(b"x", &forged, &k.public_b64(), ASSET).is_err());
    }

    #[test]
    fn downgrades_are_refused_unless_allowed() {
        assert!(check_not_older("0.7.0", "0.8.0", false).is_err());
        assert!(check_not_older("0.7.0", "0.8.0", true).is_ok());
        assert!(check_not_older("0.8.0", "0.8.0", false).is_ok());
        assert!(check_not_older("0.10.0", "0.9.3", false).is_ok());
    }

    #[test]
    fn download_verified_from_a_local_mirror() {
        // A file:// "release" signed with a test key: fetched, verified and
        // extracted with the same code as a real upgrade.
        let k = sign::TestKey::new(3);
        let tmp = TempDir::new("mirror-test").unwrap();
        let stage = tmp.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        for b in ["noissh", "noisshd"] {
            std::fs::write(stage.join(b), format!("#!/bin/sh\necho {b}\n")).unwrap();
        }
        let rel = tmp.path().join("download/v0.9.0");
        std::fs::create_dir_all(&rel).unwrap();
        let archive = rel.join(ASSET);
        let st = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .args(["noissh", "noisshd"])
            .status()
            .unwrap();
        assert!(st.success());
        let data = std::fs::read(&archive).unwrap();
        std::fs::write(
            rel.join(format!("{ASSET}.minisig")),
            k.sign(&data, &trusted_comment("0.9.0", ASSET)),
        )
        .unwrap();
        let base = format!("file://{}", tmp.path().display());
        let v = download_verified(
            &base,
            Some("v0.9.0"),
            "x86_64-unknown-linux-gnu",
            &k.public_b64(),
        )
        .unwrap();
        assert_eq!(v.version, "0.9.0");
        assert!(v.noisshd.exists() && v.noissh.exists());

        // The same archive under another key: nothing is extracted.
        let other = sign::TestKey::new(4);
        let err = download_verified(
            &base,
            Some("v0.9.0"),
            "x86_64-unknown-linux-gnu",
            &other.public_b64(),
        )
        .err()
        .unwrap();
        assert!(err.contains("signature"), "{err}");
    }
}

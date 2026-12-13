//! Codec capability (spec/protocol.md §3 step 3): what this jdvd can encode, decided once at start.
//! VP9 (libvpx) is always there on Linux and never on Windows, whose preview agent encodes H.264
//! only. VP8 is never offered, H.264 only if the OpenH264 file at `--openh264-path` hashes to the
//! pinned SHA-256. jdvd reads and hashes the file, never loads it.

use std::path::Path;

use jdv_proto::media::Codec;
use sha2::{Digest, Sha256};

/// SHA-256 of Cisco's `libopenh264-2.6.0-linux64.8.so`: the one Linux build jdvd accepts.
pub const OPENH264_SHA256: &str =
    "2f0cde7c6a6abcf5cae76942894ea42897fa677bce4ed6c91a24dd1b041d5f04";

/// SHA-256 of Cisco's `openh264-2.6.0-win64.dll`: the one Windows build jdvd accepts.
pub const OPENH264_SHA256_WIN64: &str =
    "2076cb5675ec6c1a4c70e7a2a322552f547b6eeed649d6dfcd9e02a543b24691";

/// The pin for the platform this jdvd is built for.
pub fn pinned() -> &'static str {
    if cfg!(windows) {
        OPENH264_SHA256_WIN64
    } else {
        OPENH264_SHA256
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    h264: bool,
    vp9: bool,
}

/// Whether this build's agent encodes VP9: not on Windows (H.264 only).
const VP9: bool = !cfg!(windows);

impl Capability {
    /// Run once at start. An unreadable or mismatching file means no H.264, never an error.
    pub fn detect(openh264_path: &Path, expected_sha256: &str) -> Self {
        let h264 = std::fs::read(openh264_path).is_ok_and(|bytes| {
            let digest = Sha256::digest(bytes);
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            hex.eq_ignore_ascii_case(expected_sha256)
        });
        Self { h264, vp9: VP9 }
    }

    /// A capability for tests, without an OpenH264 file: VP9 on every platform, as on a Linux host.
    #[cfg(test)]
    pub fn with_h264(h264: bool) -> Self {
        Self { h264, vp9: true }
    }

    /// This capability with VP9, whatever the platform, for tests.
    #[cfg(test)]
    pub fn with_vp9(self) -> Self {
        Self { vp9: true, ..self }
    }

    /// This capability without VP9, as on a Windows host, for tests.
    #[cfg(test)]
    pub fn without_vp9(self) -> Self {
        Self { vp9: false, ..self }
    }

    pub fn can_encode(&self, codec: Codec) -> bool {
        match codec {
            Codec::Vp9 => self.vp9,
            Codec::H264 => self.h264,
            Codec::Vp8 => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, body: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("jdvd-cap-{}-{name}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        p
    }

    fn sha_hex(body: &[u8]) -> String {
        Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn matching_hash_gives_h264() {
        let p = temp_file("ok", b"fake openh264");
        let c = Capability::detect(&p, &sha_hex(b"fake openh264"));
        std::fs::remove_file(&p).unwrap();
        assert!(c.can_encode(Codec::H264));
        assert_eq!(c.can_encode(Codec::Vp9), VP9);
        assert!(!c.can_encode(Codec::Vp8));
    }

    #[test]
    fn wrong_hash_gives_no_h264() {
        let p = temp_file("bad", b"fake openh264");
        let c = Capability::detect(&p, &sha_hex(b"something else"));
        std::fs::remove_file(&p).unwrap();
        assert!(!c.can_encode(Codec::H264));
        assert_eq!(c.can_encode(Codec::Vp9), VP9);
    }

    #[test]
    fn missing_file_gives_no_h264() {
        let p = std::env::temp_dir().join(format!("jdvd-cap-{}-missing", std::process::id()));
        let c = Capability::detect(&p, OPENH264_SHA256);
        assert!(!c.can_encode(Codec::H264));
        assert_eq!(c.can_encode(Codec::Vp9), VP9);
        assert!(!c.can_encode(Codec::Vp8));
    }

    /// A Windows host's agent encodes H.264 only, so jdvd never offers VP9 there.
    #[test]
    fn vp9_only_off_windows() {
        assert_eq!(VP9, !cfg!(windows));
        let c = Capability::with_h264(true).without_vp9();
        assert!(!c.can_encode(Codec::Vp9));
        assert!(c.can_encode(Codec::H264));
    }

    #[test]
    fn pinned_is_linux_value_on_linux() {
        #[cfg(not(windows))]
        assert_eq!(pinned(), OPENH264_SHA256);
        #[cfg(windows)]
        assert_eq!(pinned(), OPENH264_SHA256_WIN64);
    }

    #[test]
    fn win64_constant_is_lowercase_hex_and_differs() {
        assert_eq!(OPENH264_SHA256_WIN64.len(), 64);
        assert!(
            OPENH264_SHA256_WIN64
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(OPENH264_SHA256_WIN64, OPENH264_SHA256);
    }

    /// The package's `jdv-openh264` helper fetches the file and checks it against its own `SHA256=` line.
    /// If the two pins drift apart, the package installs a file this check refuses and H.264 never comes on.
    #[test]
    fn constant_matches_the_packaged_helper() {
        let helper = include_str!("../../jdv-platform-linux/deb/jdv-openh264.sh");
        let pin = helper
            .lines()
            .find_map(|l| l.strip_prefix("SHA256="))
            .expect("the helper's SHA256= line");
        assert_eq!(pin, OPENH264_SHA256);
    }
}

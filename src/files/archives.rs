//! Magic-byte and content checks for archives.

use super::*;

/// Detects a macOS disk image (DMG) by its `koly` trailer, which normally sits in the last 512 bytes: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_dmg(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // DMG has no signature at the front -- the real marker is the "koly"
    // UDIF trailer block, which normally sits in the last 512 bytes.
    if contents.len() >= 512 {
        let t = contents.len() - 512;
        if contents[t] == 0x6B
            && contents[t + 1] == 0x6F
            && contents[t + 2] == 0x6C
            && contents[t + 3] == 0x79
        {
            return RealFileType::Archive;
        }
    }
    // Extra data appended past the real trailer would hide it from the
    // check above -- fall back to a full scan for "koly" anywhere.
    if matches.contains(b"koly") {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

/// Detects a ZIP archive, by either its file-header or its end-of-archive marker: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
/// The fallback also matches ZIP data buried in other files such as installers, JARs and APKs.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_zip(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 4 {
        // Local file header.
        if contents[0] == 0x50 && contents[1] == 0x4B && contents[2] == 0x03 && contents[3] == 0x04
        {
            return RealFileType::Archive;
        }
        // End-of-central-directory marker (an empty archive has only this).
        if contents[0] == 0x50 && contents[1] == 0x4B && contents[2] == 0x05 && contents[3] == 0x06
        {
            return RealFileType::Archive;
        }
    }
    // A polyglot/dropper file (self-extracting installer, JAR, APK) has
    // real zip data starting well past offset 0 -- scan for it.
    if matches.contains(&[0x50, 0x4B, 0x03, 0x04]) || matches.contains(&[0x50, 0x4B, 0x05, 0x06]) {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

/// Detects a RAR archive (versions 1.5 to 5): checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_rar(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // RAR 1.5-4.x and RAR5 share this 6-byte prefix.
    let sig = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07];
    if contents.len() >= 6
        && contents[0] == sig[0]
        && contents[1] == sig[1]
        && contents[2] == sig[2]
        && contents[3] == sig[3]
        && contents[4] == sig[4]
        && contents[5] == sig[5]
    {
        return RealFileType::Archive;
    }
    if matches.contains(&sig) {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

/// Detects a 7-Zip archive: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_7z(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    let sig = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
    if contents.len() >= 6
        && contents[0] == sig[0]
        && contents[1] == sig[1]
        && contents[2] == sig[2]
        && contents[3] == sig[3]
        && contents[4] == sig[4]
        && contents[5] == sig[5]
    {
        return RealFileType::Archive;
    }
    if matches.contains(&sig) {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

/// Detects a Microsoft Cabinet (.cab) archive: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_cab(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Microsoft Cabinet format, used by installers/updates -- "MSCF" magic.
    if contents.len() >= 4
        && contents[0] == b'M'
        && contents[1] == b'S'
        && contents[2] == b'C'
        && contents[3] == b'F'
    {
        return RealFileType::Archive;
    }
    if matches.contains(b"MSCF") {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

/// Detects a POSIX tar archive by its `ustar` marker at byte 257. Old-style tar
/// files have no marker and can't be detected.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `Unknown`. The fallback
/// accepts `ustar` anywhere in the file, so it can match by coincidence.
pub(super) fn check_tar(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Unlike the others, tar has no signature at offset 0. The "ustar"
    // magic sits 257 bytes into the header in the POSIX variant -- old-style
    // tar has no magic at all and can't be detected this way.
    let o = 257;
    if contents.len() >= o + 5
        && contents[o] == b'u'
        && contents[o + 1] == b's'
        && contents[o + 2] == b't'
        && contents[o + 3] == b'a'
        && contents[o + 4] == b'r'
    {
        return RealFileType::Archive;
    }
    // A tar embedded/carved inside other data shifts this whole offset --
    // fall back to a plain scan for "ustar" anywhere.
    if matches.contains(b"ustar") {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

/// Detects an ISO 9660 disc image by its `CD001` marker at offset 0x8001: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Archive` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_iso(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // ISO 9660's "CD001" signature sits at byte offset 0x8001, inside the
    // Primary Volume Descriptor (logical sector 16, 2048 bytes/sector).
    let o = 0x8001;
    if contents.len() >= o + 5
        && contents[o] == b'C'
        && contents[o + 1] == b'D'
        && contents[o + 2] == b'0'
        && contents[o + 3] == b'0'
        && contents[o + 4] == b'1'
    {
        return RealFileType::Archive;
    }
    // A hybrid/appended ISO can shift this offset too -- fall back to a
    // plain scan for "CD001" anywhere.
    if matches.contains(b"CD001") {
        return RealFileType::Archive;
    }
    RealFileType::Unknown
}

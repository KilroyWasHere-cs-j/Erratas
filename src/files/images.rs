//! Magic-byte and content checks for images.

use super::*;

/// Detects a PNG image: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Image` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_png(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    let sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    if contents.len() >= 8
        && contents[0] == sig[0]
        && contents[1] == sig[1]
        && contents[2] == sig[2]
        && contents[3] == sig[3]
        && contents[4] == sig[4]
        && contents[5] == sig[5]
        && contents[6] == sig[6]
        && contents[7] == sig[7]
    {
        return RealFileType::Image;
    }
    if matches.contains(&sig) {
        return RealFileType::Image;
    }
    RealFileType::Unknown
}

/// Detects a JPEG image: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Image` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_jpeg(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 3 && contents[0] == 0xFF && contents[1] == 0xD8 && contents[2] == 0xFF {
        return RealFileType::Image;
    }
    if matches.contains(&[0xFF, 0xD8, 0xFF]) {
        return RealFileType::Image;
    }
    RealFileType::Unknown
}

/// Detects a GIF image, either the 87a or 89a version: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Image` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_gif(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Covers both GIF87a and GIF89a -- they only differ in that version tag.
    if contents.len() >= 6 {
        let header_ok = contents[0] == b'G'
            && contents[1] == b'I'
            && contents[2] == b'F'
            && contents[3] == b'8';
        let version_ok = (contents[4] == b'7' || contents[4] == b'9') && contents[5] == b'a';
        if header_ok && version_ok {
            return RealFileType::Image;
        }
    }
    if matches.contains(b"GIF87a") || matches.contains(b"GIF89a") {
        return RealFileType::Image;
    }
    RealFileType::Unknown
}

/// Detects a BMP image by its 2-byte `BM` header: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
/// Two bytes is short, so the fallback scan can match by coincidence in any file.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Image` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_bmp(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 2 && contents[0] == b'B' && contents[1] == b'M' {
        return RealFileType::Image;
    }
    // "BM" is only 2 bytes, so this fallback scan carries a real
    // false-positive risk on incidental byte pairs elsewhere in the file --
    // accepted here for consistency with the other formats' fallback scans.
    if matches.contains(b"BM") {
        return RealFileType::Image;
    }
    RealFileType::Unknown
}

/// Detects a WebP image: `RIFF` at the start and `WEBP` 8 bytes in: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Image` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_webp(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Container is RIFF; the format tag "WEBP" sits at byte offset 8, not 0.
    if contents.len() >= 12 {
        let riff = contents[0] == b'R'
            && contents[1] == b'I'
            && contents[2] == b'F'
            && contents[3] == b'F';
        let webp = contents[8] == b'W'
            && contents[9] == b'E'
            && contents[10] == b'B'
            && contents[11] == b'P';
        if riff && webp {
            return RealFileType::Image;
        }
    }
    if matches.contains_at_offset(b"RIFF", 8, b"WEBP") {
        return RealFileType::Image;
    }
    RealFileType::Unknown
}

/// Detects a TIFF image, in either byte order: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Image` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_tiff(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // TIFF has two magic-byte variants depending on the byte order the
    // rest of the file's fields are stored in: "II" (little-endian,
    // "Intel") or "MM" (big-endian, "Motorola"), each followed by the
    // format's magic number 42, stored in that same byte order.
    let little_endian = [0x49, 0x49, 0x2A, 0x00];
    let big_endian = [0x4D, 0x4D, 0x00, 0x2A];
    if contents.len() >= 4
        && ((contents[0] == little_endian[0]
            && contents[1] == little_endian[1]
            && contents[2] == little_endian[2]
            && contents[3] == little_endian[3])
            || (contents[0] == big_endian[0]
                && contents[1] == big_endian[1]
                && contents[2] == big_endian[2]
                && contents[3] == big_endian[3]))
    {
        return RealFileType::Image;
    }
    if matches.contains(&little_endian) || matches.contains(&big_endian) {
        return RealFileType::Image;
    }
    RealFileType::Unknown
}

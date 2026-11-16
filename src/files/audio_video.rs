//! Magic-byte and content checks for audio / video.

use super::*;

/// Detects a WAV audio file: `RIFF` at the start and `WAVE` 8 bytes in: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Audio` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_wav(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Container is RIFF; the format tag "WAVE" sits at byte offset 8.
    if contents.len() >= 12 {
        let riff = contents[0] == b'R'
            && contents[1] == b'I'
            && contents[2] == b'F'
            && contents[3] == b'F';
        let wave = contents[8] == b'W'
            && contents[9] == b'A'
            && contents[10] == b'V'
            && contents[11] == b'E';
        if riff && wave {
            return RealFileType::Audio;
        }
    }
    if matches.contains_at_offset(b"RIFF", 8, b"WAVE") {
        return RealFileType::Audio;
    }
    RealFileType::Unknown
}

/// Detects a FLAC audio file: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Audio` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_flac(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 4
        && contents[0] == b'f'
        && contents[1] == b'L'
        && contents[2] == b'a'
        && contents[3] == b'C'
    {
        return RealFileType::Audio;
    }
    if matches.contains(b"fLaC") {
        return RealFileType::Audio;
    }
    RealFileType::Unknown
}

/// Detects an Ogg audio file: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Audio` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_ogg(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 4
        && contents[0] == b'O'
        && contents[1] == b'g'
        && contents[2] == b'g'
        && contents[3] == b'S'
    {
        return RealFileType::Audio;
    }
    if matches.contains(b"OggS") {
        return RealFileType::Audio;
    }
    RealFileType::Unknown
}

// Bitrate lookup tables (kbps), one per MPEG-version/layer combination a
// frame header can declare. Index 0 ("free" bitrate -- not computable from
// the header alone) and index 15 ("bad") are both left as 0 and rejected
// by mp3_frame_size, same as any other reserved field -- see #34.
pub(super) const BITRATE_V1_L1: [u16; 16] = [
    0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0,
];

pub(super) const BITRATE_V1_L2: [u16; 16] = [
    0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0,
];

pub(super) const BITRATE_V1_L3: [u16; 16] = [
    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
];

pub(super) const BITRATE_V2_L1: [u16; 16] = [
    0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0,
];

pub(super) const BITRATE_V2_L23: [u16; 16] = [
    0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
];

// Sample rates (Hz) per MPEG version; index 3 is reserved in all three.
pub(super) const SAMPLE_RATE_MPEG1: [u32; 4] = [44100, 48000, 32000, 0];

pub(super) const SAMPLE_RATE_MPEG2: [u32; 4] = [22050, 24000, 16000, 0];

pub(super) const SAMPLE_RATE_MPEG25: [u32; 4] = [11025, 12000, 8000, 0];

// Decodes a 4-byte MPEG audio frame header -- starting at a byte pair
// that's already been confirmed to carry the 11-bit frame sync -- and
// returns the frame's total size in bytes if every other field (version,
// layer, bitrate, sample rate) is a legal, non-reserved combination.
// Rejecting any reserved/invalid field is what tells an incidental
// sync-shaped byte pair in ordinary binary data (see #34) apart from a
// byte pair that's actually sitting in front of a real frame header.
/// Reads a 4-byte MP3 frame header and works out how long the frame is.
///
/// # Arguments
///
/// * `bytes` - Data starting at a possible frame header. Needs at least 4 bytes.
///
/// # Returns
///
/// The frame size in bytes, or `None` if the sync bits are missing or any
/// field (version, layer, bitrate, sample rate) is reserved or invalid.
pub(super) fn mp3_frame_size(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(0..4)?;
    if header[0] != 0xFF || (header[1] & 0xE0) != 0xE0 {
        return None;
    }

    let version_bits = (header[1] >> 3) & 0x03;
    let layer_bits = (header[1] >> 1) & 0x03;
    let bitrate_index = ((header[2] >> 4) & 0x0F) as usize;
    let samplerate_index = ((header[2] >> 2) & 0x03) as usize;
    let padding = ((header[2] >> 1) & 0x01) as u64;

    if layer_bits == 0b00 || version_bits == 0b01 {
        return None; // reserved layer / reserved version
    }
    if samplerate_index == 3 {
        return None; // reserved sample rate
    }

    let sample_rate = match version_bits {
        0b11 => SAMPLE_RATE_MPEG1[samplerate_index],
        0b10 => SAMPLE_RATE_MPEG2[samplerate_index],
        _ => SAMPLE_RATE_MPEG25[samplerate_index], // 0b00
    };

    let bitrate_kbps = match (version_bits, layer_bits) {
        (0b11, 0b11) => BITRATE_V1_L1[bitrate_index],
        (0b11, 0b10) => BITRATE_V1_L2[bitrate_index],
        (0b11, 0b01) => BITRATE_V1_L3[bitrate_index],
        (_, 0b11) => BITRATE_V2_L1[bitrate_index],
        (_, _) => BITRATE_V2_L23[bitrate_index],
    };
    if bitrate_kbps == 0 {
        return None; // "free" or "bad" bitrate index
    }

    let bitrate_bps = bitrate_kbps as u64 * 1000;
    let frame_size = if layer_bits == 0b11 {
        // Layer I frames are counted in 4-byte slots.
        (12 * bitrate_bps / sample_rate as u64 + padding) * 4
    } else {
        // Layer II/III frames are counted in 1-byte slots.
        144 * bitrate_bps / sample_rate as u64 + padding
    };

    if frame_size < 4 {
        return None; // too small to hold even another header -- not real
    }
    Some(frame_size as usize)
}

// A single frame-sync match is common by chance in ordinary binary data
// (11 bits, see #34) -- this only trusts it once a second, independently
// valid frame header shows up at exactly the byte offset the first
// header's own declared size implies. Real (even VBR) MP3 streams satisfy
// this trivially; incidental byte noise essentially never does.
/// Checks that a valid MP3 frame header at `start` is followed by another valid
/// one exactly where the first frame says it ends. One header alone often
/// appears by chance in ordinary data; two in a row almost never do.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `start` - Offset of the first possible header.
///
/// # Returns
///
/// `true` if both headers are valid; `false` otherwise, including when the
/// second frame would start past the end of the file.
pub(super) fn has_consecutive_mp3_frames(contents: &[u8], start: usize) -> bool {
    let Some(first) = contents.get(start..) else {
        return false;
    };
    let Some(first_size) = mp3_frame_size(first) else {
        return false;
    };
    let Some(next_start) = start.checked_add(first_size) else {
        return false;
    };
    let Some(next) = contents.get(next_start..) else {
        return false;
    };
    mp3_frame_size(next).is_some()
}

/// Detects MP3 audio: an `ID3` tag, or a run of two valid frame headers that line up.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Audio` on a match, otherwise `Unknown`. Without an ID3 tag it
/// tries every byte offset in the file, so it is slow on large files.
pub(super) fn check_mp3(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // MP3 has no single reliable signature: it's either an ID3v2 tag up
    // front, or -- lacking a tag -- a chain of frame headers whose sizes
    // line up (see has_consecutive_mp3_frames above).
    if contents.len() >= 3 && contents[0] == b'I' && contents[1] == b'D' && contents[2] == b'3' {
        return RealFileType::Audio;
    }
    if matches.contains(b"ID3") {
        return RealFileType::Audio;
    }
    for i in 0..contents.len() {
        if has_consecutive_mp3_frames(contents, i) {
            return RealFileType::Audio;
        }
    }
    RealFileType::Unknown
}

/// Detects an MP4 video by its `ftyp` marker at byte 4: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Video` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_mp4(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // The "ftyp" box sits at byte offset 4, not 0 -- the first 4 bytes are
    // just the box's size field.
    if contents.len() >= 8
        && contents[4] == b'f'
        && contents[5] == b't'
        && contents[6] == b'y'
        && contents[7] == b'p'
    {
        return RealFileType::Video;
    }
    if matches.contains(b"ftyp") {
        return RealFileType::Video;
    }
    RealFileType::Unknown
}

/// Detects a WebM video by its EBML header: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
/// Matroska (.mkv) files share this header and are also reported as WebM.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Video` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_webm(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // WebM and Matroska (.mkv) share this same EBML container magic;
    // telling them apart needs more than the first 4 bytes.
    let sig = [0x1A, 0x45, 0xDF, 0xA3];
    if contents.len() >= 4
        && contents[0] == sig[0]
        && contents[1] == sig[1]
        && contents[2] == sig[2]
        && contents[3] == sig[3]
    {
        return RealFileType::Video;
    }
    if matches.contains(&sig) {
        return RealFileType::Video;
    }
    RealFileType::Unknown
}

/// Detects an AVI video: `RIFF` at the start and `AVI ` 8 bytes in: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Video` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_avi(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Container is RIFF; the format tag "AVI " sits at byte offset 8.
    if contents.len() >= 12 {
        let riff = contents[0] == b'R'
            && contents[1] == b'I'
            && contents[2] == b'F'
            && contents[3] == b'F';
        let avi = contents[8] == b'A'
            && contents[9] == b'V'
            && contents[10] == b'I'
            && contents[11] == b' ';
        if riff && avi {
            return RealFileType::Video;
        }
    }
    if matches.contains_at_offset(b"RIFF", 8, b"AVI ") {
        return RealFileType::Video;
    }
    RealFileType::Unknown
}

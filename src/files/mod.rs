use crate::types::{
    ArchiveSubType, AudioSubType, DocumentSubType, ErratasJob, ExecutableSubType, ImageSubType,
    RealFileSubType, RealFileType, VideoSubType,
};
use aho_corasick::AhoCorasick;
use lazy_static::lazy_static;
use std::collections::HashMap;

mod archives;
mod audio_video;
mod documents;
mod executables;
mod images;
mod text;

use archives::*;
use audio_video::*;
use documents::*;
use executables::*;
use images::*;
pub(crate) use text::decode_text;
use text::*;

/// Works out what the file really is from its bytes, ignoring its name. A file
/// can match more than one type (a self-extracting zip is both an executable and
/// an archive), and every match is recorded.
///
/// The order of the checks matters: OOXML runs before ZIP, because a .docx would
/// otherwise be reported as a plain archive.
///
/// # Arguments
///
/// * `erratas_job` - The job to read `contents` from and add results to.
///   `file_type` and `file_sub_type` are appended to, and stay in step with each other.
///
/// # Returns
///
/// The same job. If nothing matched, both lists hold a single `Unknown`.
pub fn identify_real_filetype(erratas_job: &mut ErratasJob) -> &mut ErratasJob {
    // One shared pass over the whole file for every fallback pattern, up
    // front -- every check_* below consults this instead of re-scanning
    // the file itself (see #27 and MagicMatches above).
    let matches = MagicMatches::scan(&erratas_job.file_info.contents);

    if let Some(offset) = check_elf(&erratas_job.file_info.contents, &matches) {
        let file_sub_type = if is_elf_shared_object(&erratas_job.file_info.contents, offset) {
            ExecutableSubType::SO
        } else {
            ExecutableSubType::ELF
        };
        erratas_job
            .file_info
            .file_type
            .push(RealFileType::LinuxExecutable);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Executable(file_sub_type));
    }

    if check_winexe(&erratas_job.file_info.contents, &matches) == RealFileType::WinExecutable {
        erratas_job
            .file_info
            .file_type
            .push(RealFileType::WinExecutable);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Executable(ExecutableSubType::PE));
    }

    if check_dll(&erratas_job.file_info.contents, &matches) == RealFileType::WinExecutable {
        erratas_job
            .file_info
            .file_type
            .push(RealFileType::WinExecutable);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Executable(ExecutableSubType::DLL));
    }

    if check_lnk(&erratas_job.file_info.contents, &matches) == RealFileType::WinExecutable {
        erratas_job
            .file_info
            .file_type
            .push(RealFileType::WinExecutable);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Executable(ExecutableSubType::LNK));
    }

    if check_macho(&erratas_job.file_info.contents, &matches) == RealFileType::MacExecutable {
        erratas_job
            .file_info
            .file_type
            .push(RealFileType::MacExecutable);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Executable(ExecutableSubType::MachO));
    }

    if check_dmg(&erratas_job.file_info.contents, &matches) == RealFileType::Archive {
        erratas_job.file_info.file_type.push(RealFileType::Archive);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Archive(ArchiveSubType::DMG));
    }

    // Must come before check_zip -- otherwise a .docx/.xlsx/.pptx would
    // already match as a plain Archive before we get a chance to notice
    // it's actually an OOXML document.
    if check_ooxml(&matches) == RealFileType::Document {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(ooxml_subtype(&matches)));
    }

    if check_zip(&erratas_job.file_info.contents, &matches) == RealFileType::Archive {
        erratas_job.file_info.file_type.push(RealFileType::Archive);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Archive(ArchiveSubType::ZIP));
    }

    if check_rar(&erratas_job.file_info.contents, &matches) == RealFileType::Archive {
        erratas_job.file_info.file_type.push(RealFileType::Archive);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Archive(ArchiveSubType::RAR));
    }
    if check_7z(&erratas_job.file_info.contents, &matches) == RealFileType::Archive {
        erratas_job.file_info.file_type.push(RealFileType::Archive);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Archive(ArchiveSubType::SEVENZ));
    }

    if check_cab(&erratas_job.file_info.contents, &matches) == RealFileType::Archive {
        erratas_job.file_info.file_type.push(RealFileType::Archive);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Archive(ArchiveSubType::CAB));
    }

    if check_tar(&erratas_job.file_info.contents, &matches) == RealFileType::Archive {
        erratas_job.file_info.file_type.push(RealFileType::Archive);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Archive(ArchiveSubType::TAR));
    }

    match check_iso(&erratas_job.file_info.contents, &matches) {
        RealFileType::Archive => {
            erratas_job.file_info.file_type.push(RealFileType::Archive);
            erratas_job
                .file_info
                .file_sub_type
                .push(RealFileSubType::Archive(ArchiveSubType::ISO));
        }
        RealFileType::WinExecutable => {
            erratas_job
                .file_info
                .file_type
                .push(RealFileType::WinExecutable);
            erratas_job
                .file_info
                .file_sub_type
                .push(RealFileSubType::Executable(ExecutableSubType::PE));
        }
        _ => {}
    }

    if check_pdf(&erratas_job.file_info.contents, &matches) == RealFileType::Document {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(DocumentSubType::PDF));
    }

    if check_ole_cfb(&erratas_job.file_info.contents, &matches) == RealFileType::Document {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(ole_cfb_subtype(
                &erratas_job.file_info.contents,
            )));
    }

    if check_chm(&erratas_job.file_info.contents, &matches) == RealFileType::Document {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(DocumentSubType::CHM));
    }

    if check_png(&erratas_job.file_info.contents, &matches) == RealFileType::Image {
        erratas_job.file_info.file_type.push(RealFileType::Image);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Image(ImageSubType::PNG));
    }
    if check_jpeg(&erratas_job.file_info.contents, &matches) == RealFileType::Image {
        erratas_job.file_info.file_type.push(RealFileType::Image);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Image(ImageSubType::JPEG));
    }
    if check_gif(&erratas_job.file_info.contents, &matches) == RealFileType::Image {
        erratas_job.file_info.file_type.push(RealFileType::Image);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Image(ImageSubType::GIF));
    }
    if check_bmp(&erratas_job.file_info.contents, &matches) == RealFileType::Image {
        erratas_job.file_info.file_type.push(RealFileType::Image);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Image(ImageSubType::BMP));
    }
    if check_webp(&erratas_job.file_info.contents, &matches) == RealFileType::Image {
        erratas_job.file_info.file_type.push(RealFileType::Image);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Image(ImageSubType::WEBP));
    }
    if check_tiff(&erratas_job.file_info.contents, &matches) == RealFileType::Image {
        erratas_job.file_info.file_type.push(RealFileType::Image);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Image(ImageSubType::TIFF));
    }

    if check_wav(&erratas_job.file_info.contents, &matches) == RealFileType::Audio {
        erratas_job.file_info.file_type.push(RealFileType::Audio);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Audio(AudioSubType::WAV));
    }
    if check_flac(&erratas_job.file_info.contents, &matches) == RealFileType::Audio {
        erratas_job.file_info.file_type.push(RealFileType::Audio);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Audio(AudioSubType::FLAC));
    }
    if check_ogg(&erratas_job.file_info.contents, &matches) == RealFileType::Audio {
        erratas_job.file_info.file_type.push(RealFileType::Audio);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Audio(AudioSubType::OGG));
    }
    if check_mp3(&erratas_job.file_info.contents, &matches) == RealFileType::Audio {
        erratas_job.file_info.file_type.push(RealFileType::Audio);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Audio(AudioSubType::MP3));
    }

    if check_mp4(&erratas_job.file_info.contents, &matches) == RealFileType::Video {
        erratas_job.file_info.file_type.push(RealFileType::Video);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Video(VideoSubType::MP4));
    }
    if check_webm(&erratas_job.file_info.contents, &matches) == RealFileType::Video {
        erratas_job.file_info.file_type.push(RealFileType::Video);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Video(VideoSubType::WEBM));
    }
    if check_avi(&erratas_job.file_info.contents, &matches) == RealFileType::Video {
        erratas_job.file_info.file_type.push(RealFileType::Video);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Video(VideoSubType::AVI));
    }
    if looks_like_text(&erratas_job.file_info.contents) {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(DocumentSubType::TXT));
    }
    if check_html(&erratas_job.file_info.contents) {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(DocumentSubType::HTML));
    }
    if check_csv(&erratas_job.file_info.contents) {
        erratas_job.file_info.file_type.push(RealFileType::Document);
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Document(DocumentSubType::CSV));
    }

    if erratas_job.file_info.file_type.is_empty() {
        erratas_job.file_info.file_type.push(RealFileType::Unknown);
    }
    if erratas_job.file_info.file_sub_type.is_empty() {
        erratas_job
            .file_info
            .file_sub_type
            .push(RealFileSubType::Unknown(
                crate::types::UnknownSubType::Unknown,
            ));
    }
    erratas_job
}

// Every fixed byte pattern any check_*'s fallback path looks for, once a
// format's magic bytes aren't where they're normally expected (a crafted
// or carved file -- a payload appended after other data, junk prepended to
// dodge a fixed-offset check, the same trick strange_offset.exe
// demonstrates for PE). Collected into one list so a single AhoCorasick
// automaton can search the whole file for all of them in a single pass,
// instead of each check_* re-scanning the file independently the way
// scan_for/scan_for_at_offset used to (see #27) -- only paid once per
// file, not once per format. Each check_*'s *fixed-offset* fast path is
// untouched by any of this; it's only the "wasn't at the expected offset"
// fallback that now consults MagicMatches instead of re-scanning.
const MAGIC_PATTERNS: &[&[u8]] = &[
    &[0x7F, 0x45, 0x4C, 0x46],                         // ELF
    &[0xFE, 0xED, 0xFA, 0xCE],                         // Mach-O 32-bit LE
    &[0xCE, 0xFA, 0xED, 0xFE],                         // Mach-O 32-bit BE
    &[0xFE, 0xED, 0xFA, 0xCF],                         // Mach-O 64-bit LE
    &[0xCF, 0xFA, 0xED, 0xFE],                         // Mach-O 64-bit BE
    &[0xCA, 0xFE, 0xBA, 0xBE],                         // Mach-O fat/universal LE
    &[0xBE, 0xBA, 0xFE, 0xCA],                         // Mach-O fat/universal BE
    &[0x4D, 0x5A],                                     // MZ (Windows EXE/DLL/LNK precursor)
    &[0x50, 0x45, 0x00, 0x00],                         // PE header
    b"koly",                                           // DMG UDIF trailer
    &[0x50, 0x4B, 0x03, 0x04],                         // ZIP local file header
    &[0x50, 0x4B, 0x05, 0x06],                         // ZIP end-of-central-directory
    b"[Content_Types].xml",                            // OOXML package marker
    b"word/document.xml",                              // DOCX subtype marker
    b"xl/workbook.xml",                                // XLSX subtype marker
    b"xl/workbook.bin",                                // XLSB subtype marker
    b"ppt/presentation.xml",                           // PPTX subtype marker
    &[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07],             // RAR
    &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],             // 7z
    b"MSCF",                                           // CAB
    b"ustar",                                          // TAR (POSIX, normally at offset 257)
    b"CD001",                                          // ISO 9660 (normally at offset 0x8001)
    b"%PDF-",                                          // PDF
    &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], // OLE-CFB (legacy DOC/XLS/PPT, MSI, MSG)
    b"ITSF",                                           // CHM
    &[
        // LNK (Windows shortcut)
        0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x46,
    ],
    &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], // PNG
    &[0xFF, 0xD8, 0xFF],                               // JPEG
    b"GIF87a",                                         // GIF (87a)
    b"GIF89a",                                         // GIF (89a)
    b"BM",                                             // BMP
    b"RIFF",                   // RIFF container (WAV/WEBP/AVI, normally at offset 0)
    b"WEBP",                   // WebP (normally at offset 8, inside RIFF)
    &[0x49, 0x49, 0x2A, 0x00], // TIFF little-endian ("II")
    &[0x4D, 0x4D, 0x00, 0x2A], // TIFF big-endian ("MM")
    b"WAVE",                   // WAV (normally at offset 8, inside RIFF)
    b"fLaC",                   // FLAC
    b"OggS",                   // OGG
    b"ID3",                    // MP3 (ID3v2-tagged variant only)
    b"ftyp",                   // MP4 (normally at offset 4)
    &[0x1A, 0x45, 0xDF, 0xA3], // WebM/Matroska (EBML)
    b"AVI ",                   // AVI (normally at offset 8, inside RIFF)
];

lazy_static! {
    static ref MAGIC_AC: AhoCorasick =
        AhoCorasick::new(MAGIC_PATTERNS).expect("magic-byte pattern set should always compile");
}

// Every MAGIC_PATTERNS entry's match positions within one file -- built
// with a single AhoCorasick pass over the whole file (see MAGIC_AC above)
// instead of a separate scan per pattern. `contains`/`positions` are the
// direct replacement for the old scan_for; `contains_at_offset` for
// scan_for_at_offset.
struct MagicMatches {
    by_pattern: HashMap<&'static [u8], Vec<usize>>,
}

impl MagicMatches {
    /// Finds every known signature in the file in one pass.
    ///
    /// # Arguments
    ///
    /// * `contents` - The whole file.
    ///
    /// # Returns
    ///
    /// The positions of each pattern in `MAGIC_PATTERNS`.
    fn scan(contents: &[u8]) -> MagicMatches {
        MagicMatches::scan_with(&MAGIC_AC, MAGIC_PATTERNS, contents)
    }

    // Generalized over an arbitrary automaton/pattern-list pair so the
    // underlying multi-pattern-match mechanism can be unit-tested in
    // isolation from the real, fixed MAGIC_PATTERNS set.
    /// Same as `scan`, but with the automaton and pattern list passed in, so the
    /// matching can be unit-tested without the real `MAGIC_PATTERNS`.
    ///
    /// # Arguments
    ///
    /// * `ac` - Automaton built from `patterns`.
    /// * `patterns` - Must be the exact list `ac` was built from, in the same
    ///   order, because matches are mapped back to patterns by index.
    /// * `contents` - The whole file.
    ///
    /// # Returns
    ///
    /// Every pattern's start positions, in ascending order. Patterns that
    /// never matched are present with an empty list.
    fn scan_with(ac: &AhoCorasick, patterns: &[&'static [u8]], contents: &[u8]) -> MagicMatches {
        let mut by_pattern: HashMap<&'static [u8], Vec<usize>> =
            patterns.iter().map(|p| (*p, Vec::new())).collect();
        for m in ac.find_iter(contents) {
            let pattern = patterns[m.pattern().as_usize()];
            by_pattern.get_mut(pattern).unwrap().push(m.start());
        }
        MagicMatches { by_pattern }
    }

    // Every position `pattern` was found at, in ascending order. Empty if
    // `pattern` was never in the automaton's pattern list or never matched.
    /// Looks up where a pattern was found.
    ///
    /// # Arguments
    ///
    /// * `pattern` - Must be one of the patterns the scan was built with.
    ///
    /// # Returns
    ///
    /// Start positions in ascending order. Empty if the pattern never matched
    /// or wasn't in the pattern list at all.
    fn positions(&self, pattern: &[u8]) -> &[usize] {
        self.by_pattern
            .get(pattern)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    // Direct replacement for the old scan_for(contents, pattern).
    /// Checks whether a pattern appears anywhere in the file.
    ///
    /// # Arguments
    ///
    /// * `pattern` - Must be one of the patterns the scan was built with.
    ///
    /// # Returns
    ///
    /// `true` if found. `false` for an empty pattern or one not in the list.
    fn contains(&self, pattern: &[u8]) -> bool {
        if pattern.is_empty() {
            return false;
        }
        !self.positions(pattern).is_empty()
    }

    // Direct replacement for the old scan_for_at_offset(contents, anchor,
    // gap, tag): is `tag` present at exactly `gap` bytes after some
    // occurrence of `anchor`?
    /// Checks that `tag` appears exactly `gap` bytes after an occurrence of
    /// `anchor`, for formats like WebP where the tag sits inside a RIFF wrapper.
    ///
    /// # Arguments
    ///
    /// * `anchor`, `tag` - Must both be in `MAGIC_PATTERNS`, or this is always `false`.
    /// * `gap` - Bytes from the start of `anchor` to the start of `tag`.
    fn contains_at_offset(&self, anchor: &[u8], gap: usize, tag: &[u8]) -> bool {
        self.positions(anchor)
            .iter()
            .any(|&pos| self.positions(tag).contains(&(pos + gap)))
    }
}

#[cfg(test)]
mod tests;

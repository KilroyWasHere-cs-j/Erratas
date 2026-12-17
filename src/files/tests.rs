use super::*;
use crate::types::FileInfo;

// Direct check_* calls in these tests need a MagicMatches built from
// the same bytes they're testing, same as identify_real_filetype
// builds one from the real file before calling any check_*.
fn matches_for(contents: &[u8]) -> MagicMatches {
    MagicMatches::scan(contents)
}

// identify_type now takes an &mut ErratasJob and mutates it in
// place rather than taking raw bytes directly -- this builds the
// "freshly read, not yet scanned" starting point the same way
// lib.rs's load_file does, so tests can still just hand it bytes.
fn result_for(contents: Vec<u8>) -> ErratasJob {
    ErratasJob {
        file_info: FileInfo {
            contents,
            bad_language: false,
            pii: false,
            malware: false,
            strike3: Vec::new(),
            hashmatches: Vec::new(),
            yara_finds: Vec::new(),
            file_type: Vec::new(),
            file_sub_type: Vec::new(),
            errors: Vec::new(),
        },
    }
}

// Builds a minimal ELF header: magic + EI_DATA (endianness) + e_type,
// zero-padded to 64 bytes so it also clears check_winexe's length gate.
fn elf_header(e_type: u16, big_endian: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[0] = 0x7F;
    bytes[1] = 0x45;
    bytes[2] = 0x4C;
    bytes[3] = 0x46;
    bytes[5] = if big_endian { 2 } else { 1 };
    let type_bytes = if big_endian {
        e_type.to_be_bytes()
    } else {
        e_type.to_le_bytes()
    };
    bytes[16] = type_bytes[0];
    bytes[17] = type_bytes[1];
    bytes
}

#[test]
fn elf_executable_is_not_a_shared_object() {
    assert!(!is_elf_shared_object(&elf_header(2, false), 0)); // ET_EXEC
}

#[test]
fn elf_shared_object_little_endian() {
    assert!(is_elf_shared_object(&elf_header(3, false), 0)); // ET_DYN
}

#[test]
fn elf_shared_object_big_endian() {
    assert!(is_elf_shared_object(&elf_header(3, true), 0)); // ET_DYN
}

#[test]
fn contents_too_short_to_hold_e_type_are_not_a_shared_object() {
    let contents = elf_header(3, false);
    assert!(!is_elf_shared_object(&contents[..17], 0)); // one byte short of e_type
}

#[test]
fn check_elf_does_not_panic_on_files_under_4_bytes() {
    assert_eq!(check_elf(&[], &matches_for(&[])), None);
    assert_eq!(check_elf(&[0x7F, 0x45], &matches_for(&[0x7F, 0x45])), None);
}

#[test]
fn check_elf_finds_shifted_magic_via_fallback_scan() {
    let mut contents = vec![0x90; 32];
    contents.extend_from_slice(&elf_header(2, false));
    assert_eq!(check_elf(&contents, &matches_for(&contents)), Some(32));
}

#[test]
fn identify_type_reports_shared_object_when_shifted() {
    // Same ET_DYN header as identify_type_reports_shared_object, just
    // pushed behind 32 bytes of filler -- this is what check_elf's
    // fallback scan plus is_elf_shared_object's offset threading needs
    // to get right together for a shifted .so to still classify as SO
    // instead of misreading e_type from the wrong bytes.
    let mut contents = vec![0x90; 32];
    contents.extend_from_slice(&elf_header(3, false));
    let mut result = result_for(contents);
    identify_real_filetype(&mut result);
    assert_eq!(
        result.file_info.file_type,
        vec![RealFileType::LinuxExecutable]
    );
    assert_eq!(
        result.file_info.file_sub_type,
        vec![RealFileSubType::Executable(ExecutableSubType::SO)]
    );
}

#[test]
fn identify_type_reports_elf_executable() {
    let mut result = result_for(elf_header(2, false));
    identify_real_filetype(&mut result);
    assert_eq!(
        result.file_info.file_type,
        vec![RealFileType::LinuxExecutable]
    );
    assert_eq!(
        result.file_info.file_sub_type,
        vec![RealFileSubType::Executable(ExecutableSubType::ELF)]
    );
}

#[test]
fn identify_type_reports_shared_object() {
    let mut result = result_for(elf_header(3, false));
    identify_real_filetype(&mut result);
    assert_eq!(
        result.file_info.file_type,
        vec![RealFileType::LinuxExecutable]
    );
    assert_eq!(
        result.file_info.file_sub_type,
        vec![RealFileSubType::Executable(ExecutableSubType::SO)]
    );
}

// --- MagicMatches (replaces the old scan_for / scan_for_at_offset) --
// These back nearly every format's shifted/carved fallback path, but
// had no direct coverage of their own -- only ever exercised
// indirectly through whichever check_* happened to call them. Built
// against a small, test-only pattern set via scan_with rather than
// the real production MAGIC_PATTERNS, so these stay independent of
// the real magic-byte list.
fn test_matches(contents: &[u8], patterns: &[&'static [u8]]) -> MagicMatches {
    let ac = AhoCorasick::new(patterns).unwrap();
    MagicMatches::scan_with(&ac, patterns, contents)
}

#[test]
fn scan_for_finds_pattern_in_the_middle() {
    let m = test_matches(b"....needle....", &[b"needle"]);
    assert!(m.contains(b"needle"));
}

#[test]
fn scan_for_finds_pattern_at_the_very_end() {
    let m = test_matches(b"....needle", &[b"needle"]);
    assert!(m.contains(b"needle"));
}

#[test]
fn scan_for_false_when_pattern_absent() {
    let m = test_matches(b"nothing to see here", &[b"needle"]);
    assert!(!m.contains(b"needle"));
}

#[test]
fn scan_for_false_for_empty_pattern() {
    let m = test_matches(b"anything", &[b"needle"]);
    assert!(!m.contains(b""));
}

#[test]
fn scan_for_false_when_pattern_longer_than_contents() {
    let m = test_matches(b"short", &[b"way too long a needle"]);
    assert!(!m.contains(b"way too long a needle"));
}

#[test]
fn scan_for_at_offset_finds_anchor_and_tag_at_the_right_gap() {
    // "RIFF" at 0, "WAVE" 8 bytes later -- the real WAV layout.
    let mut contents = b"RIFF".to_vec();
    contents.extend_from_slice(&[0u8; 4]); // 4 bytes of chunk size filler
    contents.extend_from_slice(b"WAVE");
    let m = test_matches(&contents, &[b"RIFF", b"WAVE"]);
    assert!(m.contains_at_offset(b"RIFF", 8, b"WAVE"));
}

#[test]
fn scan_for_at_offset_false_when_anchor_present_but_tag_is_wrong() {
    let mut contents = b"RIFF".to_vec();
    contents.extend_from_slice(&[0u8; 4]);
    contents.extend_from_slice(b"AVI ");
    let m = test_matches(&contents, &[b"RIFF", b"WAVE", b"AVI "]);
    assert!(!m.contains_at_offset(b"RIFF", 8, b"WAVE"));
}

#[test]
fn scan_for_at_offset_false_when_anchor_absent() {
    let m = test_matches(b"no anchor here", &[b"RIFF", b"WAVE"]);
    assert!(!m.contains_at_offset(b"RIFF", 8, b"WAVE"));
}

#[test]
fn scan_for_at_offset_false_when_gap_runs_past_end() {
    // Anchor matches right at the end, leaving no room for the tag.
    let m = test_matches(b"....RIFF", &[b"RIFF", b"WAVE"]);
    assert!(!m.contains_at_offset(b"RIFF", 8, b"WAVE"));
}

// --- MAGIC_PATTERNS / MAGIC_AC (the real, shared production automaton,
// as opposed to the test-only ones above) --------------------------

#[test]
fn magic_patterns_has_no_duplicate_entries() {
    // Each entry should back exactly one HashMap key in MagicMatches --
    // a duplicate wouldn't break anything (both would map to the same
    // key), but it would mean two check_*'s doc comments think they
    // "own" a pattern that's actually declared twice, so this is worth
    // catching on its own.
    let mut seen = std::collections::HashSet::new();
    for pattern in MAGIC_PATTERNS {
        assert!(
            seen.insert(*pattern),
            "duplicate pattern in MAGIC_PATTERNS: {pattern:?}"
        );
    }
}

#[test]
fn magic_matches_scan_finds_several_formats_markers_in_one_pass() {
    // The whole point of #27's fix: one MagicMatches::scan call should
    // surface hits for entirely unrelated formats' patterns out of a
    // single buffer, rather than needing a separate scan per pattern.
    let mut contents = b"junk-prefix-".to_vec();
    contents.extend_from_slice(b"%PDF-"); // PDF
    contents.extend_from_slice(b"...junk-between...");
    contents.extend_from_slice(b"fLaC"); // FLAC
    contents.extend_from_slice(b"...more-junk...");
    contents.extend_from_slice(&[0xFF, 0xD8, 0xFF]); // JPEG

    let m = MagicMatches::scan(&contents);
    assert!(m.contains(b"%PDF-"));
    assert!(m.contains(b"fLaC"));
    assert!(m.contains(&[0xFF, 0xD8, 0xFF]));
    // Something that was never in the buffer at all should still
    // cleanly report absent, not panic on an unrecognized pattern.
    assert!(!m.contains(b"ITSF"));
}

// --- check_winexe ----------------------------------------------------

#[test]
fn check_winexe_reports_unknown_under_64_bytes() {
    let contents = [0x4D, 0x5A];
    assert_eq!(
        check_winexe(&contents, &matches_for(&contents)),
        RealFileType::Unknown
    );
}

#[test]
fn check_winexe_detects_mz_pe_at_the_standard_offsets() {
    let mut contents = vec![0u8; 64];
    contents[0] = 0x4D;
    contents[1] = 0x5A;
    contents[0x3C] = 0x50;
    contents[0x3C + 1] = 0x45;
    contents[0x3C + 2] = 0x00;
    contents[0x3C + 3] = 0x00;
    assert_eq!(
        check_winexe(&contents, &matches_for(&contents)),
        RealFileType::WinExecutable
    );
}

#[test]
fn check_winexe_mz_without_pe_is_unknown() {
    let mut contents = vec![0u8; 64];
    contents[0] = 0x4D;
    contents[1] = 0x5A;
    assert_eq!(
        check_winexe(&contents, &matches_for(&contents)),
        RealFileType::Unknown
    );
}

#[test]
fn check_winexe_finds_shifted_mz_and_pe_via_fallback_scan() {
    // Neither marker sits at its normal offset -- both are pushed well
    // past where the fast path looks, so this only passes if the
    // fallback scan loops actually run and find them separately.
    let mut contents = vec![0x90; 128];
    contents[40] = 0x4D;
    contents[41] = 0x5A;
    contents[100] = 0x50;
    contents[101] = 0x45;
    contents[102] = 0x00;
    contents[103] = 0x00;
    assert_eq!(
        check_winexe(&contents, &matches_for(&contents)),
        RealFileType::WinExecutable
    );
}

// --- check_dll / check_dll_at -----------------------------------------

// Mirrors scripts/generate_and_scan_examples.sh's example.dll fixture:
// MZ at 0, e_lfanew (offset 0x3C) pointing to a PE header at 0x80, with
// `characteristics` written at the COFF header's characteristics field
// (pe header + 4-byte "PE\0\0" sig + 18 bytes = pe_off + 22).
fn dll_header(characteristics: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 256];
    bytes[0] = 0x4D;
    bytes[1] = 0x5A;
    bytes[0x3C..0x3C + 4].copy_from_slice(&(0x80u32).to_le_bytes());
    let pe_off = 0x80;
    bytes[pe_off] = 0x50;
    bytes[pe_off + 1] = 0x45;
    bytes[pe_off + 2] = 0x00;
    bytes[pe_off + 3] = 0x00;
    let characteristics_off = pe_off + 4 + 18;
    bytes[characteristics_off..characteristics_off + 2]
        .copy_from_slice(&characteristics.to_le_bytes());
    bytes
}

#[test]
fn check_dll_detects_the_image_file_dll_characteristic() {
    const IMAGE_FILE_DLL: u16 = 0x2000;
    let contents = dll_header(IMAGE_FILE_DLL);
    assert_eq!(
        check_dll(&contents, &matches_for(&contents)),
        RealFileType::WinExecutable
    );
}

#[test]
fn check_dll_is_unknown_without_the_dll_characteristic() {
    // IMAGE_FILE_EXECUTABLE_IMAGE, not IMAGE_FILE_DLL -- a normal EXE's
    // flag, not a library's.
    let contents = dll_header(0x0002);
    assert_eq!(
        check_dll(&contents, &matches_for(&contents)),
        RealFileType::Unknown
    );
}

#[test]
fn check_dll_at_none_when_too_short_for_a_header() {
    assert_eq!(check_dll_at(&[0x4D, 0x5A], 0), None);
}

#[test]
fn check_dll_at_none_without_the_mz_magic() {
    let mut contents = dll_header(0x2000);
    contents[0] = 0x00; // corrupt the MZ magic
    assert_eq!(check_dll_at(&contents, 0), None);
}

// --- ooxml_subtype -----------------------------------------------

// The real files are ZIP archives; scan_for only needs the entry
// *names* to be present as bytes somewhere in the file, not a real,
// valid ZIP central directory -- same shortcut check_ooxml itself
// already relies on.
fn ooxml_bytes(marker: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x50, 0x4B, 0x03, 0x04]; // ZIP local file header
    bytes.extend_from_slice(b"[Content_Types].xml");
    bytes.extend_from_slice(marker);
    bytes
}

#[test]
fn ooxml_subtype_detects_docx() {
    let contents = ooxml_bytes(b"word/document.xml");
    assert_eq!(
        ooxml_subtype(&matches_for(&contents)),
        DocumentSubType::DOCX
    );
}

#[test]
fn ooxml_subtype_detects_xlsx() {
    let contents = ooxml_bytes(b"xl/workbook.xml");
    assert_eq!(
        ooxml_subtype(&matches_for(&contents)),
        DocumentSubType::XLSX
    );
}

#[test]
fn ooxml_subtype_detects_xlsb_as_xlsx() {
    let contents = ooxml_bytes(b"xl/workbook.bin");
    assert_eq!(
        ooxml_subtype(&matches_for(&contents)),
        DocumentSubType::XLSX
    );
}

#[test]
fn ooxml_subtype_detects_pptx() {
    let contents = ooxml_bytes(b"ppt/presentation.xml");
    assert_eq!(
        ooxml_subtype(&matches_for(&contents)),
        DocumentSubType::PPTX
    );
}

#[test]
fn ooxml_subtype_falls_back_to_generic_when_unrecognized() {
    let contents = ooxml_bytes(b"some/other/entry.xml");
    assert_eq!(
        ooxml_subtype(&matches_for(&contents)),
        DocumentSubType::OOXML
    );
}

#[test]
fn identify_type_reports_docx_end_to_end() {
    // A .docx is a real ZIP archive underneath, so with identify_real_filetype
    // no longer short-circuiting on the first match, this legitimately
    // matches both check_ooxml and check_zip -- exactly the polyglot
    // detection issue #25 asked for.
    let mut result = result_for(ooxml_bytes(b"word/document.xml"));
    identify_real_filetype(&mut result);
    assert_eq!(
        result.file_info.file_type,
        vec![RealFileType::Document, RealFileType::Archive]
    );
    assert_eq!(
        result.file_info.file_sub_type,
        vec![
            RealFileSubType::Document(DocumentSubType::DOCX),
            RealFileSubType::Archive(ArchiveSubType::ZIP)
        ]
    );
}

// --- ole_cfb_subtype -----------------------------------------------
// Builds a minimal but spec-correct CFB v3 container: 512-byte
// header, one FAT sector, one directory sector holding a root entry
// plus a single named stream entry. Real legacy Office files carry
// far more (SummaryInformation, CompObj, etc.) but this is enough to
// exercise the actual mechanism -- DIFAT lookup, FAT chain walk,
// directory sector scan, UTF-16LE name decode -- rather than just
// the magic bytes.
fn cfb_with_stream(stream_name: &str) -> Vec<u8> {
    const SECTOR_SIZE: usize = 512;
    let mut bytes = vec![0u8; SECTOR_SIZE]; // header, filled in below

    // Signature.
    bytes[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    // Major version 3, byte order mark, sector shift 9 (512), mini
    // sector shift 6 (64) -- offsets 26, 28, 30, 32.
    bytes[26..28].copy_from_slice(&3u16.to_le_bytes());
    bytes[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    bytes[30..32].copy_from_slice(&9u16.to_le_bytes());
    bytes[32..34].copy_from_slice(&6u16.to_le_bytes());
    // Number of FAT sectors = 1 (offset 44).
    bytes[44..48].copy_from_slice(&1u32.to_le_bytes());
    // First directory sector location = sector 1 (offset 48).
    bytes[48..52].copy_from_slice(&1u32.to_le_bytes());
    // No mini FAT (offset 60/64) and no extra DIFAT sectors (offset
    // 68/72) -- everything fits in the header's own 109-entry DIFAT.
    bytes[60..64].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes());
    bytes[68..72].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes());
    // DIFAT[0] = sector 0 is the (only) FAT sector; the rest of the
    // 109-entry array is left as FREESECT (0xFFFFFFFF) via fill.
    bytes[76..76 + 436].fill(0xFF);
    bytes[76..80].copy_from_slice(&0u32.to_le_bytes());

    // Sector 0: the FAT itself (128 u32 entries). FAT[0] marks
    // itself as a FAT sector; FAT[1] (the directory sector) is a
    // single-sector chain, so it ends immediately.
    let mut fat_sector = vec![0xFFu8; SECTOR_SIZE]; // FREESECT-filled
    fat_sector[0..4].copy_from_slice(&0xFFFFFFFDu32.to_le_bytes()); // FATSECT
    fat_sector[4..8].copy_from_slice(&0xFFFFFFFEu32.to_le_bytes()); // ENDOFCHAIN
    bytes.extend_from_slice(&fat_sector);

    // Sector 1: the directory sector, four 128-byte entries. Entry 0
    // is the mandatory root entry; entry 1 is the named stream under
    // test; entries 2-3 stay unallocated (object type 0, from the
    // zero-fill).
    let mut dir_sector = vec![0u8; SECTOR_SIZE];
    write_dir_entry(&mut dir_sector[0..128], "Root Entry", 5);
    write_dir_entry(&mut dir_sector[128..256], stream_name, 2);
    bytes.extend_from_slice(&dir_sector);

    bytes
}

// Writes a directory entry's name (UTF-16LE, null-terminated) and
// object type into a 128-byte entry slice. Sibling/child IDs and
// starting sector are left as 0xFFFFFFFF (NOSTREAM/FREESECT) --
// ole_cfb_subtype never dereferences them, it only reads names.
fn write_dir_entry(entry: &mut [u8], name: &str, object_type: u8) {
    let utf16: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    for (i, unit) in utf16.iter().enumerate() {
        entry[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let name_len = (utf16.len() * 2) as u16;
    entry[64..66].copy_from_slice(&name_len.to_le_bytes());
    entry[66] = object_type;
    entry[68..84].fill(0xFF); // left/right sibling + child ID
}

#[test]
fn ole_cfb_subtype_detects_doc_via_worddocument_stream() {
    assert_eq!(
        ole_cfb_subtype(&cfb_with_stream("WordDocument")),
        DocumentSubType::DOC
    );
}

#[test]
fn ole_cfb_subtype_detects_xls_via_workbook_stream() {
    assert_eq!(
        ole_cfb_subtype(&cfb_with_stream("Workbook")),
        DocumentSubType::XLS
    );
}

#[test]
fn ole_cfb_subtype_detects_xls_via_legacy_book_stream() {
    assert_eq!(
        ole_cfb_subtype(&cfb_with_stream("Book")),
        DocumentSubType::XLS
    );
}

#[test]
fn ole_cfb_subtype_detects_ppt_via_powerpoint_document_stream() {
    assert_eq!(
        ole_cfb_subtype(&cfb_with_stream("PowerPoint Document")),
        DocumentSubType::PPT
    );
}

#[test]
fn ole_cfb_subtype_falls_back_to_generic_for_unrecognized_stream() {
    // e.g. an MSI/MSG container, or any other CFB-based format this
    // doesn't specifically recognize.
    assert_eq!(
        ole_cfb_subtype(&cfb_with_stream("_SomeOtherStream")),
        DocumentSubType::OLECFB
    );
}

#[test]
fn identify_type_reports_doc_end_to_end() {
    // cfb_with_stream's 0xFF-filled FREESECT padding used to trip
    // check_mp3's frame-sync fallback on a single incidental 0xFF byte
    // pair -- fixed in #34 by requiring two consecutive, independently
    // valid frame headers, which a run of plain 0xFF padding can't
    // produce (byte2 == 0xFF decodes to bitrate index 15, "bad").
    let mut result = result_for(cfb_with_stream("WordDocument"));
    identify_real_filetype(&mut result);
    assert_eq!(result.file_info.file_type, vec![RealFileType::Document]);
    assert_eq!(
        result.file_info.file_sub_type,
        vec![RealFileSubType::Document(DocumentSubType::DOC)]
    );
}

// --- ole_cfb_subtype robustness on malformed/adversarial input -----
// This parses untrusted files, so corrupt/truncated/cyclic input
// must fail closed (fall back to OLECFB) rather than panic or hang.

#[test]
fn ole_cfb_subtype_does_not_panic_on_bare_magic_with_no_header() {
    let sig = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    assert_eq!(ole_cfb_subtype(&sig), DocumentSubType::OLECFB);
}

#[test]
fn ole_cfb_subtype_does_not_panic_on_truncated_header() {
    let mut contents = cfb_with_stream("WordDocument");
    contents.truncate(300); // cuts off mid-header, before the DIFAT
    assert_eq!(ole_cfb_subtype(&contents), DocumentSubType::OLECFB);
}

#[test]
fn ole_cfb_subtype_does_not_panic_when_dir_sector_pointer_is_out_of_range() {
    let mut contents = cfb_with_stream("WordDocument");
    // First directory sector location (header offset 48) points far
    // past the end of the file.
    contents[48..52].copy_from_slice(&0xFFFFFFF0u32.to_le_bytes());
    assert_eq!(ole_cfb_subtype(&contents), DocumentSubType::OLECFB);
}

#[test]
fn ole_cfb_subtype_does_not_hang_on_a_self_referential_fat_chain() {
    let mut contents = cfb_with_stream("WordDocument");
    // Point the directory chain's FAT entry (FAT[1], inside sector 0
    // at header offset 512 + 4) back at itself instead of
    // ENDOFCHAIN.
    let self_ref_offset = 512 + 4;
    contents[self_ref_offset..self_ref_offset + 4].copy_from_slice(&1u32.to_le_bytes());
    // Just needs to return, not necessarily any particular value --
    // the point is the cycle guard actually stops the walk.
    let _ = ole_cfb_subtype(&contents);
}

#[test]
fn ole_cfb_subtype_falls_back_for_v4_sector_shift() {
    let mut contents = cfb_with_stream("WordDocument");
    contents[30..32].copy_from_slice(&12u16.to_le_bytes()); // 4096-byte sectors
    assert_eq!(ole_cfb_subtype(&contents), DocumentSubType::OLECFB);
}

// --- check_mp3 / mp3_frame_size (#34) -----------------------------
// A valid MPEG1 Layer III header: 0xFF 0xFB (sync + version + layer +
// protection), 0x10 (bitrate index 1 = 32kbps, sample rate index 0 =
// 44100Hz, no padding), 0x00 (unused by these checks). Its declared
// frame size is 144 * 32000 / 44100 = 104 bytes (floor).
const MP3_HEADER: [u8; 4] = [0xFF, 0xFB, 0x10, 0x00];
const MP3_FRAME_SIZE: usize = 104;

#[test]
fn mp3_frame_size_computes_correct_size_for_a_known_header() {
    assert_eq!(mp3_frame_size(&MP3_HEADER), Some(MP3_FRAME_SIZE));
}

#[test]
fn mp3_frame_size_rejects_too_short_a_slice() {
    assert_eq!(mp3_frame_size(&MP3_HEADER[..3]), None);
}

#[test]
fn mp3_frame_size_rejects_missing_sync() {
    let mut header = MP3_HEADER;
    header[0] = 0x00;
    assert_eq!(mp3_frame_size(&header), None);
}

#[test]
fn mp3_frame_size_rejects_reserved_layer() {
    // Layer bits (header[1] bits 2-1) set to 00 -- reserved.
    let mut header = MP3_HEADER;
    header[1] = 0xF9;
    assert_eq!(mp3_frame_size(&header), None);
}

#[test]
fn mp3_frame_size_rejects_reserved_version() {
    // Version bits (header[1] bits 4-3) set to 01 -- reserved.
    let mut header = MP3_HEADER;
    header[1] = 0xEB;
    assert_eq!(mp3_frame_size(&header), None);
}

#[test]
fn mp3_frame_size_rejects_bad_bitrate_index() {
    // Bitrate index 15 ("bad") -- top nibble of header[2].
    let mut header = MP3_HEADER;
    header[2] = 0xF0;
    assert_eq!(mp3_frame_size(&header), None);
}

#[test]
fn mp3_frame_size_rejects_free_bitrate_index() {
    // Bitrate index 0 ("free", not computable from the header alone).
    let mut header = MP3_HEADER;
    header[2] = 0x00;
    assert_eq!(mp3_frame_size(&header), None);
}

#[test]
fn mp3_frame_size_rejects_reserved_samplerate() {
    // Sample rate index 3 -- reserved in every MPEG version.
    let mut header = MP3_HEADER;
    header[2] = 0x1C;
    assert_eq!(mp3_frame_size(&header), None);
}

#[test]
fn has_consecutive_mp3_frames_true_when_second_header_lines_up() {
    let mut contents = vec![0u8; MP3_FRAME_SIZE + MP3_HEADER.len()];
    contents[0..4].copy_from_slice(&MP3_HEADER);
    contents[MP3_FRAME_SIZE..MP3_FRAME_SIZE + 4].copy_from_slice(&MP3_HEADER);
    assert!(has_consecutive_mp3_frames(&contents, 0));
}

#[test]
fn has_consecutive_mp3_frames_false_when_second_header_missing() {
    // Only room for the first header -- nothing at the computed offset.
    let mut contents = vec![0u8; MP3_FRAME_SIZE];
    contents[0..4].copy_from_slice(&MP3_HEADER);
    assert!(!has_consecutive_mp3_frames(&contents, 0));
}

#[test]
fn check_mp3_ignores_a_single_incidental_frame_sync_byte_pair() {
    // The exact regression #34 reports: one sync-shaped byte pair
    // with nothing chaining after it must not be enough on its own.
    let mut contents = vec![0u8; 64];
    contents[0] = 0xFF;
    contents[1] = 0xE6; // top 3 bits set, matches the old loose check
    assert_eq!(
        check_mp3(&contents, &matches_for(&contents)),
        RealFileType::Unknown
    );
}

#[test]
fn check_mp3_detects_a_real_id3_tagged_file() {
    let mut contents = b"ID3".to_vec();
    contents.extend_from_slice(&[0u8; 61]);
    assert_eq!(
        check_mp3(&contents, &matches_for(&contents)),
        RealFileType::Audio
    );
}

#[test]
fn check_mp3_detects_two_chained_frame_headers_with_no_id3_tag() {
    let mut contents = vec![0u8; MP3_FRAME_SIZE + MP3_HEADER.len()];
    contents[0..4].copy_from_slice(&MP3_HEADER);
    contents[MP3_FRAME_SIZE..MP3_FRAME_SIZE + 4].copy_from_slice(&MP3_HEADER);
    assert_eq!(
        check_mp3(&contents, &matches_for(&contents)),
        RealFileType::Audio
    );
}

// --- check_tiff (#38) -----------------------------------------------

#[test]
fn check_tiff_detects_little_endian_magic() {
    let contents = vec![0x49, 0x49, 0x2A, 0x00];
    assert_eq!(
        check_tiff(&contents, &matches_for(&contents)),
        RealFileType::Image
    );
}

#[test]
fn check_tiff_detects_big_endian_magic() {
    let contents = vec![0x4D, 0x4D, 0x00, 0x2A];
    assert_eq!(
        check_tiff(&contents, &matches_for(&contents)),
        RealFileType::Image
    );
}

#[test]
fn check_tiff_is_unknown_without_either_magic() {
    let contents = vec![0x00, 0x00, 0x00, 0x00];
    assert_eq!(
        check_tiff(&contents, &matches_for(&contents)),
        RealFileType::Unknown
    );
}

#[test]
fn check_tiff_finds_shifted_little_endian_magic_via_fallback_scan() {
    let mut contents = vec![0x90; 32];
    contents.extend_from_slice(&[0x49, 0x49, 0x2A, 0x00]);
    assert_eq!(
        check_tiff(&contents, &matches_for(&contents)),
        RealFileType::Image
    );
}

#[test]
fn check_tiff_finds_shifted_big_endian_magic_via_fallback_scan() {
    let mut contents = vec![0x90; 32];
    contents.extend_from_slice(&[0x4D, 0x4D, 0x00, 0x2A]);
    assert_eq!(
        check_tiff(&contents, &matches_for(&contents)),
        RealFileType::Image
    );
}

#[test]
fn identify_type_reports_tiff_end_to_end() {
    let mut result = result_for(vec![0x49, 0x49, 0x2A, 0x00]);
    identify_real_filetype(&mut result);
    assert_eq!(result.file_info.file_type, vec![RealFileType::Image]);
    assert_eq!(
        result.file_info.file_sub_type,
        vec![RealFileSubType::Image(ImageSubType::TIFF)]
    );
}

// --- contains_at_offset fallback (check_webp / check_wav / check_avi)
// -- the one part of the new MagicMatches API with no direct coverage
// yet: RIFF-tag-at-a-fixed-gap formats, shifted past where the fast
// fixed-offset path looks.

#[test]
fn check_webp_finds_shifted_riff_webp_via_fallback_scan() {
    let mut contents = vec![0x90; 20];
    contents.extend_from_slice(b"RIFF");
    contents.extend_from_slice(&[0u8; 4]); // chunk size filler
    contents.extend_from_slice(b"WEBP");
    assert_eq!(
        check_webp(&contents, &matches_for(&contents)),
        RealFileType::Image
    );
}

#[test]
fn check_wav_finds_shifted_riff_wave_via_fallback_scan() {
    let mut contents = vec![0x90; 20];
    contents.extend_from_slice(b"RIFF");
    contents.extend_from_slice(&[0u8; 4]);
    contents.extend_from_slice(b"WAVE");
    assert_eq!(
        check_wav(&contents, &matches_for(&contents)),
        RealFileType::Audio
    );
}

#[test]
fn check_avi_finds_shifted_riff_avi_via_fallback_scan() {
    let mut contents = vec![0x90; 20];
    contents.extend_from_slice(b"RIFF");
    contents.extend_from_slice(&[0u8; 4]);
    contents.extend_from_slice(b"AVI ");
    assert_eq!(
        check_avi(&contents, &matches_for(&contents)),
        RealFileType::Video
    );
}

#[test]
fn check_webp_does_not_match_wave_at_the_right_gap() {
    // RIFF + WAVE at the right offset should not satisfy a WEBP check --
    // contains_at_offset needs the *specific* tag, not just any tag.
    let mut contents = vec![0x90; 20];
    contents.extend_from_slice(b"RIFF");
    contents.extend_from_slice(&[0u8; 4]);
    contents.extend_from_slice(b"WAVE");
    assert_eq!(
        check_webp(&contents, &matches_for(&contents)),
        RealFileType::Unknown
    );
}

// --- check_dmg's fallback (koly trailer pushed out of the last 512
// bytes by data appended after it) --------------------------------

#[test]
fn check_dmg_finds_koly_via_fallback_scan_when_trailer_is_not_in_the_last_512_bytes() {
    let mut contents = vec![0x90; 20];
    contents.extend_from_slice(b"koly");
    contents.extend_from_slice(&[0x90; 600]); // pushes "koly" out of the last 512 bytes
    assert_eq!(
        check_dmg(&contents, &matches_for(&contents)),
        RealFileType::Archive
    );
}

// --- check_csv ----------------------------------------------------

#[test]
fn check_csv_accepts_a_simple_csv() {
    assert!(check_csv(b"name,age\nbob,30\nann,25\n"));
}

#[test]
fn check_csv_accepts_quoted_commas_and_crlf() {
    assert!(check_csv(
        b"name,note\r\nbob,\"a, b\"\r\nann,\"x\"\"y\"\r\n"
    ));
}

#[test]
fn check_csv_rejects_uneven_columns() {
    assert!(!check_csv(b"a,b,c\n1,2\n"));
}

#[test]
fn check_csv_rejects_prose_and_single_column() {
    assert!(!check_csv(b"hello, world, this is one line"));
    assert!(!check_csv(b"one\ntwo\nthree\n"));
}

#[test]
fn check_csv_rejects_binary_and_empty() {
    assert!(!check_csv(b"MZ\x90\x00\x03,\x00\x00\nx,y\n"));
    assert!(!check_csv(&[0xff, 0xfe, 0x00, 0x01]));
    assert!(!check_csv(b""));
}

// --- check_csv edge cases ----------------------------------------

#[test]
fn check_csv_ignores_a_leading_bom_and_missing_trailing_newline() {
    assert!(check_csv(b"\xEF\xBB\xBFa,b\n1,2"));
}

#[test]
fn check_csv_skips_blank_lines() {
    assert!(check_csv(b"a,b\n\n1,2\n\n3,4\n"));
}

#[test]
fn check_csv_accepts_a_newline_inside_a_quoted_field() {
    assert!(check_csv(b"a,b\n\"line1\nline2\",2\n"));
}

#[test]
fn check_csv_rejects_an_unclosed_quote() {
    assert!(!check_csv(b"a,b\n\"1,2\n3,4\n"));
}

#[test]
fn check_csv_rejects_a_single_row() {
    assert!(!check_csv(b"a,b,c\n"));
}

#[test]
fn check_csv_rejects_control_bytes_in_otherwise_valid_rows() {
    assert!(!check_csv(b"a,b\n1,\x002\n"));
}

// --- issue #48: text/CSV must be typed, not left as Unknown -------
// These go through identify_real_filetype (the real entry point),
// not check_csv directly. Detection isn't wired in yet, so the
// "is typed" tests are expected to FAIL until #48 is implemented.

#[test]
fn issue_48_plain_text_is_not_typed_unknown() {
    let mut result = result_for(b"Just a plain sentence of text.\nAnd a second line.\n".to_vec());
    identify_real_filetype(&mut result);
    assert!(
        !result.file_info.file_type.contains(&RealFileType::Unknown),
        "plain text should get a real type, got {:?}",
        result.file_info.file_type
    );
}

#[test]
fn issue_48_csv_is_not_typed_unknown() {
    let mut result = result_for(b"name,age\nbob,30\nann,25\n".to_vec());
    identify_real_filetype(&mut result);
    assert!(
        !result.file_info.file_type.contains(&RealFileType::Unknown),
        "a CSV should get a real type, got {:?}",
        result.file_info.file_type
    );
}

#[test]
fn issue_48_binary_blob_is_not_typed_as_text() {
    // NUL bytes + invalid UTF-8: must not be mistaken for text. Today
    // this is Unknown; once a Text type exists it must stay out of it.
    let mut result = result_for(vec![0x00, 0x01, 0x02, 0xFF, 0xFE, 0x00, 0x00, 0x80]);
    identify_real_filetype(&mut result);
    assert_eq!(result.file_info.file_type, vec![RealFileType::Unknown]);
}

#[test]
fn issue_48_text_with_a_pdf_header_stays_a_document() {
    // The text check must not steal files a magic-byte check already claims.
    let mut result = result_for(b"%PDF-1.4\nthis is all valid text\n".to_vec());
    identify_real_filetype(&mut result);
    assert!(result.file_info.file_type.contains(&RealFileType::Document));
}

// --- check_html (#7) -------------------------------------------------

#[test]
fn check_html_accepts_doctype_and_html_tag_in_any_case() {
    assert!(check_html(b"<!DOCTYPE html>\n<html></html>"));
    assert!(check_html(b"  \n<HTML lang=en><body></body></HTML>"));
    assert!(check_html(b"\xEF\xBB\xBF<!doctype HTML><p>hi"));
}

#[test]
fn check_html_rejects_prose_binaries_and_empty() {
    assert!(!check_html(b"Some text that mentions <html> later"));
    assert!(!check_html(b"MZ\x90\x00<html>"));
    assert!(!check_html(b"<!DOCTYPE html\x00\x01>"));
    assert!(!check_html(b""));
}

#[test]
fn check_html_types_the_file_as_a_html_document() {
    let mut result = result_for(b"<!DOCTYPE html><html><body>hi</body></html>".to_vec());
    identify_real_filetype(&mut result);
    assert!(
        result
            .file_info
            .file_sub_type
            .contains(&RealFileSubType::Document(DocumentSubType::HTML))
    );
}

// --- issue 56: non-UTF-8 text -------------------------------------

fn utf16(s: &str, le: bool) -> Vec<u8> {
    let mut out = if le {
        vec![0xFF, 0xFE]
    } else {
        vec![0xFE, 0xFF]
    };
    for u in s.encode_utf16() {
        out.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
    }
    out
}

fn utf32(s: &str, le: bool) -> Vec<u8> {
    let mut out = if le {
        vec![0xFF, 0xFE, 0, 0]
    } else {
        vec![0, 0, 0xFE, 0xFF]
    };
    for c in s.chars() {
        out.extend(if le {
            (c as u32).to_le_bytes()
        } else {
            (c as u32).to_be_bytes()
        });
    }
    out
}

#[test]
fn issue_56_utf16_and_utf32_text_are_decoded() {
    for le in [true, false] {
        assert_eq!(
            decode_text(&utf16("héllo\nworld", le)).unwrap(),
            "héllo\nworld"
        );
        assert_eq!(decode_text(&utf32("héllo 😀", le)).unwrap(), "héllo 😀");
    }
}

#[test]
fn issue_56_windows_1252_text_is_decoded() {
    // 0xE9 = é, 0x93/0x94 = curly quotes; none are valid UTF-8 here
    assert_eq!(
        decode_text(b"caf\xe9 \x93hi\x94").unwrap(),
        "café \u{201c}hi\u{201d}"
    );
}

#[test]
fn issue_56_non_utf8_text_gets_a_real_type() {
    for data in [
        utf16("hello there\n", true),
        utf32("hello there\n", false),
        b"caf\xe9\n".to_vec(),
    ] {
        let mut result = result_for(data);
        identify_real_filetype(&mut result);
        assert!(
            result
                .file_info
                .file_sub_type
                .contains(&RealFileSubType::Document(DocumentSubType::TXT)),
            "got {:?}",
            result.file_info.file_type
        );
    }
}

#[test]
fn issue_56_non_utf8_csv_is_detected() {
    assert!(check_csv(&utf16("a,b\n1,2\n", true)));
    assert!(check_csv(&utf32("a,b\n1,2\n", false)));
    assert!(check_csv(b"name,city\nren\xe9,paris\nann,rome\n"));
}

#[test]
fn issue_56_binary_is_still_not_text() {
    // NULs without a BOM, undefined 1252 bytes, bad UTF-32 length, high-byte noise
    assert!(decode_text(&[0x41, 0x00, 0x42, 0x00]).is_none());
    assert!(decode_text(&[0x81, 0x41]).is_none());
    assert!(decode_text(&[0xFF, 0xFE, 0, 0, 0x41, 0, 0]).is_none());
    assert!(decode_text(&[0xFF, 0xFE, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]).is_none());
    assert!(decode_text(&[0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00]).is_none());
    assert!(decode_text(b"").is_none());
}

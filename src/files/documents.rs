//! Magic-byte and content checks for documents.

use super::*;

/// Detects a modern Office file (docx/xlsx/pptx) by the presence of both a ZIP
/// signature and a `[Content_Types].xml` entry name. It can't say which Office
/// format; `ooxml_subtype` does that.
///
/// # Arguments
///
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Document` on a match, otherwise `Unknown`.
pub(super) fn check_ooxml(matches: &MagicMatches) -> RealFileType {
    // .docx/.xlsx/.pptx (Office Open XML) are ZIP archives internally, so
    // a plain PK signature alone can't tell one apart from a generic
    // .zip. Every OOXML package does, however, always carry an entry
    // named "[Content_Types].xml" -- checking for that name's bytes
    // alongside the ZIP signature recognizes the family without fully
    // parsing the archive's central directory. This still can't tell
    // Word from Excel from PowerPoint specifically; that would mean
    // looking for "word/document.xml" vs "xl/workbook.xml" vs
    // "ppt/presentation.xml" instead. Must run before check_zip in
    // identify_type, or these would already have matched as a plain
    // Archive by then.
    let is_zip = matches.contains(&[0x50, 0x4B, 0x03, 0x04]);
    let is_ooxml = matches.contains(b"[Content_Types].xml");
    if is_zip && is_ooxml {
        return RealFileType::Document;
    }
    RealFileType::Unknown
}

// Only called once check_ooxml has already confirmed the file is some
// kind of OOXML package -- picks out which one by scanning for the entry
// name each format's package always carries at a fixed path. Falls back
// to the generic OOXML variant if none of these match (a format this
// doesn't know about yet, or a package that's missing that entry).
/// Picks which Office format an OOXML package is from its main entry name.
/// Call only after `check_ooxml` matched.
///
/// # Arguments
///
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `DOCX`, `XLSX` (also used for .xlsb) or `PPTX`, or the generic `OOXML` if none is found.
pub(super) fn ooxml_subtype(matches: &MagicMatches) -> DocumentSubType {
    if matches.contains(b"word/document.xml") {
        return DocumentSubType::DOCX;
    }
    if matches.contains(b"xl/workbook.xml") {
        return DocumentSubType::XLSX;
    }
    // .xlsb (Excel Binary Workbook) is still an OOXML zip package, but
    // swaps every XML part for a binary (BIFF12) one -- its main part is
    // xl/workbook.bin, not xl/workbook.xml. Bucketed under XLSX rather
    // than its own subtype, same as this function already does for the
    // other three families.
    if matches.contains(b"xl/workbook.bin") {
        return DocumentSubType::XLSX;
    }
    if matches.contains(b"ppt/presentation.xml") {
        return DocumentSubType::PPTX;
    }
    DocumentSubType::OOXML
}

/// Detects a PDF by its `%PDF-` header: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
/// The fallback exists because PDF readers accept junk before the header.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Document` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_pdf(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 5
        && contents[0] == b'%'
        && contents[1] == b'P'
        && contents[2] == b'D'
        && contents[3] == b'F'
        && contents[4] == b'-'
    {
        return RealFileType::Document;
    }
    // Real PDF readers already tolerate junk before "%PDF-" -- a payload
    // could exploit that same leniency to dodge a fixed-offset check.
    if matches.contains(b"%PDF-") {
        return RealFileType::Document;
    }
    RealFileType::Unknown
}

/// Detects an old-style Microsoft container file (.doc, .xls, .ppt, and also
/// .msi and .msg, which share the same container).
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Document` on a match, otherwise `Unknown`. It can't tell the
/// formats apart; `ole_cfb_subtype` does that.
pub(super) fn check_ole_cfb(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Legacy (pre-2007) Office formats (.doc/.xls/.ppt) all use this same
    // Compound File Binary container -- and so do non-Office Microsoft
    // formats like .msi installers and .msg Outlook messages. This magic
    // number alone can't tell any of those apart, the same kind of
    // ambiguity as check_macho's fat-binary/Java-class collision -- doing
    // that would mean parsing the CFB directory structure for the
    // specific stream names each format actually stores.
    let sig = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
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
        return RealFileType::Document;
    }
    if matches.contains(&sig) {
        return RealFileType::Document;
    }
    RealFileType::Unknown
}

// Only called once check_ole_cfb has already confirmed the file is some
// kind of Compound File Binary container -- walks the File Allocation
// Table (FAT) to find the directory sectors, then reads each directory
// entry's stream/storage name looking for one of the three names each
// legacy Office format always carries (MS-DOC/XLS/PPT), the way the
// module comment on check_ole_cfb already says this needs to work: real
// structure, not another magic-byte scan.
//
// Deliberately linear rather than reconstructing the directory's
// red-black tree the spec describes -- the tree only matters for
// enumerating a live filesystem-like view of the container; spotting
// whether one particular stream name exists anywhere in it doesn't need
// that.
//
// Every read here is bounds-checked (`.get()`, never a bare index) and
// every sector-chain walk is capped against cycles -- this parses
// untrusted, potentially adversarial files, so a truncated header, an
// out-of-range sector pointer, or a FAT chain someone deliberately
// looped back on itself must fail closed (fall through to the generic
// OLECFB classification) instead of panicking or hanging.
//
// Scoped to CFB v3 (512-byte sectors) only -- that's what legacy Office
// documents actually use in practice. v4 (4096-byte sectors, mainly for
// >2GB containers) places sector 0 right after a 4096-byte first block
// rather than the fixed 512-byte header this reads; rather than get that
// offset wrong, v4 containers just fall back to the generic OLECFB
// classification below.
/// Works out which old Office format a container file is by reading the names
/// of the streams inside it (`WordDocument`, `Workbook`/`Book`, `PowerPoint Document`).
/// Call only after `check_ole_cfb` matched.
///
/// The directory entries are read one after another instead of rebuilt into
/// the tree the spec describes, since finding one stream name doesn't need it.
///
/// Reads untrusted data, so every read is bounds-checked and every chain walk
/// has a limit; bad input falls back to the generic type instead of panicking
/// or looping forever.
///
/// # Arguments
///
/// * `contents` - The whole file. Only 512-byte-sector (version 3) files are
///   parsed; version 4 files fall back to the generic type.
///
/// # Returns
///
/// `DOC`, `XLS` or `PPT`, or the generic `OLECFB` if no known stream is found
/// or the file is malformed.
pub(super) fn ole_cfb_subtype(contents: &[u8]) -> DocumentSubType {
    const FREESECT: u32 = 0xFFFFFFFF;
    const ENDOFCHAIN: u32 = 0xFFFFFFFE;
    const HEADER_SIZE: usize = 512;
    const SECTOR_SIZE: usize = 512;
    const DIFAT_IN_HEADER: usize = 109;
    const ENTRY_SIZE: usize = 128;

    let read_u16 = |off: usize| -> Option<u16> {
        contents
            .get(off..off + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        contents
            .get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };

    if contents.len() < HEADER_SIZE {
        return DocumentSubType::OLECFB;
    }
    let Some(sector_shift) = read_u16(30) else {
        return DocumentSubType::OLECFB;
    };
    if sector_shift != 9 {
        // Not a 512-byte-sector (v3) container -- see the v4 note above.
        return DocumentSubType::OLECFB;
    }
    let Some(num_fat_sectors) = read_u32(44) else {
        return DocumentSubType::OLECFB;
    };
    let Some(first_dir_sector) = read_u32(48) else {
        return DocumentSubType::OLECFB;
    };
    let Some(first_difat_sector) = read_u32(68) else {
        return DocumentSubType::OLECFB;
    };
    let Some(num_difat_sectors) = read_u32(72) else {
        return DocumentSubType::OLECFB;
    };

    // Sector `id` lives right after the fixed 512-byte header.
    let sector = |id: u32| -> Option<&[u8]> {
        let start = HEADER_SIZE.checked_add((id as usize).checked_mul(SECTOR_SIZE)?)?;
        contents.get(start..start.checked_add(SECTOR_SIZE)?)
    };

    // Collect every FAT sector's location: the first 109 come straight
    // from the header's own embedded DIFAT array, and any beyond that
    // come from chained DIFAT sectors (only needed for containers over
    // ~7MB at 512-byte sectors -- rare for legacy Office documents, but
    // real, so it's still followed rather than silently truncated).
    let mut fat_sector_ids = Vec::new();
    for i in 0..DIFAT_IN_HEADER.min(num_fat_sectors as usize) {
        match read_u32(76 + i * 4) {
            Some(id) if id != FREESECT => fat_sector_ids.push(id),
            _ => break,
        }
    }
    let mut difat_id = first_difat_sector;
    let mut difat_sectors_seen = 0usize;
    while difat_id != ENDOFCHAIN
        && difat_id != FREESECT
        && difat_sectors_seen < num_difat_sectors as usize
        && difat_sectors_seen < 4096
    {
        let Some(s) = sector(difat_id) else { break };
        // The last 4-byte slot in a DIFAT sector is the next DIFAT
        // sector's location, not a FAT sector pointer.
        let entries_per_sector = SECTOR_SIZE / 4 - 1;
        for i in 0..entries_per_sector {
            let Some(bytes) = s.get(i * 4..i * 4 + 4) else {
                break;
            };
            let id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if id == FREESECT {
                break;
            }
            fat_sector_ids.push(id);
        }
        let Some(next_bytes) = s.get(SECTOR_SIZE - 4..SECTOR_SIZE) else {
            break;
        };
        difat_id = u32::from_le_bytes([next_bytes[0], next_bytes[1], next_bytes[2], next_bytes[3]]);
        difat_sectors_seen += 1;
    }

    // Flatten every FAT sector's u32 entries into one lookup table:
    // fat[sector_id] gives the next sector in that sector's chain.
    let entries_per_fat_sector = SECTOR_SIZE / 4;
    let mut fat = vec![FREESECT; fat_sector_ids.len() * entries_per_fat_sector];
    for (slot, &fat_sector_id) in fat_sector_ids.iter().enumerate() {
        let Some(s) = sector(fat_sector_id) else {
            continue;
        };
        for i in 0..entries_per_fat_sector {
            let Some(bytes) = s.get(i * 4..i * 4 + 4) else {
                break;
            };
            fat[slot * entries_per_fat_sector + i] =
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
    }

    // Walk the directory sector chain. `seen.insert` doubles as both the
    // dedup and the cycle guard -- a chain that loops back on a sector it
    // already visited stops on the second visit rather than spinning.
    let mut dir_sector_ids = Vec::new();
    let mut current = first_dir_sector;
    let mut seen = std::collections::HashSet::new();
    while current != ENDOFCHAIN && current != FREESECT && seen.insert(current) {
        dir_sector_ids.push(current);
        match fat.get(current as usize) {
            Some(&next) => current = next,
            None => break,
        }
    }

    // Each 128-byte directory entry starts with a UTF-16LE name (up to 64
    // bytes) and a byte length for it at offset 64 -- read every entry in
    // every directory sector and check its name against the stream each
    // legacy Office format is known to store.
    for dir_sector_id in dir_sector_ids {
        let Some(s) = sector(dir_sector_id) else {
            continue;
        };
        for entry in s.chunks(ENTRY_SIZE) {
            if entry.len() < ENTRY_SIZE {
                continue;
            }
            let object_type = entry[66];
            // 1 = storage, 2 = stream, 5 = root storage; 0 is an
            // unused/unallocated slot with no meaningful name.
            if object_type == 0 {
                continue;
            }
            let name_len = u16::from_le_bytes([entry[64], entry[65]]) as usize;
            // name_len is a byte count that includes the trailing UTF-16
            // nul, and per spec can't exceed the 64-byte name field.
            if !(2..=64).contains(&name_len) {
                continue;
            }
            let name: String = entry[0..name_len - 2]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .filter_map(|u| char::from_u32(u as u32))
                .collect();

            match name.as_str() {
                "WordDocument" => return DocumentSubType::DOC,
                "Workbook" | "Book" => return DocumentSubType::XLS,
                "PowerPoint Document" => return DocumentSubType::PPT,
                _ => {}
            }
        }
    }

    DocumentSubType::OLECFB
}

/// Detects a compiled HTML Help (.chm) file: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::Document` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_chm(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Compiled HTML Help -- "ITSF" magic. Historically abused as a
    // malware delivery vector (CHM files can embed scripts).
    if contents.len() >= 4
        && contents[0] == b'I'
        && contents[1] == b'T'
        && contents[2] == b'S'
        && contents[3] == b'F'
    {
        return RealFileType::Document;
    }
    if matches.contains(b"ITSF") {
        return RealFileType::Document;
    }
    RealFileType::Unknown
}

//! Magic-byte and content checks for executables.

use super::*;

// Returns the byte offset where the ELF magic was found, so callers (like
// is_elf_shared_object) can read the rest of the header relative to where
// it actually starts -- not always 0, once a fallback match is involved.
/// Detects a Linux (ELF) executable by its 4-byte magic.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// Where the magic was found (0 normally, later for a shifted header), or
/// `None` if it's absent. Only the first match is reported.
pub(super) fn check_elf(contents: &[u8], matches: &MagicMatches) -> Option<usize> {
    let elf_magic = [0x7F, 0x45, 0x4C, 0x46];
    if contents.len() >= 4 && contents[0..4] == elf_magic {
        return Some(0);
    }
    matches.positions(&elf_magic).first().copied()
}

// e_type (offset 16, 2 bytes) tells ELF binaries and shared objects apart --
// ET_DYN (3) is a .so, ET_EXEC (2) is a regular executable. Byte order for
// that field follows EI_DATA at offset 5 (1 = little-endian, 2 = big-endian),
// since ELF (unlike PE) isn't always little-endian. `base` is where the ELF
// magic itself was found (see check_elf) -- every other header field is
// read relative to it, not a hardcoded 0, so a shifted/carved ELF header
// still gets its e_type read from the right place.
pub(super) const ET_DYN: u16 = 3;

/// Tells a shared library (.so) from a regular ELF executable by reading the
/// header's file-type field, honouring the file's byte order.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `base` - Where the ELF magic starts. Header fields are read relative to
///   it so a shifted header is still read correctly.
///
/// # Returns
///
/// `true` for a shared object. Also `false` when the file is too short to hold
/// the header field, so a truncated file reads as a plain executable.
pub(super) fn is_elf_shared_object(contents: &[u8], base: usize) -> bool {
    if contents.len() < base + 18 {
        return false;
    }
    let e_type = match contents[base + 5] {
        2 => u16::from_be_bytes([contents[base + 16], contents[base + 17]]),
        _ => u16::from_le_bytes([contents[base + 16], contents[base + 17]]),
    };
    e_type == ET_DYN
}

pub(super) const MACHO_MAGICKS: [[u8; 4]; 6] = [
    [0xFE, 0xED, 0xFA, 0xCE],
    [0xCE, 0xFA, 0xED, 0xFE],
    [0xFE, 0xED, 0xFA, 0xCF],
    [0xCF, 0xFA, 0xED, 0xFE],
    [0xCA, 0xFE, 0xBA, 0xBE],
    [0xBE, 0xBA, 0xFE, 0xCA],
];

/// Detects a macOS (Mach-O) executable, 32-bit, 64-bit or fat/universal: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
/// A fat binary has the same magic as a Java .class file, so a .class file
/// is reported as a Mac executable.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::MacExecutable` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_macho(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() >= 4 {
        match [contents[0], contents[1], contents[2], contents[3]] {
            // 32-bit Mach-O, either byte order.
            [0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE] => {
                return RealFileType::MacExecutable;
            }
            // 64-bit Mach-O, either byte order.
            [0xFE, 0xED, 0xFA, 0xCF] | [0xCF, 0xFA, 0xED, 0xFE] => {
                return RealFileType::MacExecutable;
            }
            // Fat/universal binary. Same magic number as a Java .class file --
            // a real collision, not a bug. Telling them apart needs more than
            // just these 4 bytes.
            [0xCA, 0xFE, 0xBA, 0xBE] | [0xBE, 0xBA, 0xFE, 0xCA] => {
                return RealFileType::MacExecutable;
            }
            _ => {}
        }
    }
    for magic in MACHO_MAGICKS.iter() {
        if matches.contains(magic) {
            return RealFileType::MacExecutable;
        }
    }
    RealFileType::Unknown
}

/// Detects a Windows executable: an `MZ` header at the start and a `PE\0\0`
/// signature at offset 0x3C, or both signatures found anywhere in the file.
///
/// # Arguments
///
/// * `contents` - The whole file. Under 64 bytes it is always `Unknown`.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::WinExecutable` on a match, otherwise `Unknown`. The fallback
/// only checks that both signatures exist somewhere, not that they line up.
pub(super) fn check_winexe(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    if contents.len() < 64 {
        return RealFileType::Unknown;
    }

    // A normal executable has a MZ firstly so if it's there we done.
    let mz = contents[0] == 0x4D && contents[1] == 0x5A;

    let pe = contents[0x3C] == 0x50
        && contents[0x3C + 1] == 0x45
        && contents[0x3C + 2] == 0x00
        && contents[0x3C + 3] == 0x00;

    if mz && pe {
        return RealFileType::WinExecutable;
    }

    if matches.contains(&[0x4D, 0x5A]) && matches.contains(&[0x50, 0x45, 0x00, 0x00]) {
        return RealFileType::WinExecutable;
    }
    RealFileType::Unknown
}

// Checks for a DLL assuming the MZ header starts at `base` rather than
// necessarily at offset 0 of the whole file -- lets check_dll re-run this
// same logic anchored at wherever a shifted MZ header turns up.
/// Checks for a DLL whose `MZ` header starts at `base`, so `check_dll` can
/// re-run the same test at a shifted header. Follows the pointer in
/// the header to the PE signature, then tests the DLL flag.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `base` - Where the `MZ` header starts (0 for a normal file).
///
/// # Returns
///
/// `Some(WinExecutable)` if it's a DLL. `None` if any header is missing, the
/// file is too short, or the DLL flag isn't set.
pub(super) fn check_dll_at(contents: &[u8], base: usize) -> Option<RealFileType> {
    if contents.len() < base + 0x40 {
        return None;
    }
    if !(contents[base] == 0x4D && contents[base + 1] == 0x5A) {
        return None;
    }
    let e_lfanew = base + 0x3C;
    let pe_off = base
        + u32::from_le_bytes([
            contents[e_lfanew],
            contents[e_lfanew + 1],
            contents[e_lfanew + 2],
            contents[e_lfanew + 3],
        ]) as usize;
    if contents.len() < pe_off + 4 {
        return None;
    }
    if !(contents[pe_off] == 0x50
        && contents[pe_off + 1] == 0x45
        && contents[pe_off + 2] == 0x00
        && contents[pe_off + 3] == 0x00)
    {
        return None;
    }
    // Characteristics is a 2-byte field 22 bytes into the COFF file header,
    // which itself starts right after the 4-byte "PE\0\0" signature.
    let characteristics_off = pe_off + 4 + 18;
    if contents.len() < characteristics_off + 2 {
        return None;
    }
    let characteristics = u16::from_le_bytes([
        contents[characteristics_off],
        contents[characteristics_off + 1],
    ]);
    const IMAGE_FILE_DLL: u16 = 0x2000;
    if characteristics & IMAGE_FILE_DLL != 0 {
        return Some(RealFileType::WinExecutable);
    }
    None
}

/// Detects a Windows DLL: a PE file with the DLL flag set. Tries the start of
/// the file first, then every other `MZ` position found in the file.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::WinExecutable` if a DLL is found, otherwise `Unknown`.
pub(super) fn check_dll(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // A DLL is a PE file with the IMAGE_FILE_DLL characteristic flag set --
    // same container format as an EXE, just flagged as a library instead.
    // Unlike check_winexe (which treats offset 0x3C as the header itself),
    // this reads e_lfanew the way it's actually meant to be used: as a
    // pointer to where the real PE header lives.
    if let Some(result) = check_dll_at(contents, 0) {
        return result;
    }
    // A dropped/appended PE payload might not start at offset 0 -- try
    // every other "MZ" position the shared scan already found and
    // re-check relative to it, same fallback idea as check_winexe's own
    // MZ/PE scan.
    for &i in matches.positions(&[0x4D, 0x5A]) {
        if i == 0 {
            continue;
        }
        if let Some(result) = check_dll_at(contents, i) {
            return result;
        }
    }
    RealFileType::Unknown
}

/// Detects a Windows shortcut (.lnk) by its 20-byte header: checks the expected position first, then falls back to the
/// shared scan so the signature is still found when it's shifted.
/// Shortcuts count as executables because they launch a target.
///
/// # Arguments
///
/// * `contents` - The whole file.
/// * `matches` - Positions of every known signature, from one pass over the file.
///
/// # Returns
///
/// `RealFileType::WinExecutable` on a match, otherwise `RealFileType::Unknown`.
pub(super) fn check_lnk(contents: &[u8], matches: &MagicMatches) -> RealFileType {
    // Windows shortcut files: a fixed 20-byte header made up of a
    // HeaderSize field plus the well-known shell-link CLSID. Long and
    // specific enough that false positives are unlikely, unlike the
    // shorter magic numbers above. Categorized as WinExecutable since a
    // .lnk's whole purpose is triggering execution of a target, even
    // though it isn't itself machine code -- LNK files are also a common
    // malware delivery vector, which is why they're worth checking for
    // here at all.
    let sig = [
        0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x46,
    ];
    if contents.len() >= sig.len() {
        let mut header_matches = true;
        for i in 0..sig.len() {
            if contents[i] != sig[i] {
                header_matches = false;
                break;
            }
        }
        if header_matches {
            return RealFileType::WinExecutable;
        }
    }
    if matches.contains(&sig) {
        return RealFileType::WinExecutable;
    }
    RealFileType::Unknown
}

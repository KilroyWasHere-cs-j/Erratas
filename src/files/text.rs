//! Magic-byte and content checks for text.

pub(super) fn looks_like_text(contents: &[u8]) -> bool {
    // Decodes UTF-8, BOM-marked UTF-16/32, or Windows-1252, and already
    // rejects empty files and binary control characters.
    decode_text(contents).is_some()
}

/// Decodes a file's bytes as text, trying the encodings Erratas supports.
///
/// Order matters: a UTF-32 LE BOM (`FF FE 00 00`) starts with the UTF-16 LE
/// BOM, so UTF-32 is checked first. UTF-8 comes before the legacy fallback
/// because valid UTF-8 is almost never accidental.
///
/// # Arguments
///
/// * `contents` - The whole file.
///
/// # Returns
///
/// The decoded text (BOM removed), or `None` if the file is empty, undecodable,
/// or contains control characters other than tab / newline / carriage return
/// (which means binary data).
pub(crate) fn decode_text(contents: &[u8]) -> Option<String> {
    // Empty files carry no text, so don't call them text
    if contents.is_empty() {
        return None;
    }

    let text: String = if let Some(t) = decode_utf32_bom(contents) {
        t?
    } else if contents.starts_with(&[0xFF, 0xFE]) {
        encoding_rs::UTF_16LE
            .decode_without_bom_handling_and_without_replacement(&contents[2..])?
            .into_owned()
    } else if contents.starts_with(&[0xFE, 0xFF]) {
        encoding_rs::UTF_16BE
            .decode_without_bom_handling_and_without_replacement(&contents[2..])?
            .into_owned()
    } else if let Ok(t) = std::str::from_utf8(contents) {
        t.to_string()
    } else {
        // Legacy fallback. NUL means binary (or BOM-less UTF-16), and these
        // bytes are undefined in Windows-1252, so a file with them isn't
        // really Windows-1252 text.
        if contents
            .iter()
            .any(|b| matches!(b, 0x00 | 0x81 | 0x8D | 0x8F | 0x90 | 0x9D))
        {
            return None;
        }
        let (t, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(contents);
        t.into_owned()
    };

    // Reject control characters other than tab / newline / carriage return
    if text
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
    {
        Some(text)
    } else {
        None
    }
}

/// Detects an HTML file by its opening tag: HTML has no magic bytes, so this
/// looks for `<!DOCTYPE html` or `<html` at the start of the file.
///
/// # Arguments
///
/// * `contents` - The whole file.
///
/// # Returns
///
/// `true` if, after an optional UTF-8 BOM and leading whitespace, the file
/// starts with either tag (any case) and the opening 1 KB is clean text. The
/// text check stops binary files that merely mention `<html` from matching.
pub(super) fn check_html(contents: &[u8]) -> bool {
    // Only the start matters; no need to read a whole large file as text.
    let head = &contents[..contents.len().min(1024)];
    let head = head.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(head);

    // A cut at 1 KB can split a multi-byte character, so decode leniently.
    let text = String::from_utf8_lossy(head);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return false;
    }

    let start = text.trim_start().to_ascii_lowercase();
    start.starts_with("<!doctype html") || start.starts_with("<html")
}

/// Decodes UTF-32 when the file starts with a UTF-32 BOM.
///
/// # Returns
///
/// `None` if there is no UTF-32 BOM (try other encodings), `Some(None)` if
/// there is one but the data is invalid (length not a multiple of 4, or an
/// invalid code point), `Some(Some(text))` on success.
pub(super) fn decode_utf32_bom(contents: &[u8]) -> Option<Option<String>> {
    let little_endian = if contents.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        true
    } else if contents.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        false
    } else {
        return None;
    };

    let body = &contents[4..];
    if !body.len().is_multiple_of(4) {
        return Some(None);
    }

    let mut text = String::with_capacity(body.len() / 4);
    for chunk in body.as_chunks::<4>().0 {
        let bytes = [chunk[0], chunk[1], chunk[2], chunk[3]];
        let code = if little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        };
        match char::from_u32(code) {
            Some(c) => text.push(c),
            None => return Some(None),
        }
    }
    Some(Some(text))
}

/// Detects a CSV file by its content: CSV has no magic bytes, so this checks
/// that the file is clean text laid out as rows with a consistent column count.
///
/// # Arguments
///
/// * `contents` - The whole file.
///
/// # Returns
///
/// `true` if the file is valid UTF-8 text with no binary control characters,
/// has at least two rows, and every row has the same number of fields (at
/// least two). Commas inside quoted fields are not counted as separators.
pub(super) fn check_csv(contents: &[u8]) -> bool {
    // Must decode cleanly (UTF-8/16/32 or Windows-1252); binary files like EXEs fail here fast.
    let Some(text) = decode_text(contents) else {
        return false;
    };
    let text = text.as_str();

    // Excel adds a BOM to the start of UTF-8 CSVs; it isn't part of the data.
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);

    // Control characters (NUL etc.) other than tab/newline/CR mean binary data.
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return false;
    }

    // Walk the text once, tracking quotes so commas and newlines inside a
    // quoted field aren't treated as separators. A doubled quote ("") inside
    // a field toggles twice, which leaves the state correct.
    let mut in_quotes = false;
    let mut fields_in_row = 1;
    let mut row_has_content = false;
    let mut row_field_counts: Vec<usize> = Vec::new();

    for c in text.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                row_has_content = true;
            }
            ',' if !in_quotes => {
                fields_in_row += 1;
                row_has_content = true;
            }
            // End of a row. Blank lines are skipped.
            '\n' if !in_quotes => {
                if row_has_content {
                    row_field_counts.push(fields_in_row);
                }
                fields_in_row = 1;
                row_has_content = false;
            }
            '\r' if !in_quotes => {}
            _ => row_has_content = true,
        }
    }

    // A quote that never closes means this isn't well-formed CSV.
    if in_quotes {
        return false;
    }

    // Last row may not end with a newline.
    if row_has_content {
        row_field_counts.push(fields_in_row);
    }

    // One row isn't enough evidence; a single line of prose with commas would match.
    let Some(&expected) = row_field_counts.first() else {
        return false;
    };

    row_field_counts.len() >= 2 && expected >= 2 && row_field_counts.iter().all(|&n| n == expected)
}

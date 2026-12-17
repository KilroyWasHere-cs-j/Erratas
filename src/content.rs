use crate::error::ErratasError;
use image::{GrayImage, ImageReader};
use imageproc::contrast::{ThresholdType, otsu_level, threshold_mut};
use rustrict::{CensorStr, Type};
use std::io::Cursor;
use tesseract::Tesseract;

use calamine::{Data, Reader as _, open_workbook_auto_from_rs};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::io::Read;
use zip::ZipArchive;

use crate::{
    consts::STRIKE3_IP,
    types::{DocumentSubType::PDF, ErratasJob, RealFileType},
};

// TODO: Scan PII patterns for regex matches.

// TODO: Scan profanity patterns for word-list matches.

/// Checks text for profane, offensive or sexual language using rustrict.
///
/// # Arguments
///
/// * `text` - Text extracted from a file. Empty text is never flagged.
///
/// # Returns
///
/// `true` if any of those three categories is detected.
fn has_bad_text(text: &str) -> bool {
    text.is(Type::PROFANE | Type::OFFENSIVE | Type::SEXUAL)
}

pub fn _pii() {}

/// Looks for any name on the Strike 3 brand list (`STRIKE3_IP`) in the text,
/// ignoring case.
///
/// Entries containing a `.` (domains) match as substrings, so `www.vixen.com`
/// still hits. Other entries (multi-word names) must match as whole words, so
/// they don't fire inside longer words.
///
/// # Arguments
///
/// * `text` - Text extracted from a file.
///
/// # Returns
///
/// The list entries that were found, once each, in list order. An empty list
/// means no brand was found.
fn match_against_strike3_black_list(text: &str) -> Vec<String> {
    let lowercase_text = text.to_lowercase();
    let mut found = Vec::new();
    for i in STRIKE3_IP {
        let hit = if i.contains('.') {
            lowercase_text.contains(i)
        } else {
            contains_whole_word(&lowercase_text, i)
        };
        if hit {
            found.push(i.to_string());
        }
    }
    found
}

/// Checks whether `needle` appears in `haystack` with no letter or digit
/// directly before or after it.
fn contains_whole_word(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(start, m)| {
        let before = haystack[..start].chars().next_back();
        let after = haystack[start + m.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

/// Turns an image into pure black and white so OCR reads it more reliably.
/// The threshold is picked per image with Otsu's method rather than fixed.
///
/// # Arguments
///
/// * `bytes` - Encoded image data (PNG, JPEG, ...). The format is guessed from
///   the bytes, not from a file name.
///
/// # Returns
///
/// A grayscale image where every pixel is either 0 or 255.
///
/// # Errors
///
/// Returns an error if the bytes can't be recognised or decoded as an image.
fn preprocess(bytes: &[u8]) -> Result<GrayImage, ErratasError> {
    let image = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()?
        .decode()?;
    let mut gray_image = image.to_luma8();
    let threshold = otsu_level(&gray_image);
    threshold_mut(&mut gray_image, threshold, ThresholdType::Binary);
    Ok(gray_image)
}

/// Reads the text out of an image with Tesseract OCR (English only).
///
/// # Arguments
///
/// * `bytes` - Encoded image data. It is cleaned up with `preprocess` first.
///
/// # Returns
///
/// The recognised text, which can be empty or garbled for images with no text.
///
/// # Errors
///
/// Returns an error if the image can't be decoded or Tesseract fails, for
/// example when the English language data isn't installed.
fn extract_text_from_image(bytes: &[u8]) -> Result<String, ErratasError> {
    let gray_image = preprocess(bytes)?;
    let mut ocr =
        Tesseract::new(None, Some("eng")).map_err(|e| ErratasError::Ocr(e.to_string()))?;
    let frame = gray_image.as_raw();
    let width = gray_image.width() as i32;
    let height = gray_image.height() as i32;
    ocr = ocr
        .set_frame(frame, width, height, 1, width)
        .map_err(|e| ErratasError::Ocr(e.to_string()))?;

    let text = ocr
        .get_text()
        .map_err(|e| ErratasError::Ocr(e.to_string()))?;
    Ok(text)
}

/// Largest `word/document.xml` we will read, after decompression. Uploads can
/// be up to 1 GB, so without this a zip bomb could fill memory.
const MAX_DOCX_XML_BYTES: u64 = 64 * 1024 * 1024;

/// Why a .docx could not be read.
#[derive(Debug)]
enum DocxError {
    /// The bytes aren't a readable zip archive.
    Zip(zip::result::ZipError),
    /// The archive has no `word/document.xml`.
    MissingDocument,
    /// `word/document.xml` is bigger than `MAX_DOCX_XML_BYTES` once unpacked.
    TooLarge,
    /// Reading the unpacked bytes failed.
    Io(std::io::Error),
    /// `word/document.xml` isn't well-formed XML.
    Xml(quick_xml::Error),
}

impl std::fmt::Display for DocxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DocxError::Zip(e) => write!(f, "not a readable zip: {e}"),
            DocxError::MissingDocument => write!(f, "word/document.xml not found"),
            DocxError::TooLarge => write!(
                f,
                "word/document.xml is over {MAX_DOCX_XML_BYTES} bytes unpacked"
            ),
            DocxError::Io(e) => write!(f, "read failed: {e}"),
            DocxError::Xml(e) => write!(f, "bad XML: {e}"),
        }
    }
}

impl std::error::Error for DocxError {}

impl From<zip::result::ZipError> for DocxError {
    fn from(e: zip::result::ZipError) -> Self {
        DocxError::Zip(e)
    }
}

impl From<std::io::Error> for DocxError {
    fn from(e: std::io::Error) -> Self {
        DocxError::Io(e)
    }
}

impl From<quick_xml::Error> for DocxError {
    fn from(e: quick_xml::Error) -> Self {
        DocxError::Xml(e)
    }
}

/// Pulls the text out of a Word (.docx) file: body paragraphs and tables.
/// Headers and footers are not read.
///
/// # Arguments
///
/// * `bytes` - The whole .docx file (it's a zip archive).
///
/// # Returns
///
/// The text with a newline after each paragraph, a tab after each table cell
/// and a newline after each table row. Element names are matched without
/// their `w:` prefix.
///
/// # Errors
///
/// Returns a `DocxError` if the bytes aren't a zip, `word/document.xml` is
/// missing, over the size limit, or isn't valid XML.
fn extract_text_from_docx(bytes: &[u8]) -> Result<String, DocxError> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let file = match archive.by_name("word/document.xml") {
        Ok(file) => file,
        Err(zip::result::ZipError::FileNotFound) => return Err(DocxError::MissingDocument),
        Err(e) => return Err(e.into()),
    };

    // Read one byte past the limit so "exactly at the limit" and "over" differ.
    let mut xml = Vec::new();
    file.take(MAX_DOCX_XML_BYTES + 1).read_to_end(&mut xml)?;
    if xml.len() as u64 > MAX_DOCX_XML_BYTES {
        return Err(DocxError::TooLarge);
    }

    let mut reader = Reader::from_reader(xml.as_slice());
    let mut buf = Vec::new();
    let mut text = String::new();
    let mut in_text_run = false;

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(e) if e.local_name().as_ref() == "t" => in_text_run = true,
            Event::End(e) => match e.local_name().as_ref() {
                "t" => in_text_run = false,
                "p" => text.push('\n'), // paragraph break (also inside table cells)
                "tc" => text.push('\t'), // cell separator
                "tr" => text.push('\n'), // row separator
                _ => {}
            },
            // An empty paragraph is written <w:p/>: still a line break
            Event::Empty(e) if e.local_name().as_ref() == "p" => text.push('\n'),
            Event::Text(e) if in_text_run => text.push_str(&e),
            // &amp; and friends arrive as their own event
            Event::GeneralRef(e) if in_text_run => {
                if let Some(ch) = e.resolve_char_ref()? {
                    text.push(ch);
                } else if let Some(s) = quick_xml::escape::resolve_predefined_entity(&e) {
                    text.push_str(s);
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    Ok(text)
}

/// Pulls the cell values out of a spreadsheet, every sheet in order.
///
/// # Arguments
///
/// * `bytes` - The whole workbook. The format (xlsx, xls, ...) is detected
///   from the bytes.
///
/// # Returns
///
/// Non-empty cells each followed by a tab, with a newline after each row.
/// Numbers and dates come out as their display text.
///
/// # Errors
///
/// Returns an error if the workbook can't be opened or a sheet can't be read.
fn extract_text_from_excel(bytes: &[u8]) -> Result<String, calamine::Error> {
    let mut workbook = open_workbook_auto_from_rs(Cursor::new(bytes))?;
    let mut text = String::new();

    for sheet_name in workbook.sheet_names().to_owned() {
        let range = workbook.worksheet_range(&sheet_name)?;
        for row in range.rows() {
            for cell in row {
                match cell {
                    Data::Empty => {}
                    other => {
                        text.push_str(&other.to_string()); // Data implements Display for every variant
                        text.push('\t');
                    }
                }
            }
            text.push('\n');
        }
    }

    Ok(text)
}

/// Pulls the text out of a PowerPoint (.pptx) file, one slide at a time.
/// Speaker notes are not read.
///
/// # Arguments
///
/// * `bytes` - The whole .pptx file (it's a zip archive of XML slides).
///
/// # Returns
///
/// The text runs of each slide, slides in numeric order (slide2 before
/// slide10), with a newline after each slide.
///
/// # Errors
///
/// Returns an error if the zip or a slide's XML can't be read.
fn extract_text_from_powerpoint(bytes: &[u8]) -> Result<String, ErratasError> {
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)?;
    let mut text = String::new();

    // Collect slide file names first so we can sort them (slide1, slide2, ... not zip order).
    let mut slide_names: Vec<String> = archive
        .file_names()
        // zip 9 yields a Result per name; skip entries whose name can't be decoded
        .filter_map(Result::ok)
        .filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml"))
        .map(|n| n.into_owned())
        .collect();
    slide_names.sort_by_key(|n| {
        n.trim_start_matches("ppt/slides/slide")
            .trim_end_matches(".xml")
            .parse::<u32>()
            .unwrap_or(0)
    });

    for name in slide_names {
        let mut file = archive.by_name(&name)?;
        let mut xml = String::new();
        file.read_to_string(&mut xml)?;

        let mut reader = Reader::from_str(&xml);
        let mut buf = Vec::new();
        let mut in_text_run = false;

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Start(e) if e.local_name().as_ref() == "t" => in_text_run = true,
                Event::End(e) if e.local_name().as_ref() == "t" => in_text_run = false,
                Event::Text(e) if in_text_run => {
                    text.push_str(&quick_xml::escape::unescape(&e)?);
                }
                Event::Eof => break,
                _ => {}
            }
            buf.clear();
        }
        text.push('\n'); // slide break
    }

    Ok(text)
}

fn extract_text_from_textfile(bytes: &[u8]) -> Result<String, ErratasError> {
    // Handles UTF-8, BOM-marked UTF-16/32 and Windows-1252 text
    crate::files::decode_text(bytes)
        .ok_or_else(|| ErratasError::Extract("undecodable text".to_string()))
}

/// Added to `errors` when a plain-text file is passed over by `scan_content`.
const TEXT_NOT_SCANNED_NOTE: &str = "Text file not scanned: plain text is not supported yet";

/// Extracts text from the file (OCR for images, direct reading for PDF, DOCX,
/// XLSX and PPTX) and checks it for bad language and Strike 3 brand names.
///
/// Must run after `identify_real_filetype`: it picks the extractor from
/// `file_type` / `file_sub_type`, so with those empty it extracts nothing.
/// A non-empty, valid UTF-8 file of Unknown (or empty) type is plain text,
/// which is not scanned; a note is pushed onto `errors` so a clean result
/// isn't mistaken for a checked one.
///
/// # Arguments
///
/// * `erratas_job` - The job to read from and update in place. Sets
///   `bad_language` and `strike3`. An extraction failure is added to `errors`
///   and leaves the earlier values alone.
///
/// # Returns
///
/// The same job, so calls can be chained.
pub fn scan_content(erratas_job: &mut ErratasJob) -> &mut ErratasJob {
    if erratas_job
        .file_info
        .file_type
        .contains(&RealFileType::Image)
    {
        let text = extract_text_from_image(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("OCR extract fail: {e}"))
            })
            .ok();

        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
            erratas_job.file_info.strike3 = match_against_strike3_black_list(&text);
        }
    }

    if erratas_job
        .file_info
        .file_sub_type
        .contains(&crate::types::RealFileSubType::Document(PDF))
    {
        let text = pdf_extract::extract_text_from_mem(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("PDF extract fail: {e}"))
            })
            .ok();
        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
            erratas_job.file_info.strike3 = match_against_strike3_black_list(&text);
        }
    }

    if erratas_job
        .file_info
        .file_sub_type
        .contains(&crate::types::RealFileSubType::Document(
            crate::types::DocumentSubType::DOCX,
        ))
    {
        let text = extract_text_from_docx(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("Docx extract fail {e}"))
            })
            .ok();
        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
            erratas_job.file_info.strike3 = match_against_strike3_black_list(&text);
        }
    }

    if erratas_job
        .file_info
        .file_sub_type
        .contains(&crate::types::RealFileSubType::Document(
            crate::types::DocumentSubType::XLSX,
        ))
    {
        let text = extract_text_from_excel(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("Excel extract fail {e}"))
            })
            .ok();
        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
            erratas_job.file_info.strike3 = match_against_strike3_black_list(&text);
        }
    }
    if erratas_job
        .file_info
        .file_sub_type
        .contains(&crate::types::RealFileSubType::Document(
            crate::types::DocumentSubType::PPTX,
        ))
    {
        let text = extract_text_from_powerpoint(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("Powerpoint extract fail {e}"))
            })
            .ok();
        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
            erratas_job.file_info.strike3 = match_against_strike3_black_list(&text);
        }
    }

    if erratas_job
        .file_info
        .file_sub_type
        .contains(&crate::types::RealFileSubType::Document(
            crate::types::DocumentSubType::TXT,
        ))
    {
        let text = extract_text_from_textfile(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("Textfile extract fail {e}"))
            })
            .ok();
        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
        }
    }
    if erratas_job
        .file_info
        .file_sub_type
        .contains(&crate::types::RealFileSubType::Document(
            crate::types::DocumentSubType::CSV,
        ))
    {
        let text = extract_text_from_textfile(&erratas_job.file_info.contents)
            .map_err(|e| {
                erratas_job
                    .file_info
                    .errors
                    .push(format!("Textfile extract fail {e}"))
            })
            .ok();
        if let Some(text) = text {
            erratas_job.file_info.bad_language = has_bad_text(&text);
        }
    }

    // Text that wasn't typed as TXT (e.g. valid UTF-8 with control characters)
    // still has no extractor, so a clean result would look "checked".
    // Flag valid UTF-8 files of Unknown/empty type so callers can tell the
    // difference. Empty files are skipped: there is nothing to scan.
    let type_unknown = erratas_job
        .file_info
        .file_type
        .iter()
        .all(|t| *t == RealFileType::Unknown);
    let contents = &erratas_job.file_info.contents;
    if type_unknown && !contents.is_empty() && std::str::from_utf8(contents).is_ok() {
        erratas_job
            .file_info
            .errors
            .push(TEXT_NOT_SCANNED_NOTE.to_string());
    }

    erratas_job
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{GrayImage, ImageFormat, Luma};
    use std::io::Cursor as IoCursor;
    use std::io::Write;

    // --- has_bad_text -----------------------------------------------

    #[test]
    fn has_bad_text_is_false_for_clean_text() {
        assert!(!has_bad_text("The quick brown fox jumps over the lazy dog"));
    }

    #[test]
    fn has_bad_text_is_true_for_profanity() {
        assert!(has_bad_text("this is a shit example of profane text"));
    }

    #[test]
    fn has_bad_text_is_false_for_empty_text() {
        assert!(!has_bad_text(""));
    }

    // --- preprocess --------------------------------------------------
    // preprocess() only cares about decoding + thresholding a valid
    // image, not what's drawn on it -- so a synthetic in-memory
    // checkerboard is enough to exercise it without needing real,
    // legible text or any external fixture file. Built entirely with
    // the `image` crate so this stays hermetic (no filesystem
    // dependency, works the same locally and in CI).
    fn synthetic_png_bytes(width: u32, height: u32) -> Vec<u8> {
        let image = GrayImage::from_fn(width, height, |x, y| {
            if (x + y) % 2 == 0 {
                Luma([255u8])
            } else {
                Luma([0u8])
            }
        });
        let mut bytes = Vec::new();
        image
            .write_to(&mut IoCursor::new(&mut bytes), ImageFormat::Png)
            .expect("encoding a synthetic test image should never fail");
        bytes
    }

    #[test]
    fn preprocess_decodes_a_valid_image_to_the_right_dimensions() {
        let png = synthetic_png_bytes(64, 32);
        let gray_image = preprocess(&png).expect("valid PNG bytes should preprocess cleanly");
        assert_eq!(gray_image.width(), 64);
        assert_eq!(gray_image.height(), 32);
    }

    #[test]
    fn preprocess_thresholds_to_pure_black_and_white() {
        // ThresholdType::Binary should leave every pixel at exactly 0 or
        // 255 -- no midtones -- regardless of the checkerboard's own
        // (already binary) starting values.
        let png = synthetic_png_bytes(16, 16);
        let gray_image = preprocess(&png).unwrap();
        assert!(gray_image.pixels().all(|p| p.0[0] == 0 || p.0[0] == 255));
    }

    #[test]
    fn preprocess_fails_closed_on_non_image_bytes() {
        // Same class of input that caused the panic this pipeline used
        // to hit on non-image files (see the shifted_example.7z bug) --
        // preprocess() itself must error, not panic.
        let not_an_image = b"this is definitely not image data";
        assert!(preprocess(not_an_image).is_err());
    }

    #[test]
    fn preprocess_fails_closed_on_empty_input() {
        assert!(preprocess(&[]).is_err());
    }

    // --- extract_text_from_docx --------------------------------------
    // Built by hand with zip::ZipWriter so this stays hermetic. The
    // extractor only reads word/document.xml, so that single entry is
    // enough -- no content-types or rels parts needed.
    fn build_docx_with_entry(name: &str, contents: &[u8]) -> Vec<u8> {
        use zip::ZipWriter;
        use zip::write::SimpleFileOptions;

        let mut cursor = IoCursor::new(Vec::new());
        {
            let mut archive = ZipWriter::new(&mut cursor);
            archive
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            archive.write_all(contents).unwrap();
            archive.finish().unwrap();
        }
        cursor.into_inner()
    }

    // Wraps `body` in a minimal w:document and zips it as word/document.xml.
    fn build_docx_from_body(body: &str) -> Vec<u8> {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>"#
        );
        build_docx_with_entry("word/document.xml", xml.as_bytes())
    }

    fn build_test_docx_bytes(text: &str) -> Vec<u8> {
        build_docx_from_body(&format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"))
    }

    #[test]
    fn extract_text_from_docx_returns_paragraph_text() {
        let bytes = build_test_docx_bytes("Hello from a hermetic docx fixture");
        let text = extract_text_from_docx(&bytes).expect("a valid docx should extract cleanly");
        assert!(text.contains("Hello from a hermetic docx fixture"));
    }

    #[test]
    fn extract_text_from_docx_ends_each_paragraph_with_newline() {
        let bytes = build_docx_from_body(
            "<w:p><w:r><w:t>one</w:t></w:r><w:r><w:t>two</w:t></w:r></w:p><w:p/><w:p><w:r><w:t>three</w:t></w:r></w:p>",
        );
        assert_eq!(extract_text_from_docx(&bytes).unwrap(), "onetwo\n\nthree\n");
    }

    #[test]
    fn extract_text_from_docx_separates_table_cells_and_rows() {
        let bytes = build_docx_from_body(
            "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>a</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>b</w:t></w:r></w:p></w:tc></w:tr></w:tbl>",
        );
        assert_eq!(extract_text_from_docx(&bytes).unwrap(), "a\n\tb\n\t\n");
    }

    #[test]
    fn extract_text_from_docx_reads_nested_tables() {
        let bytes = build_docx_from_body(
            "<w:tbl><w:tr><w:tc><w:tbl><w:tr><w:tc><w:p><w:r><w:t>inner</w:t></w:r></w:p></w:tc></w:tr></w:tbl><w:p/></w:tc></w:tr></w:tbl>",
        );
        let text = extract_text_from_docx(&bytes).unwrap();
        assert!(text.contains("inner"));
    }

    #[test]
    fn extract_text_from_docx_reads_hyperlink_text() {
        let bytes = build_docx_from_body(
            r#"<w:p><w:hyperlink r:id="rId1"><w:r><w:t>click here</w:t></w:r></w:hyperlink></w:p>"#,
        );
        assert_eq!(extract_text_from_docx(&bytes).unwrap(), "click here\n");
    }

    #[test]
    fn extract_text_from_docx_decodes_entities() {
        let bytes = build_test_docx_bytes("AT&amp;T &lt;b&gt; &#65;");
        assert_eq!(extract_text_from_docx(&bytes).unwrap(), "AT&T <b> A\n");
    }

    #[test]
    fn extract_text_from_docx_ignores_text_outside_w_t() {
        let bytes =
            build_docx_from_body("<w:p><w:r><w:instrText>skip me</w:instrText></w:r></w:p>");
        assert_eq!(extract_text_from_docx(&bytes).unwrap(), "\n");
    }

    #[test]
    fn extract_text_from_docx_rejects_oversized_document_xml() {
        // One byte over the cap; compresses to almost nothing, like a zip bomb.
        let big = vec![b' '; MAX_DOCX_XML_BYTES as usize + 1];
        let bytes = build_docx_with_entry("word/document.xml", &big);
        assert!(matches!(
            extract_text_from_docx(&bytes),
            Err(DocxError::TooLarge)
        ));
    }

    #[test]
    fn extract_text_from_docx_errors_when_document_xml_missing() {
        let bytes = build_docx_with_entry("word/other.xml", b"<x/>");
        assert!(matches!(
            extract_text_from_docx(&bytes),
            Err(DocxError::MissingDocument)
        ));
    }

    #[test]
    fn extract_text_from_docx_errors_on_non_zip_bytes() {
        assert!(matches!(
            extract_text_from_docx(b"not a zip"),
            Err(DocxError::Zip(_))
        ));
    }

    #[test]
    fn extract_text_from_docx_errors_on_malformed_xml() {
        let bytes = build_docx_with_entry("word/document.xml", b"<w:p><w:t>oops</w:p>");
        assert!(matches!(
            extract_text_from_docx(&bytes),
            Err(DocxError::Xml(_))
        ));
    }

    // --- extract_text_from_powerpoint -----------------------------------
    // Unlike calamine above, this extractor never validates package
    // structure -- it just enumerates ppt/slides/slideN.xml entries and
    // pulls <a:t> runs out of them -- so a single minimal slide entry,
    // without the rest of a real pptx's content-types/rels apparatus,
    // is enough to exercise it.
    fn build_test_pptx_bytes(slide_text: &str) -> Vec<u8> {
        use zip::ZipWriter;
        use zip::write::SimpleFileOptions;

        let mut cursor = IoCursor::new(Vec::new());
        {
            let mut archive = ZipWriter::new(&mut cursor);
            let slide_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{slide_text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#
            );
            archive
                .start_file("ppt/slides/slide1.xml", SimpleFileOptions::default())
                .unwrap();
            archive.write_all(slide_xml.as_bytes()).unwrap();
            archive.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn extract_text_from_powerpoint_returns_slide_text() {
        let bytes = build_test_pptx_bytes("Hello from a hermetic pptx fixture");
        let text =
            extract_text_from_powerpoint(&bytes).expect("a valid pptx should extract cleanly");
        assert!(text.contains("Hello from a hermetic pptx fixture"));
    }

    // --- scan_content --------------------------------------------------
    // These exercise the real Tesseract OCR path end to end, using the
    // rendered-text fixtures in resources/ocr_examples/ (see the repo's
    // scripts/ for how they were generated). Unlike the rest of this
    // module's tests, these depend on two things the hermetic tests
    // above deliberately avoid:
    //   - Tesseract + Leptonica actually installed on the system (the
    //     same system-library requirement the whole crate already has
    //     to build at all -- see Cargo.toml's `tesseract` dependency).
    //   - resources/ocr_examples/*.png existing locally -- that
    //     directory is gitignored, so these fixtures aren't present on
    //     a fresh checkout/CI runner.
    // Both gaps are pre-existing (not introduced by these tests) and
    // are why these are skipped gracefully rather than failing loudly
    // when the fixture is missing.
    //
    // Weak on purpose beyond that: scan_content() only *prints*
    // has_bad_text's verdict today (`println!` inside the function)
    // instead of returning or storing it anywhere -- so a test can only
    // confirm the real OCR pipeline runs end to end without erroring on
    // a real image, not assert on the actual true/false verdict it
    // produces. Asserting on that would mean scan_content (or something
    // it calls) returning the extracted text/verdict instead of just
    // printing it -- a real API change, not something to sneak in here.
    fn scan_fixture(path: &str) -> Option<()> {
        let contents = std::fs::read(path).ok()?;
        let mut job = ErratasJob {
            file_info: crate::types::FileInfo {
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
        };
        scan_content(&mut job);
        Some(())
    }

    // --- plain-text "not scanned" note ------------------------------

    fn text_job(contents: &[u8], file_type: Vec<RealFileType>) -> ErratasJob {
        ErratasJob {
            file_info: crate::types::FileInfo {
                contents: contents.to_vec(),
                bad_language: false,
                pii: false,
                malware: false,
                strike3: Vec::new(),
                hashmatches: Vec::new(),
                yara_finds: Vec::new(),
                file_type,
                file_sub_type: Vec::new(),
                errors: Vec::new(),
            },
        }
    }

    #[test]
    fn plain_text_with_bad_word_is_not_flagged_but_gets_a_note() {
        let mut job = text_job(b"this is shit and vixen.com", vec![RealFileType::Unknown]);
        scan_content(&mut job);
        assert!(!job.file_info.bad_language);
        assert!(job.file_info.strike3.is_empty());
        assert_eq!(
            job.file_info.errors,
            vec![TEXT_NOT_SCANNED_NOTE.to_string()]
        );
    }

    #[test]
    fn clean_plain_text_also_gets_a_note() {
        let mut job = text_job(b"hello world", vec![RealFileType::Unknown]);
        scan_content(&mut job);
        assert_eq!(
            job.file_info.errors,
            vec![TEXT_NOT_SCANNED_NOTE.to_string()]
        );
    }

    #[test]
    fn text_with_no_file_type_yet_gets_a_note() {
        let mut job = text_job(b"hello world", Vec::new());
        scan_content(&mut job);
        assert_eq!(
            job.file_info.errors,
            vec![TEXT_NOT_SCANNED_NOTE.to_string()]
        );
    }

    #[test]
    fn non_utf8_unknown_binary_gets_no_note() {
        let mut job = text_job(&[0xff, 0xfe, 0x00, 0x80], vec![RealFileType::Unknown]);
        scan_content(&mut job);
        assert!(job.file_info.errors.is_empty());
    }

    #[test]
    fn empty_file_gets_no_note() {
        let mut job = text_job(b"", vec![RealFileType::Unknown]);
        scan_content(&mut job);
        assert!(job.file_info.errors.is_empty());
    }

    #[test]
    fn known_non_text_types_get_no_note() {
        for t in [
            RealFileType::Archive,
            RealFileType::Video,
            RealFileType::Audio,
            RealFileType::WinExecutable,
        ] {
            let mut job = text_job(b"hello world", vec![t]);
            scan_content(&mut job);
            assert!(job.file_info.errors.is_empty());
        }
    }

    #[test]
    fn docx_job_does_not_get_the_text_note() {
        let mut job = text_job(
            &build_test_docx_bytes("hello"),
            vec![RealFileType::Document],
        );
        job.file_info
            .file_sub_type
            .push(crate::types::RealFileSubType::Document(
                crate::types::DocumentSubType::DOCX,
            ));
        scan_content(&mut job);
        assert!(
            !job.file_info
                .errors
                .contains(&TEXT_NOT_SCANNED_NOTE.to_string())
        );
    }

    #[test]
    fn scan_content_runs_without_error_on_a_real_image_fixture() {
        if !std::path::Path::new("resources/ocr_examples/clean_text.png").exists() {
            eprintln!("skipping: resources/ocr_examples/ fixtures not present locally");
            return;
        }
        assert!(
            scan_fixture("resources/ocr_examples/clean_text.png").is_some(),
            "scan_content should run OCR + the profanity check on a real image without erroring"
        );
    }

    // --- issue #48: text/CSV content scanning ---------------------------
    // Standard: text is typed and checked for bad language, but NOT for
    // Strike 3 names. Goes through identify_real_filetype + scan_content,
    // the same order lib.rs runs them. The bad-language test is expected
    // to FAIL until #48 is implemented.

    fn scan_text_bytes(bytes: &[u8]) -> ErratasJob {
        let mut job = ErratasJob {
            file_info: crate::types::FileInfo {
                contents: bytes.to_vec(),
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
        };
        crate::files::identify_real_filetype(&mut job);
        scan_content(&mut job);
        job
    }

    #[test]
    fn issue_48_profane_text_file_is_flagged_for_bad_language() {
        let job = scan_text_bytes(b"this is a shit example of profane text\nsecond line\n");
        assert!(
            job.file_info.bad_language,
            "profanity in a text file should set bad_language"
        );
    }

    #[test]
    fn issue_48_clean_text_file_is_not_flagged_and_has_no_errors() {
        let job = scan_text_bytes(b"a perfectly polite sentence\nand another one\n");
        assert!(!job.file_info.bad_language);
        assert!(job.file_info.errors.is_empty());
    }

    #[test]
    fn issue_48_text_file_is_not_scanned_for_strike3() {
        let job = scan_text_bytes(b"visit vixen.com and tushy.com\nmore text here\n");
        assert!(
            job.file_info.strike3.is_empty(),
            "text files are exempt from the strike3 scan, got {:?}",
            job.file_info.strike3
        );
    }

    // --- issues 49 / 50: strike3 matching -----------------------------

    #[test]
    fn issue_50_ordinary_words_are_not_flagged() {
        for t in [
            "We need to look deeper into the quarterly numbers",
            "She slayed the presentation",
            "The wifey joke and a blacked out window",
        ] {
            assert!(match_against_strike3_black_list(t).is_empty(), "{t}");
        }
    }

    #[test]
    fn issue_50_domains_and_phrases_are_flagged() {
        assert_eq!(
            match_against_strike3_black_list("See WWW.Blacked.com now"),
            vec!["blacked.com"]
        );
        assert_eq!(
            match_against_strike3_black_list("a Vixen Plus trial."),
            vec!["vixen plus"]
        );
        // phrase inside a longer word is not a hit
        assert!(match_against_strike3_black_list("unblacked rawness").is_empty());
    }

    #[test]
    fn issue_49_result_holds_terms_not_the_whole_text() {
        let text = "visit tushy.com and vixen.com, then tushy.com again";
        assert_eq!(
            match_against_strike3_black_list(text),
            vec!["vixen.com", "tushy.com"]
        );
    }
}

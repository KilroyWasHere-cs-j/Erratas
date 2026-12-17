//! The error type returned by Erratas' library functions.

use thiserror::Error;

/// Everything that can make a scan step fail. Implements `std::error::Error`,
/// so callers can still use `?` into `Box<dyn Error>`.
#[derive(Debug, Error)]
pub enum ErratasError {
    /// Reading a file, binding or talking on a socket, and similar I/O.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An image couldn't be recognised or decoded.
    #[error("image error: {0}")]
    Image(#[from] image::ImageError),

    /// Tesseract failed to start, take the image, or read text.
    #[error("OCR error: {0}")]
    Ocr(String),

    /// A YARA rule file didn't compile.
    #[error("YARA error: {0}")]
    Yara(String),

    /// Text couldn't be pulled out of a document (zip, XML or encoding problem).
    #[error("text extraction error: {0}")]
    Extract(String),

    /// Writing the JSON scan result failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<zip::result::ZipError> for ErratasError {
    fn from(e: zip::result::ZipError) -> Self {
        Self::Extract(e.to_string())
    }
}

impl From<quick_xml::Error> for ErratasError {
    fn from(e: quick_xml::Error) -> Self {
        Self::Extract(e.to_string())
    }
}

impl From<quick_xml::escape::EscapeError> for ErratasError {
    fn from(e: quick_xml::escape::EscapeError) -> Self {
        Self::Extract(e.to_string())
    }
}

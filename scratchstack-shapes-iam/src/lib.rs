//! Scratchstack service API shapes.
//!
//! This crate contains the shapes used in the API of AWS services implemented by Scratchstack.
//! These shapes are used in the request and response bodies of the API. This crate is intended to
//! be used as a dependency by the service implementations and clients that need to interact with
//! the services.
#![warn(clippy::all)]
#![allow(clippy::manual_range_contains)]
#![deny(
    missing_docs,
    rustdoc::bare_urls,
    rustdoc::broken_intra_doc_links,
    rustdoc::invalid_codeblock_attributes,
    rustdoc::private_intra_doc_links,
    rustdoc::unescaped_backticks
)]
#![cfg_attr(doc, feature(doc_cfg))]

use scratchstack_hakari as _;

/// The actions (operation names) callable on this service, and the API version.
pub mod action;

/// Error metadata type that contains a union of all possible errors returned by operations in this service.
pub mod error_meta;

/// Operation input and output shapes.
pub mod operation;

/// General types used in the API.
pub mod types;

/// Indicate whether the specified marker is valid.
pub(crate) fn is_marker_valid(marker: impl AsRef<str>) -> bool {
    let marker = marker.as_ref();
    !marker.is_empty() && marker.chars().all(|c| c >= '\x20' && c <= '\u{ff}')
}

/// Indicate whether the given `max_items` value is valid.
///
/// `max_items` must be between 1 and 1000 inclusive.
pub(crate) fn is_max_items_valid(max_items: usize) -> bool {
    max_items > 0 && max_items <= 1000
}

/// Parse and validate a marker field for pagination for Clap.
#[cfg(feature = "clap")]
pub fn clap_parse_marker(marker: &str) -> Result<String, String> {
    if !is_marker_valid(marker) {
        Err("Invalid marker".to_string())
    } else {
        Ok(marker.to_owned())
    }
}

/// Parse and validate a `max_items` field for Clap.
#[cfg(feature = "clap")]
pub fn clap_parse_max_items(max_items: &str) -> Result<usize, String> {
    let max_items = max_items.parse().map_err(|e| format!("max_items must be a valid integer: {e}"))?;
    if !is_max_items_valid(max_items) {
        Err("Invalid max_items".to_string())
    } else {
        Ok(max_items)
    }
}

#[cfg(test)]
mod tests {
    #[test_log::test]
    fn test_create_user_invalid_name() {
        // Spaces and `!` are not in the allowed character set.
        let result = crate::operation::CreateUserInternalRequest::builder()
            .user_name("bad name!".to_string())
            .account_id("123456789012".to_string())
            .build();
        assert!(result.is_err(), "Building a request with an invalid user name must fail");
    }
}

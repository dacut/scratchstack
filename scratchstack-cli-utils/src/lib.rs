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
    rustdoc::invalid_html_tags,
    rustdoc::private_intra_doc_links,
    rustdoc::unescaped_backticks
)]
#![cfg_attr(doc, feature(doc_cfg))]

use scratchstack_hakari as _;

use std::{fmt::Display, str::FromStr};

/// AWS CLI shorthand notation shapes.
mod shorthand;
pub use shorthand::*;

#[cfg(test)]
mod tests;

/// Parses a string into a list of values for Clap.
pub fn parse_list<T>(value_str: &str) -> Result<Vec<T>, String>
where
    T: FromStr,
    T::Err: Display,
{
    value_str
        .split(',')
        .map(|s| s.trim().parse::<T>().map_err(|e| format!("Failed to parse list item '{s}': {e}")))
        .collect()
}

//! AWS API request signatures verification routines.
//!
//! The `scratchstack_aws_signature` crate provides
//! AWS [SigV4](http://docs.aws.amazon.com/general/latest/gr/signature-version-4.html)
//! _validation_ routines. This *is not* the library you want if you just want to call AWS services
//! or other services that use AWS SigV4 signatures. To sign outgoing requests, use the
//! [AWS SDK for Rust](https://github.com/awslabs/aws-sdk-rust) or, for signing alone,
//! [aws-sigv4](https://docs.rs/aws-sigv4/).
//!
//! If you are attempting to perform AWS SigV4 verification using AWS-vended credentials, this
//! library also ___will not work for you___. You need the caller's secret key (or a derivative),
//! and AWS does not allow this for obvious reasons. Instead, you should be using [API Gateway with
//! IAM authentication](https://docs.aws.amazon.com/apigateway/latest/developerguide/permissions.html).
//!
//! On the other hand, if you have your own ecosystem of AWS-like credentials and are developing
//! mock-AWS services or other services that need to use AWS SigV4, this _might_ be the right
//! crate for you.
//!
//! Users upgrading from an earlier version should consult the [migration guides][migration],
//! which cover 0.11 to 0.12 and 0.10 to 0.12.
//!
//! # Feature flags
//! Two flags are enabled by default:
//! * `axum`: Provides `AwsSigV4VerifierLayer`, a Tower layer that runs validation as middleware
//!   and attaches the principal, session data, and session policies to the request as extensions.
//! * `default_session_token`: Provides `PostcardSessionTokenExtractor`, an encrypted session
//!   token format for services that issue their own temporary credentials.
//!
//! Two are off by default:
//! * `sensitive-logging`: Compiles in trace records that carry request material -- canonical
//!   requests with their headers and query parameters, which include credentials -- for
//!   debugging signature mismatches during development. The macros come from
//!   `scratchstack-core`, but the gate is this crate's own feature: enabling it here does not
//!   switch on any other crate's sensitive records, and vice versa. Without it, those records
//!   are not compiled in at all, and what the crate's `Debug` output and ordinary trace records
//!   show has session tokens and `Authorization` headers redacted.
//! * `unstable`: Allows access to unstable APIs (structs, traits, functions) such as
//!   [`canonical::normalize_uri_path_component`]. These APIs are not needed for normal use of
//!   this crate; they are provided for others exploring AWS SigV4 internals.
//!
//! # Workflow
//! This assumes you have a complete HTTP request (headers _and_ body) already. As a result, you may not be able to
//! implement this as a middleware layer for a web server—those typically only provide the headers. Having the body is
//! required for almost all modes of AWS SigV4.
//!
//! The typical workflow is:
//! 1. Write a [`tower::Service`] that maps a [`GetSigningKeyRequest`] to a
//!    [`GetSigningKeyResponse`], looking up the principal and signing key for an access key.
//!    [`service_for_signing_key_fn`] wraps a plain async function as one.
//! 2. Pass your HTTP [`Request`][crate::core::http::Request] and that service to
//!    [`sigv4_validate_request`], which canonicalizes the request, asks your service for the
//!    signing key, and checks the signature.
//! 3. On success you get back the request parts, the body, and the authenticated principal.
//!
//! ## Example
//! ```rust
//! use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
//! use scratchstack_aws_principal::{Principal, User};
//! use scratchstack_aws_signature::{
//!     service_for_signing_key_fn, sigv4_validate_request, GetSigningKeyRequest,
//!     GetSigningKeyResponse, KSecretKey, NoSignedHeaderRequirements, SessionPolicies,
//!     SignatureOptions, SignatureError,
//! };
//! use scratchstack_core::{http::Request, RequestId};
//! use std::str::FromStr;
//! use tower::{BoxError, Service};
//!
//! const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
//! const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
//! const ACCOUNT_ID: &str = "123456789012";
//! const PARTITION: &str = "aws";
//! const PATH: &str = "/engineering/";
//! const REGION: &str = "us-east-1";
//! const SERVICE: &str = "example";
//! const USER_NAME: &str = "user";
//! const USER_ID: &str = "AIDAQXZEAEXAMPLEUSER";
//!
//! // The date for which the signature calculation was made.
//! #[allow(deprecated)]
//! const TEST_TIMESTAMP: DateTime<Utc> = DateTime::<Utc>::from_naive_utc_and_offset(
//!     NaiveDateTime::new(
//!         NaiveDate::from_ymd(2021, 1, 1),
//!         NaiveTime::from_hms(0, 0, 0)),
//!     Utc
//! );
//!
//! // This is a mock function that returns a static secret key converted into the requested type
//! // of signing key. For actual use, you would call out to a database or other service to obtain
//! // a signing key.
//! async fn get_signing_key(
//!     request: GetSigningKeyRequest)
//! -> Result<GetSigningKeyResponse, SignatureError> {
//!     assert_eq!(request.access_key(), ACCESS_KEY);
//!     assert_eq!(request.region(), REGION);
//!     assert_eq!(request.service(), SERVICE);
//!     let user = User::builder().partition(PARTITION).account_id(ACCOUNT_ID).path(PATH).user_name(USER_NAME).build().unwrap();
//!     let secret_key = KSecretKey::from_str(SECRET_KEY).unwrap();
//!     let signing_key = secret_key.to_ksigning(request.request_date(), REGION, SERVICE);
//!     // Long-term credentials carry no session policies; say so rather than leave it implied.
//!     Ok(GetSigningKeyResponse::builder()
//!            .principal(user)
//!            .signing_key(signing_key)
//!            .session_policies(SessionPolicies::UNRESTRICTED)
//!            .build())
//! }
//!
//! // Wrap `get_signing_key` in a `tower::Service`.
//! let mut get_signing_key_service = service_for_signing_key_fn(get_signing_key);
//!
//! // Normally this would come from your web framework.
//! let req = Request::get("https://example.com")
//!     .extension(RequestId::new())
//!     .header("Host", "example.com")
//!     .header("X-Amz-Date", "20210101T000000Z")
//!     .header("Authorization", "AWS4-HMAC-SHA256 \
//! Credential=AKIAIOSFODNN7EXAMPLE/20210101/us-east-1/example/aws4_request, \
//! SignedHeaders=host;x-amz-date, \
//! Signature=3ea4679d2ecf5a8293e1fb10298c82988f024a2e937e9b37876b34bb119da0bc")
//!     .body(())
//!     .unwrap();
//!
//! // The headers that _must_ be signed (beyond the default SigV4 headers) for this service.
//! // In this case, we're not requiring any additional headers.
//! let signed_headers = NoSignedHeaderRequirements;
//!
//! // Signature options for the request. Defaults are typically used, except for S3.
//! let signature_options = SignatureOptions::default();
//!
//! # tokio_test::block_on(async {
//! // Validate the request.
//! let (parts, body, auth) = sigv4_validate_request(
//!     req, &REGION, &SERVICE, &mut get_signing_key_service, TEST_TIMESTAMP, &signed_headers,
//!     signature_options).await.unwrap();
//!
//! // The principal we expect to be associated with the request.
//! let expected_principal: Principal = User::builder().partition(PARTITION).account_id(ACCOUNT_ID).path(PATH).user_name(USER_NAME).build()
//!     .unwrap()
//!     .into();
//! assert_eq!(auth.principal(), &expected_principal);
//! # });
//! ```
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

#[cfg(feature = "axum")]
mod axum_layer;
mod body;
mod chronoutil;
pub(crate) mod constants;
mod crypto;
mod error;
mod session_token;
mod signature;
mod signing_key;

pub mod auth;
pub mod canonical;

pub use {
    body::*, error::*, scratchstack_aws_principal as principal, scratchstack_core as core, session_token::*,
    signature::*, signing_key::*,
};

#[cfg(feature = "axum")]
pub use axum_layer::*;

#[doc(inline)]
pub use canonical::{
    ConstSignedHeaderRequirements, NoSignedHeaderRequirements, SignedHeaderRequirements, SliceSignedHeaderRequirements,
    VecSignedHeaderRequirements,
};

#[cfg(doc)]
pub mod migration;

#[cfg(test)]
mod aws4;

//! aig-core: the detection engine of aig.
//!
//!   guard  rules: secrets, keys, personal and financial data -> stable tags
//!   ids    national IDs and IBANs, validated by checksum
//!   decode encoded forms of the same text (%40, &#64;, full-width): decoded copies
//!   body   request bodies (JSON, forms, protobuf, text): decode, mask, re-encode
//!
//! Extra detectors (such as a local model) plug in through [`guard::Detector`].

pub mod body;
mod decode;
pub mod guard;
pub mod ids;

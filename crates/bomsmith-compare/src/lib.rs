//! The interface of this crate can change in any version.

mod component;
mod cyclonedx_licenses;
mod dependencies;
mod diff;
pub mod document;
mod drift;
mod identity;
mod input_statements;
mod inventory;
mod merge;
mod notice;
mod purl;
mod slice;
mod text;
mod vex;

pub use component::{Component, Sbom};
pub use diff::{Change, Changed, Diff, diff, one_line};
pub use document::is_vex_document;
pub use drift::{Policy, drift, fits_purl, fits_with_wildcard, text as policy_text};
pub use identity::{SharedComponent, SharedComponents, shared_components};
pub use inventory::{Found, Inventory};
pub use merge::{Merged, Part, Resolutions, Settings, merge};
pub use notice::{Form, Notice, notice};
pub use purl::name_and_version;
pub use slice::{Choice, Direction, Slice, slice};
pub use vex::{
    Identities, ProductOfStatement, cyclonedx_vulnerability, is_vex_statement, take_out_products,
    vulnerability_names,
};

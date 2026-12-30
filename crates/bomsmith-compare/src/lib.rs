//! The interface of this crate can change in any version.

mod component;
mod diff;
pub mod document;
mod drift;
mod identity;
mod merge;
mod notice;
mod purl;
mod slice;
mod text;
mod vex;

pub use component::Sbom;
pub use diff::{Change, Changed, Diff, diff, one_line};
pub use drift::{Policy, drift};
pub use merge::{Merged, Part, Resolutions, Settings, merge};
pub use notice::{Form, Notice, notice};
pub use purl::name_and_version;
pub use slice::{Choice, Direction, Slice, slice};
pub use vex::cyclonedx_vulnerability;

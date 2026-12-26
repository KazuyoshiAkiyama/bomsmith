//! Reads and writes SPDX 2.3 and SPDX 3.0.1, and converts each of them to the other.

pub mod graph;
pub mod json;
pub mod mapping;
pub mod spdx2;
pub mod spdx2_to_spdx3;
pub mod spdx3;
pub mod spdx3_to_spdx2;
pub mod vocabulary;

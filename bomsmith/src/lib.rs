//! Reads and writes SPDX 2.3, SPDX 3.0.1, and CycloneDX 1.6, converts each of the other two to SPDX 3.0.1 and back, and checks SPDX 3.0.1 against rule packs.

pub mod cdx;
pub mod cdx_to_spdx3;
pub mod check;
pub mod graph;
pub mod json;
pub mod loss_list;
pub mod mapping;
pub mod n_triples;
mod record;
pub mod small_map;
pub mod spdx2;
pub mod spdx2_to_spdx3;
pub mod spdx3;
pub mod spdx3_to_cdx;
pub mod spdx3_to_spdx2;
pub mod vocabulary;

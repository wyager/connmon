//! netmon: observe and summarize WAN connections made by internal network
//! devices, by reading state from a FreeBSD/pf router over SSH.

pub mod collect;
pub mod config;
pub mod enrich;
pub mod identity;
pub mod parse;
pub mod report;
pub mod store;
pub mod types;

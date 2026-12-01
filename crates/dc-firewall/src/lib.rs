//! User-mode WFP app firewall for DimControl.
//!
//! Blocking is implemented as persistent per-app filters in a DimControl-owned
//! sublayer of the Windows Filtering Platform (the simplewall approach):
//! no kernel driver, no background service, and blocks survive reboots.
//!
//! Writes require administrator rights (done by the elevated helper binary);
//! reads (enumeration) work from a normal process.

pub mod wfp;

pub use wfp::{apply_block_rules, enumerate_blocked, FirewallError};

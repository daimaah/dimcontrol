//! Windows metric collectors for DimControl.
//!
//! Each collector degrades gracefully: missing hardware/drivers simply means
//! the corresponding snapshot fields stay empty (no errors surfaced to the UI).

pub mod authenticode;
pub mod battery;
pub mod fingerprint;
pub mod gpu;
pub mod lan;
pub mod netstat;
pub mod oui;
pub mod pdh;
pub mod process_net;
pub mod process_priority;
pub mod sampler;
pub mod security;
pub mod system;
pub mod temps;

pub use sampler::Sampler;

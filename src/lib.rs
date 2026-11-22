//! ark-ingest: Arkime-compatible offline pcap ingestion (core engine).

// Crate-wide clippy allowances (CI runs clippy with -D warnings):
// - too_many_arguments: ports of Arkime C functions keep upstream's parameter lists so they can be read
//   side by side with capture/*.c.
// - type_complexity: callback / channel types are spelled out where they are used once.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

pub mod bpf;
pub mod config;
pub mod corefields;
pub mod db;
pub mod decode;
pub mod dedup;
pub mod engine;
pub mod esout;
pub mod field;
pub mod fieldops;
pub mod flows;
#[doc(hidden)]
pub mod fuzzkit;
pub mod geo;
pub mod ipconf;
pub mod iptrie;
pub mod json;
pub mod mem;
pub mod packet;
pub mod parsers;
pub mod pgdb;
#[cfg(feature = "python")]
pub mod python;
pub mod reader;
pub mod rules;
pub mod sctp;
pub mod session;
pub mod shard;
pub mod sink;
pub mod spill;
pub mod tcp;
pub mod wise;
pub mod worker;
pub mod writer;

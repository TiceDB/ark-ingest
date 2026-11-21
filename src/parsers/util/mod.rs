//! Shared parser helpers (ports of the helper functions in capture/parsers.c and glib/libc).

pub mod asn1;
pub mod bsb;
pub mod glib;
pub mod magic;
pub mod ntlm;

#[cfg(test)]
pub mod testutil;

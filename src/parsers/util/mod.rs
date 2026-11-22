//! Shared parser helpers (ports of the helper functions in capture/parsers.c, glib and libc).
pub mod asn1;
pub mod bsb;
pub mod glib;
pub mod glib_unicode;
pub mod gstr;
pub mod hpack;
pub mod http_parser;
pub mod magic;
pub mod ntlm;
pub mod oids;
pub mod oids_ln;
pub mod tls_cipher;

#[cfg(test)]
pub mod testkit;
#[cfg(test)]
pub mod testutil;

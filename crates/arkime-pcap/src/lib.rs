//! Write pcap files the unmodified Arkime viewer can read, laid out exactly
//! like Arkime capture's `writer-simple` (`capture/writer-simple.c`), and
//! build the matching `<prefix>files` documents and session `packetPos`
//! arrays.
//!
//! * [`PcapWriter`] - classic pcap, optionally zstd/gzip block compressed
//!   and/or aes-256-ctr encrypted. `write_packet` returns the position
//!   Arkime stores in `packetPos`.
//! * [`crypto`] - DEK generation and PBKDF2-SHA256 + AES-256-GCM wrapping.
//! * [`files_doc`] / [`files_close_update`] - `<prefix>files` JSON.
//! * [`PacketPosEncoder`] / [`decode_packet_pos`] - `packetPos` raw / gap0.
//! * [`PcapReader`] - reads packets back by position (mirrors viewer/pcap.js).

pub mod crypto;
mod filesdoc;
mod packetpos;
mod reader;
mod writer;

pub use crypto::{DekEncoding, EncryptionInfo, Kek, KeyMaterial};
pub use filesdoc::{arkime_file_name, files_close_update, files_doc, files_doc_id, FileDocParams};
pub use packetpos::{decode_packet_pos, PacketPosEncoder, PacketPosError, PacketPosMode};
pub use reader::PcapReader;
pub use writer::{
    Compression, Encryption, FileMeta, FileStats, PacketWrite, PcapWriter, WriterOptions,
    DEFAULT_BLOCK_SIZE, MAX_RECORD_CAPLEN,
};

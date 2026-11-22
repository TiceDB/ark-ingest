//! Write pcap files the unmodified Arkime viewer can read, laid out exactly
//! like Arkime capture's `writer-simple` (`capture/writer-simple.c`), and
//! build the matching `<prefix>files` documents and session `packetPos`
//! arrays.
//!
//! * [`PcapWriter`] - classic pcap, optionally zstd/gzip block compressed
//!   and/or aes-256-ctr / xor-2048 encrypted, optionally with short headers. `write_packet` returns the position
//!   Arkime stores in `packetPos`.
//! * [`crypto`] - DEK generation and PBKDF2-SHA256 + AES-256-GCM wrapping.
//! * [`files_doc`] / [`files_close_update`] - `<prefix>files` JSON.
//! * [`PacketPosEncoder`] / [`decode_packet_pos`] - `packetPos` raw / gap0;
//!   [`local_index_runs`] - `localPcapIndex` index-file bytes.
//! * [`PcapReader`] - reads packets back by position (mirrors viewer/pcap.js).

pub mod crypto;
mod filesdoc;
mod packetpos;
mod reader;
mod writer;

pub use crypto::{DataCipher, DekEncoding, EncryptionInfo, Kek, KeyMaterial};
pub use filesdoc::{FileDocParams, arkime_file_name, files_close_update, files_doc, files_doc_id};
pub use packetpos::{
    LOCAL_INDEX_MAX_FILES, PacketPosEncoder, PacketPosError, PacketPosMode, decode_local_index, decode_packet_pos, local_index_runs,
};
pub use reader::PcapReader;
pub use writer::{
    Compression, DEFAULT_BLOCK_SIZE, Encryption, FileMeta, FileStats, MAX_RECORD_CAPLEN, PacketWrite, PcapWriter, WriterOptions, WriterState,
};

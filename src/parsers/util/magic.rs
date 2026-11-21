//! `arkime_parsers_magic` (capture/parsers.c): content type sniffing for bodies/attachments.
//!
//! Only `magicMode=basic` (Arkime's built-in table) is implemented. `both`/`libmagic`/`libmagicnotext`
//! fall back to the basic table (libmagic is not linked); `none` disables sniffing.

use std::sync::OnceLock;

use crate::config::Config;
use crate::field::FieldId;
use crate::parsers::memstr;
use crate::session::Session;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MagicMode {
    Basic,
    None,
}

static MODE: OnceLock<MagicMode> = OnceLock::new();

/// Read `magicMode` once (idempotent; every parser using magic may call it from its `init`).
pub fn init(cfg: &Config) {
    let m = cfg.raw.str("magicMode", Some("both")).unwrap_or_default();
    let mode = if m == "none" { MagicMode::None } else { MagicMode::Basic };
    let _ = MODE.set(mode);
}

fn mode() -> MagicMode {
    *MODE.get().unwrap_or(&MagicMode::Basic)
}

/// `arkime_parsers_magic`: adds the detected type to `field` and returns it.
pub fn magic(s: &mut Session, field: FieldId, data: &[u8]) -> Option<&'static str> {
    if data.len() < 5 || mode() == MagicMode::None {
        return None;
    }
    let r = magic_basic(data)?;
    s.add_str(field, r);
    Some(r)
}

/// The basic table without touching a session (exposed for tests and other callers).
pub fn magic_basic(data: &[u8]) -> Option<&'static str> {
    let len = data.len();
    // MAGIC_MATCH: plain compare (C reads past the end; we treat out of range as no match)
    let m = |off: usize, n: &[u8]| data.len() >= off + n.len() && &data[off..off + n.len()] == n;
    // MAGIC_MATCH_LEN: len must be strictly greater than offset + needle
    let ml = |off: usize, n: &[u8]| len > n.len() + off && &data[off..off + n.len()] == n;
    let msl = |off: usize, n: &[u8]| len > n.len() + off && memstr(&data[off..], n).is_some();
    let sc = |off: usize, n: &[u8]| data.len() >= off + n.len() && data[off..off + n.len()].eq_ignore_ascii_case(n);
    let scl = |off: usize, n: &[u8]| len > n.len() + off && data[off..off + n.len()].eq_ignore_ascii_case(n);
    let at = |i: usize| data.get(i).copied().unwrap_or(0);

    let r: Option<&'static str> = match data[0] {
        0 => {
            if len > 10 && m(4, b"ftyp") {
                if m(8, b"qt") {
                    return Some("video/quicktime");
                }
                if m(8, b"3g") {
                    return Some("video/3gpp");
                }
            }
            if m(0, b"\x00\x01\x00\x00\x00") {
                Some("application/x-font-ttf")
            } else if ml(0, b"\x00\x00\x02\x00\x01\x00") {
                Some("image/x-win-bitmap")
            } else if m(0, b"\x00asm") {
                Some("application/wasm")
            } else {
                None
            }
        }
        0x04 => m(0, b"\x04\x22M\x18").then_some("application/x-lz4"),
        0x1a => {
            if m(0, b"\x1a\x45\xdf\xa3") {
                if msl(4, b"webm") {
                    Some("video/webm")
                } else if msl(4, b"matroska") {
                    Some("video/x-matroska")
                } else {
                    None
                }
            } else {
                None
            }
        }
        0x1f => match at(1) {
            0x8b => Some("application/x-gzip"),
            0x9d => Some("application/x-compress"),
            _ => None,
        },
        0x28 => m(0, b"\x28\xb5\x2f\xfd").then_some("application/zstd"),
        b'7' => ml(0, b"7z\xbc\xaf\x27\x1c").then_some("application/x-7z-compressed"),
        b'!' => ml(1, b"<arch>\ndebian-binary").then_some("application/x-debian-package"),
        b'#' => {
            if at(1) == b'!' {
                if msl(3, b"node") {
                    Some("application/javascript")
                } else if msl(3, b"perl") {
                    Some("text/x-perl")
                } else if msl(3, b"ruby") {
                    Some("text/x-ruby")
                } else if msl(3, b"python") {
                    Some("text/x-python")
                } else {
                    Some("text/x-shellscript")
                }
            } else {
                None
            }
        }
        b'%' => {
            if m(0, b"%PDF-") {
                Some("application/pdf")
            } else if m(0, b"%!PS") {
                Some("application/postscript")
            } else {
                None
            }
        }
        b'<' => match at(1) {
            b'!' => {
                if scl(0, b"<!doctype html") {
                    Some("text/html")
                } else if scl(0, b"<!doctype svg") {
                    Some("text/svg+xml")
                } else {
                    None
                }
            }
            b'?' => {
                if sc(0, b"<?xml") {
                    if msl(5, b"<svg") { Some("image/svg+xml") } else { Some("text/xml") }
                } else if scl(2, b"php") || scl(2, b" php") {
                    Some("text/x-php")
                } else {
                    None
                }
            }
            b'B' | b'b' => sc(0, b"<body").then_some("text/html"),
            b'H' | b'h' => (sc(0, b"<head") || sc(0, b"<html")).then_some("text/html"),
            b's' | b'S' => sc(0, b"<svg").then_some("image/svg"),
            _ => None,
        },
        b'{' => {
            if at(1) == b'"' && at(2).is_ascii_alphabetic() {
                Some("application/json")
            } else if m(0, b"{\\rtf") {
                Some("text/rtf")
            } else {
                None
            }
        }
        b'8' => m(0, b"8BPS").then_some("image/vnd.adobe.photoshop"),
        b'B' => {
            if at(1) == b'M' {
                Some("application/x-ms-bmp")
            } else if m(0, b"BZh") {
                Some("application/x-bzip2")
            } else {
                None
            }
        }
        b'C' => m(0, b"CWS").then_some("application/x-shockwave-flash"),
        b'F' => {
            if m(0, b"FLV\x01") {
                Some("video/x-flv")
            } else if m(0, b"FWS") {
                Some("application/x-shockwave-flash")
            } else {
                None
            }
        }
        b'G' => {
            if m(0, b"GIF8") {
                Some("image/gif")
            } else if len > 188 && at(2) == 0 && at(188) == b'G' {
                Some("video/mp2t")
            } else {
                None
            }
        }
        b'f' => m(0, b"fLaC").then_some("audio/flac"),
        b'i' => m(0, b"icns").then_some("image/x-icns"),
        b'I' => {
            if m(0, b"ID3") {
                Some("audio/mpeg")
            } else if m(0, b"II*\x00") {
                Some("image/tiff")
            } else {
                None
            }
        }
        b'L' => ml(0, b"L\x00\x00\x00\x01\x14\x02\x00").then_some("application/x-ms-shortcut"),
        b'M' => {
            if at(1) == b'Z' {
                Some("application/x-dosexec")
            } else if ml(0, b"MSCF\x00\x00") {
                Some("application/vnd.ms-cab-compressed")
            } else if m(0, b"MM\x00*") {
                Some("image/tiff")
            } else if m(0, b"M<\xb2\xa1") {
                Some("application/vnd.tcpdump.pcap")
            } else {
                None
            }
        }
        b'O' => {
            if len > 40 && m(0, b"OggS") {
                if m(28, b"Speex   ") || m(29, b"FLAC") || m(28, b"\x01vorbis") {
                    Some("audio/ogg")
                } else if m(28, b"\x80theora") {
                    Some("video/ogg")
                } else {
                    None
                }
            } else if m(0, b"OTTO") {
                Some("application/vnd.ms-opentype")
            } else {
                None
            }
        }
        b'P' => (m(0, b"PK\x03\x04") || m(0, b"PK\x05\x06") || ml(0, b"PK\x07\x08PK")).then_some("application/zip"),
        b'R' => {
            if m(0, b"RIFF") {
                if ml(8, b"WEBP") {
                    Some("image/webp")
                } else if ml(8, b"AVI ") {
                    Some("video/x-msvideo")
                } else {
                    Some("audio/x-wav")
                }
            } else if m(0, b"Rar!\x1a") {
                Some("application/x-rar")
            } else {
                None
            }
        }
        b'S' => ml(0, b"SQLite format 3").then_some("application/vnd.sqlite3"),
        b'W' => m(0, b"WAVE").then_some("audio/x-wav"),
        b'd' => ml(0, b"d8:announce").then_some("application/x-bittorrent"),
        b'w' => {
            if m(0, b"wOFF") {
                Some("application/font-woff")
            } else if m(0, b"wOF2") {
                Some("application/font-woff2")
            } else {
                None
            }
        }
        0x7f => {
            if len > 17 && m(0, b"\x7fELF") {
                let etype = if at(5) == 2 { at(17) } else { at(16) };
                if etype == 3 { Some("application/x-sharedlib") } else { Some("application/x-executable") }
            } else {
                None
            }
        }
        0xa1 => (m(0, b"\xa1\xb2\xc3\xd4") || m(0, b"\xa1\xb2\x3c\x4d")).then_some("application/vnd.tcpdump.pcap"),
        0xca => {
            if m(0, b"\xca\xfe\xba\xbe") {
                if len > 7 && at(4) == 0 && at(5) == 0 && at(6) == 0 && at(7) < 0x20 {
                    Some("application/x-mach-binary")
                } else {
                    Some("application/x-java-applet")
                }
            } else {
                None
            }
        }
        0xce | 0xcf => (m(0, b"\xce\xfa\xed\xfe") || m(0, b"\xcf\xfa\xed\xfe")).then_some("application/x-mach-binary"),
        0xd0 => ml(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1").then_some("application/x-ole-storage"),
        0xd4 => m(0, b"\xd4\xc3\xb2\xa1").then_some("application/vnd.tcpdump.pcap"),
        0xfe => (m(0, b"\xfe\xed\xfa\xce") || m(0, b"\xfe\xed\xfa\xcf")).then_some("application/x-mach-binary"),
        0x89 => m(0, b"\x89PNG").then_some("image/png"),
        0xfd => ml(0, b"\xfd7zXZ").then_some("application/x-xz"),
        0xff => (len > 10 && m(0, b"\xff\xd8\xff")).then_some("image/jpeg"),
        0xed => (len > 10 && m(0, b"\xed\xab\xee\xdb")).then_some("application/x-rpm"),
        _ => None,
    };
    if r.is_some() {
        return r;
    }
    if ml(257, b"ustar") {
        return Some("application/x-tar");
    }
    if msl(0, b"document.write") || msl(0, b"'use strict'") {
        return Some("text/javascript");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::magic_basic;

    #[test]
    fn basics() {
        assert_eq!(magic_basic(b"GIF89a....."), Some("image/gif"));
        assert_eq!(magic_basic(b"<!DOCTYPE html><html>"), Some("text/html"));
        assert_eq!(magic_basic(b"{\"a\":1}"), Some("application/json"));
        assert_eq!(magic_basic(b"PK\x03\x04abc"), Some("application/zip"));
        assert_eq!(magic_basic(b"hello world"), None);
        assert_eq!(magic_basic(b"\x1f\x8b\x08\x00\x00"), Some("application/x-gzip"));
    }
}

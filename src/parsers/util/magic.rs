//! Port of `arkime_parsers_magic` / `arkime_parsers_magic_basic` (capture/parsers.c).
//!
//! Only the built-in "basic" sniffer is implemented (`magicMode=basic`). For `both`/`libmagic`
//! the basic result is used and libmagic is never consulted (see DEVIATIONS.md).
//! Arkime's C reads past `len` for a few short patterns; here out-of-range bytes never match.

use crate::field::FieldId;
use crate::session::Session;

#[inline]
fn m(d: &[u8], off: usize, needle: &[u8]) -> bool {
    d.len() >= off + needle.len() && &d[off..off + needle.len()] == needle
}

/// MAGIC_MATCH_LEN: `len > needle + offset` and match.
#[inline]
fn ml(d: &[u8], off: usize, needle: &[u8]) -> bool {
    d.len() > needle.len() + off && &d[off..off + needle.len()] == needle
}

/// MAGIC_MEMSTR_LEN
#[inline]
fn ms(d: &[u8], off: usize, needle: &[u8]) -> bool {
    d.len() > needle.len() + off && memchr::memmem::find(&d[off..], needle).is_some()
}

/// strncasecmp(data+off, needle, n) == 0 (stops at NUL, needle has none).
#[inline]
fn sc(d: &[u8], off: usize, needle: &[u8]) -> bool {
    d.len() >= off + needle.len() && d[off..off + needle.len()].eq_ignore_ascii_case(needle)
}

/// MAGIC_STRCASE_LEN
#[inline]
fn scl(d: &[u8], off: usize, needle: &[u8]) -> bool {
    d.len() > needle.len() + off && sc(d, off, needle)
}

/// `arkime_parsers_magic_basic` without the field side effect.
pub fn magic_basic(d: &[u8]) -> Option<&'static str> {
    if d.is_empty() {
        return None;
    }
    let len = d.len();
    let b1 = d.get(1).copied().unwrap_or(0);
    let r = match d[0] {
        0 => {
            if len > 10 && m(d, 4, b"ftyp") {
                if m(d, 8, b"qt") {
                    return Some("video/quicktime");
                }
                if m(d, 8, b"3g") {
                    return Some("video/3gpp");
                }
            }
            if m(d, 0, b"\x00\x01\x00\x00\x00") {
                Some("application/x-font-ttf")
            } else if ml(d, 0, b"\x00\x00\x02\x00\x01\x00") {
                Some("image/x-win-bitmap")
            } else if m(d, 0, b"\x00asm") {
                Some("application/wasm")
            } else {
                None
            }
        }
        0x04 => m(d, 0, b"\x04\x22M\x18").then_some("application/x-lz4"),
        0x1a => {
            if m(d, 0, b"\x1a\x45\xdf\xa3") {
                if ms(d, 4, b"webm") {
                    Some("video/webm")
                } else if ms(d, 4, b"matroska") {
                    Some("video/x-matroska")
                } else {
                    None
                }
            } else {
                None
            }
        }
        0x1f => match b1 {
            0x8b => Some("application/x-gzip"),
            0x9d => Some("application/x-compress"),
            _ => None,
        },
        0x28 => m(d, 0, b"\x28\xb5\x2f\xfd").then_some("application/zstd"),
        b'7' => ml(d, 0, b"7z\xbc\xaf\x27\x1c").then_some("application/x-7z-compressed"),
        b'!' => ml(d, 1, b"<arch>\ndebian-binary").then_some("application/x-debian-package"),
        b'#' => {
            if b1 == b'!' {
                if ms(d, 3, b"node") {
                    Some("application/javascript")
                } else if ms(d, 3, b"perl") {
                    Some("text/x-perl")
                } else if ms(d, 3, b"ruby") {
                    Some("text/x-ruby")
                } else if ms(d, 3, b"python") {
                    Some("text/x-python")
                } else {
                    Some("text/x-shellscript")
                }
            } else {
                None
            }
        }
        b'%' => {
            if m(d, 0, b"%PDF-") {
                Some("application/pdf")
            } else if m(d, 0, b"%!PS") {
                Some("application/postscript")
            } else {
                None
            }
        }
        b'<' => match b1 {
            b'!' => {
                if scl(d, 0, b"<!doctype html") {
                    Some("text/html")
                } else if scl(d, 0, b"<!doctype svg") {
                    Some("text/svg+xml")
                } else {
                    None
                }
            }
            b'?' => {
                if sc(d, 0, b"<?xml") {
                    if ms(d, 5, b"<svg") { Some("image/svg+xml") } else { Some("text/xml") }
                } else if scl(d, 2, b"php") || scl(d, 2, b" php") {
                    Some("text/x-php")
                } else {
                    None
                }
            }
            b'B' | b'b' => sc(d, 0, b"<body").then_some("text/html"),
            b'H' | b'h' => (sc(d, 0, b"<head") || sc(d, 0, b"<html")).then_some("text/html"),
            b's' | b'S' => sc(d, 0, b"<svg").then_some("image/svg"),
            _ => None,
        },
        b'{' => {
            if b1 == b'"' && d.get(2).is_some_and(|c| c.is_ascii_alphabetic()) {
                Some("application/json")
            } else if m(d, 0, b"{\\rtf") {
                Some("text/rtf")
            } else {
                None
            }
        }
        b'8' => m(d, 0, b"8BPS").then_some("image/vnd.adobe.photoshop"),
        b'B' => {
            if b1 == b'M' {
                Some("application/x-ms-bmp")
            } else if m(d, 0, b"BZh") {
                Some("application/x-bzip2")
            } else {
                None
            }
        }
        b'C' => m(d, 0, b"CWS").then_some("application/x-shockwave-flash"),
        b'F' => {
            if m(d, 0, b"FLV\x01") {
                Some("video/x-flv")
            } else if m(d, 0, b"FWS") {
                Some("application/x-shockwave-flash")
            } else {
                None
            }
        }
        b'G' => {
            if m(d, 0, b"GIF8") {
                Some("image/gif")
            } else if len > 188 && d[2] == 0 && d[188] == b'G' {
                Some("video/mp2t")
            } else {
                None
            }
        }
        b'f' => m(d, 0, b"fLaC").then_some("audio/flac"),
        b'i' => m(d, 0, b"icns").then_some("image/x-icns"),
        b'I' => {
            if m(d, 0, b"ID3") {
                Some("audio/mpeg")
            } else if m(d, 0, b"II*\x00") {
                Some("image/tiff")
            } else {
                None
            }
        }
        b'L' => ml(d, 0, b"L\x00\x00\x00\x01\x14\x02\x00").then_some("application/x-ms-shortcut"),
        b'M' => {
            if b1 == b'Z' {
                Some("application/x-dosexec")
            } else if ml(d, 0, b"MSCF\x00\x00") {
                Some("application/vnd.ms-cab-compressed")
            } else if m(d, 0, b"MM\x00*") {
                Some("image/tiff")
            } else if m(d, 0, b"M<\xb2\xa1") {
                Some("application/vnd.tcpdump.pcap")
            } else {
                None
            }
        }
        b'O' => {
            if len > 40 && m(d, 0, b"OggS") {
                if m(d, 28, b"Speex   ") || m(d, 29, b"FLAC") || m(d, 28, b"\x01vorbis") {
                    Some("audio/ogg")
                } else if m(d, 28, b"\x80theora") {
                    Some("video/ogg")
                } else {
                    None
                }
            } else if m(d, 0, b"OTTO") {
                Some("application/vnd.ms-opentype")
            } else {
                None
            }
        }
        b'P' => (m(d, 0, b"PK\x03\x04") || m(d, 0, b"PK\x05\x06") || ml(d, 0, b"PK\x07\x08PK")).then_some("application/zip"),
        b'R' => {
            if m(d, 0, b"RIFF") {
                if ml(d, 8, b"WEBP") {
                    Some("image/webp")
                } else if ml(d, 8, b"AVI ") {
                    Some("video/x-msvideo")
                } else {
                    Some("audio/x-wav")
                }
            } else if m(d, 0, b"Rar!\x1a") {
                Some("application/x-rar")
            } else {
                None
            }
        }
        b'S' => ml(d, 0, b"SQLite format 3").then_some("application/vnd.sqlite3"),
        b'W' => m(d, 0, b"WAVE").then_some("audio/x-wav"),
        b'd' => ml(d, 0, b"d8:announce").then_some("application/x-bittorrent"),
        b'w' => {
            if m(d, 0, b"wOFF") {
                Some("application/font-woff")
            } else if m(d, 0, b"wOF2") {
                Some("application/font-woff2")
            } else {
                None
            }
        }
        0x7f => {
            if len > 17 && m(d, 0, b"\x7fELF") {
                let et = if d[5] == 2 { d[17] } else { d[16] };
                if et == 3 { Some("application/x-sharedlib") } else { Some("application/x-executable") }
            } else {
                None
            }
        }
        0xa1 => (m(d, 0, b"\xa1\xb2\xc3\xd4") || m(d, 0, b"\xa1\xb2\x3c\x4d")).then_some("application/vnd.tcpdump.pcap"),
        0xca => {
            if m(d, 0, b"\xca\xfe\xba\xbe") {
                if len > 7 && d[4] == 0 && d[5] == 0 && d[6] == 0 && d[7] < 0x20 {
                    Some("application/x-mach-binary")
                } else {
                    Some("application/x-java-applet")
                }
            } else {
                None
            }
        }
        0xce | 0xcf => (m(d, 0, b"\xce\xfa\xed\xfe") || m(d, 0, b"\xcf\xfa\xed\xfe")).then_some("application/x-mach-binary"),
        0xd0 => ml(d, 0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1").then_some("application/x-ole-storage"),
        0xd4 => m(d, 0, b"\xd4\xc3\xb2\xa1").then_some("application/vnd.tcpdump.pcap"),
        0xfe => (m(d, 0, b"\xfe\xed\xfa\xce") || m(d, 0, b"\xfe\xed\xfa\xcf")).then_some("application/x-mach-binary"),
        0x89 => m(d, 0, b"\x89PNG").then_some("image/png"),
        0xfd => ml(d, 0, b"\xfd7zXZ").then_some("application/x-xz"),
        0xff => (len > 10 && m(d, 0, b"\xff\xd8\xff")).then_some("image/jpeg"),
        0xed => (len > 10 && m(d, 0, b"\xed\xab\xee\xdb")).then_some("application/x-rpm"),
        _ => None,
    };
    if r.is_some() {
        return r;
    }
    if ml(d, 257, b"ustar") {
        return Some("application/x-tar");
    }
    if ms(d, 0, b"document.write") || ms(d, 0, b"'use strict'") {
        return Some("text/javascript");
    }
    None
}

/// `arkime_parsers_magic`: sniff `data`, add the result to `field`, return it.
pub fn magic(s: &mut Session, field: FieldId, data: &[u8]) -> Option<&'static str> {
    if data.len() < 5 {
        return None;
    }
    let r = magic_basic(data)?;
    s.add_str(field, r);
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic() {
        assert_eq!(magic_basic(b"<html><body>"), Some("text/html"));
        assert_eq!(magic_basic(b"PK\x03\x04abc"), Some("application/zip"));
        assert_eq!(magic_basic(b"%PDF-1.4"), Some("application/pdf"));
        assert_eq!(magic_basic(b"hello world"), None);
        for n in 0..300 {
            let v: Vec<u8> = (0..n).map(|i| (i * 7 + n) as u8).collect();
            let _ = magic_basic(&v);
        }
    }
}

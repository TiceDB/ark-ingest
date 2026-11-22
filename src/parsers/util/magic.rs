//! `arkime_parsers_magic` (capture/parsers.c): content type sniffing for bodies/attachments.
//!
//! `magicMode`: `basic` (Arkime's built-in table), `both` (built-in table, then libmagic; the default),
//! `libmagic`, `libmagicnotext` (libmagic with `MAGIC_NO_CHECK_TEXT`) and `none`. libmagic is loaded with
//! `dlopen` at runtime (same flags and default database as upstream, one cookie per thread); when it is
//! absent the libmagic modes fall back to the built-in table with a warning.

use std::collections::HashSet;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::sync::{Mutex, OnceLock};

use crate::config::Config;
use crate::field::FieldId;
use crate::parsers::memstr;
use crate::session::Session;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MagicMode {
    Basic,
    Both,
    LibMagic,
    None,
}

static MODE: OnceLock<(MagicMode, c_int)> = OnceLock::new();

const MAGIC_MIME: c_int = 0x10 | 0x400;
const MAGIC_NO_CHECK_TEXT: c_int = 0x0020000;
// MAGIC_NO_CHECK_COMPRESS | TAR | APPTYPE | ELF | TOKENS | CDF (all defined by any libmagic >= 5.x)
const MAGIC_NO_CHECKS: c_int = 0x0001000 | 0x0002000 | 0x0008000 | 0x0010000 | 0x0100000 | 0x0040000;

/// Read `magicMode` once (idempotent; every parser using magic may call it from its `init`).
pub fn init(cfg: &Config) {
    if MODE.get().is_some() {
        return;
    }
    let m = cfg.raw.str("magicMode", Some("both")).unwrap_or_default();
    let mut flags = MAGIC_MIME | MAGIC_NO_CHECKS;
    let mode = match m.as_str() {
        "libmagic" => MagicMode::LibMagic,
        "libmagicnotext" => {
            flags |= MAGIC_NO_CHECK_TEXT;
            MagicMode::LibMagic
        }
        "molochmagic" => {
            eprintln!("WARNING - magicMode of `molochmagic` no longer supported, switching to `both`");
            MagicMode::Both
        }
        "basic" => MagicMode::Basic,
        "both" => MagicMode::Both,
        "none" => MagicMode::None,
        other => {
            eprintln!("ERROR - Unknown magicMode '{other}'");
            std::process::exit(1);
        }
    };
    let mode = match mode {
        MagicMode::Both | MagicMode::LibMagic if libmagic().is_none() => {
            eprintln!("WARNING - magicMode={m}: libmagic (libmagic.so.1) not found, using the built-in table (magicMode=basic)");
            MagicMode::Basic
        }
        x => x,
    };
    let _ = MODE.set((mode, flags));
}

fn mode() -> (MagicMode, c_int) {
    *MODE.get().unwrap_or(&(MagicMode::Basic, 0))
}

type Open = unsafe extern "C" fn(c_int) -> *mut c_void;
type Load = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type Buffer = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *const c_char;
type Error = unsafe extern "C" fn(*mut c_void) -> *const c_char;

struct LibMagic {
    open: Open,
    load: Load,
    buffer: Buffer,
    error: Error,
}

fn libmagic() -> Option<&'static LibMagic> {
    static LIB: OnceLock<Option<LibMagic>> = OnceLock::new();
    LIB.get_or_init(|| {
        for name in ["libmagic.so.1", "libmagic.so", "libmagic.1.dylib", "libmagic.dylib"] {
            let c = CString::new(name).unwrap();
            // SAFETY: dlopen/dlsym with valid NUL-terminated names; symbols have the libmagic signatures.
            unsafe {
                let h = libc::dlopen(c.as_ptr(), libc::RTLD_NOW);
                if h.is_null() {
                    continue;
                }
                let sym = |n: &str| {
                    let cn = CString::new(n).unwrap();
                    libc::dlsym(h, cn.as_ptr())
                };
                let (a, b, c2, d) = (sym("magic_open"), sym("magic_load"), sym("magic_buffer"), sym("magic_error"));
                if a.is_null() || b.is_null() || c2.is_null() || d.is_null() {
                    continue;
                }
                return Some(LibMagic {
                    open: std::mem::transmute::<*mut c_void, Open>(a),
                    load: std::mem::transmute::<*mut c_void, Load>(b),
                    buffer: std::mem::transmute::<*mut c_void, Buffer>(c2),
                    error: std::mem::transmute::<*mut c_void, Error>(d),
                });
            }
        }
        None
    })
    .as_ref()
}

/// Per-thread cookie (libmagic cookies are not thread safe; upstream has one per packet thread).
/// Never closed: threads live for the whole run.
struct Cookie(*mut c_void);

thread_local! {
    static COOKIE: Cookie = {
        let (_, flags) = mode();
        match libmagic() {
            // SAFETY: plain libmagic calls; a NULL database path loads the default database.
            Some(lib) => unsafe {
                let c = (lib.open)(flags);
                if c.is_null() {
                    eprintln!("Error with libmagic (magic_open failed)");
                } else if (lib.load)(c, std::ptr::null()) != 0 {
                    let e = (lib.error)(c);
                    if !e.is_null() {
                        eprintln!("Error with libmagic {}", CStr::from_ptr(e).to_string_lossy());
                    }
                }
                Cookie(c)
            },
            None => Cookie(std::ptr::null_mut()),
        }
    };
}

/// `g_intern_string`: libmagic results are kept by callers past the call.
fn intern(s: &str) -> &'static str {
    static SET: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut set = SET.get_or_init(Default::default).lock().unwrap();
    if let Some(&x) = set.get(s) {
        return x;
    }
    let x: &'static str = Box::leak(s.to_owned().into_boxed_str());
    set.insert(x);
    x
}

/// libmagic on the first 50 bytes; returns the mime type up to the first `;`.
pub fn magic_lib(data: &[u8]) -> Option<&'static str> {
    let lib = libmagic()?;
    COOKIE.with(|c| {
        if c.0.is_null() {
            return None;
        }
        // SAFETY: valid cookie owned by this thread; buffer pointer/len from a slice.
        let r = unsafe { (lib.buffer)(c.0, data.as_ptr() as *const c_void, data.len().min(50)) };
        if r.is_null() {
            return None;
        }
        // SAFETY: libmagic returns a NUL-terminated string valid until the next call on this cookie.
        let b = unsafe { CStr::from_ptr(r) }.to_bytes();
        let b = match memchr::memchr(b';', b) {
            Some(i) => &b[..i],
            None => b,
        };
        Some(intern(&String::from_utf8_lossy(b)))
    })
}

/// `arkime_parsers_magic`: adds the detected type to `field` and returns it.
pub fn magic(s: &mut Session, field: FieldId, data: &[u8]) -> Option<&'static str> {
    if data.len() < 5 {
        return None;
    }
    let r = match mode().0 {
        MagicMode::None => return None,
        MagicMode::Basic => magic_basic(data)?,
        MagicMode::Both => match magic_basic(data) {
            Some(r) => r,
            None => magic_lib(data)?,
        },
        MagicMode::LibMagic => magic_lib(data)?,
    };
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

    #[test]
    fn libmagic_mime() {
        if super::libmagic().is_none() {
            return;
        }
        assert_eq!(super::magic_lib(b"hello world, plain text here\n"), Some("text/plain"));
    }
}

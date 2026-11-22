//! BPF filters for rules (`bpf:`), `dontSaveBPFs` and `minPacketsSaveBPFs` (rules.c `pcap_compile` +
//! `bpf_filter`).
//!
//! Compilation uses libpcap's own compiler, loaded with `dlopen` only when a BPF is configured (no build or
//! link dependency): `pcap_open_dead(dlt, snaplen)` + `pcap_compile(optimize=1, PCAP_NETMASK_UNKNOWN)`, exactly
//! like Arkime. The resulting classic-BPF program is copied out and run by the interpreter below (a port of
//! libpcap's `bpf_filter.c`), so evaluation needs no C code. Without libpcap a BPF rule is a config error.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct BpfProgramC {
    bf_len: c_uint,
    bf_insns: *mut Insn,
}

type OpenDead = unsafe extern "C" fn(c_int, c_int) -> *mut c_void;
type Compile = unsafe extern "C" fn(*mut c_void, *mut BpfProgramC, *const c_char, c_int, u32) -> c_int;
type GetErr = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FreeCode = unsafe extern "C" fn(*mut BpfProgramC);
type Close = unsafe extern "C" fn(*mut c_void);

struct Pcap {
    open_dead: OpenDead,
    compile: Compile,
    geterr: GetErr,
    freecode: FreeCode,
    close: Close,
}

// The function pointers come from a library that is never unloaded.
unsafe impl Send for Pcap {}
unsafe impl Sync for Pcap {}

fn libpcap() -> Result<&'static Pcap, String> {
    static LIB: OnceLock<Result<Pcap, String>> = OnceLock::new();
    LIB.get_or_init(|| {
        for name in ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so", "libpcap.dylib"] {
            let c = CString::new(name).unwrap();
            // SAFETY: dlopen/dlsym with valid NUL-terminated names; symbols have the libpcap signatures.
            unsafe {
                let h = libc::dlopen(c.as_ptr(), libc::RTLD_NOW);
                if h.is_null() {
                    continue;
                }
                let sym = |n: &str| {
                    let cn = CString::new(n).unwrap();
                    libc::dlsym(h, cn.as_ptr())
                };
                let (a, b, c2, d, e) = (sym("pcap_open_dead"), sym("pcap_compile"), sym("pcap_geterr"), sym("pcap_freecode"), sym("pcap_close"));
                if a.is_null() || b.is_null() || c2.is_null() || d.is_null() || e.is_null() {
                    continue;
                }
                return Ok(Pcap {
                    open_dead: std::mem::transmute::<*mut c_void, OpenDead>(a),
                    compile: std::mem::transmute::<*mut c_void, Compile>(b),
                    geterr: std::mem::transmute::<*mut c_void, GetErr>(c2),
                    freecode: std::mem::transmute::<*mut c_void, FreeCode>(d),
                    close: std::mem::transmute::<*mut c_void, Close>(e),
                });
            }
        }
        Err("libpcap (libpcap.so.0.8/libpcap.so.1) not found; it is needed to compile BPF filters".into())
    })
    .as_ref()
    .map_err(|e| e.clone())
}

/// `pcap_compile` for a link type. pcap_compile is not thread safe in older libpcaps: serialized.
pub fn compile(expr: &str, dlt: u32, snaplen: u32) -> Result<Vec<Insn>, String> {
    static LOCK: Mutex<()> = Mutex::new(());
    let lib = libpcap()?;
    let _g = LOCK.lock().unwrap();
    let cexpr = CString::new(expr).map_err(|_| format!("bad bpf '{expr}'"))?;
    // SAFETY: standard libpcap calls on a dead handle; the program is copied before pcap_freecode.
    unsafe {
        let p = (lib.open_dead)(dlt as c_int, snaplen as c_int);
        if p.is_null() {
            return Err("pcap_open_dead failed".into());
        }
        let mut prog = BpfProgramC { bf_len: 0, bf_insns: std::ptr::null_mut() };
        let rc = (lib.compile)(p, &mut prog, cexpr.as_ptr(), 1, 0xffff_ffff);
        if rc == -1 {
            let e = CStr::from_ptr((lib.geterr)(p)).to_string_lossy().into_owned();
            (lib.close)(p);
            return Err(e);
        }
        let v = std::slice::from_raw_parts(prog.bf_insns, prog.bf_len as usize).to_vec();
        (lib.freecode)(&mut prog);
        (lib.close)(p);
        Ok(v)
    }
}

/// A BPF expression compiled lazily per link type (Arkime recompiles per input file's DLT).
pub struct Filter {
    pub expr: String,
    progs: Mutex<HashMap<u32, Arc<Vec<Insn>>>>,
}

impl Filter {
    pub fn new(expr: &str) -> Filter {
        Filter { expr: expr.to_string(), progs: Mutex::new(HashMap::new()) }
    }

    /// Validate the expression once (ethernet) so config errors surface at startup.
    pub fn check(&self) -> Result<(), String> {
        self.prog(1).map(|_| ())
    }

    fn prog(&self, dlt: u32) -> Result<Arc<Vec<Insn>>, String> {
        let mut g = self.progs.lock().unwrap();
        if let Some(p) = g.get(&dlt) {
            return Ok(p.clone());
        }
        // DLT_NFLOG: Arkime never compiles (empty program never matches).
        let p = if dlt == 239 { Arc::new(Vec::new()) } else { Arc::new(compile(&self.expr, dlt, 65535)?) };
        g.insert(dlt, p.clone());
        Ok(p)
    }

    /// `bpf_filter(prog, pkt, pktlen, pktlen) != 0`
    pub fn matches(&self, dlt: u32, pkt: &[u8]) -> bool {
        match self.prog(dlt) {
            Ok(p) => !p.is_empty() && run(&p, pkt, pkt.len() as u32) != 0,
            Err(e) => {
                static WARNED: OnceLock<()> = OnceLock::new();
                if WARNED.set(()).is_ok() {
                    println!("ERROR - Couldn't compile bpf filter '{}' for dlt {dlt}: {e}", self.expr);
                }
                false
            }
        }
    }
}

// ---- classic BPF interpreter (libpcap bpf_filter.c) ------------------------------------

const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_STX: u16 = 0x03;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;

const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;

const BPF_IMM: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MEM: u16 = 0x60;
const BPF_LEN: u16 = 0x80;
const BPF_MSH: u16 = 0xa0;

const BPF_K: u16 = 0x00;
const BPF_X: u16 = 0x08;
const BPF_A: u16 = 0x10;

/// Run a program; returns the accepted length (0 = reject). Out of bounds loads reject like bpf_filter.
pub fn run(prog: &[Insn], p: &[u8], wirelen: u32) -> u32 {
    let buflen = p.len() as u32;
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; 16];
    let mut pc: usize = 0;
    let ld = |k: u32, n: u32| -> Option<u32> {
        let end = k.checked_add(n)?;
        if end > buflen {
            return None;
        }
        let k = k as usize;
        Some(match n {
            4 => u32::from_be_bytes([p[k], p[k + 1], p[k + 2], p[k + 3]]),
            2 => u16::from_be_bytes([p[k], p[k + 1]]) as u32,
            _ => p[k] as u32,
        })
    };
    loop {
        let Some(i) = prog.get(pc) else { return 0 };
        pc += 1;
        let k = i.k;
        let class = i.code & 0x07;
        match class {
            BPF_RET => {
                return match i.code & 0x18 {
                    BPF_K => k,
                    BPF_A => a,
                    _ => 0,
                };
            }
            BPF_LD => {
                let size = match i.code & 0x18 {
                    BPF_W => 4,
                    BPF_H => 2,
                    BPF_B => 1,
                    _ => return 0,
                };
                match i.code & 0xe0 {
                    BPF_ABS => match ld(k, size) {
                        Some(v) => a = v,
                        None => return 0,
                    },
                    BPF_IND => match x.checked_add(k).and_then(|o| ld(o, size)) {
                        Some(v) => a = v,
                        None => return 0,
                    },
                    BPF_LEN => a = wirelen,
                    BPF_IMM => a = k,
                    BPF_MEM => a = mem[(k & 15) as usize],
                    _ => return 0,
                }
            }
            BPF_LDX => match i.code & 0xe0 {
                BPF_IMM => x = k,
                BPF_MEM => x = mem[(k & 15) as usize],
                BPF_LEN => x = wirelen,
                BPF_MSH => match ld(k, 1) {
                    Some(v) => x = (v & 0xf) << 2,
                    None => return 0,
                },
                _ => return 0,
            },
            BPF_ST => mem[(k & 15) as usize] = a,
            BPF_STX => mem[(k & 15) as usize] = x,
            BPF_JMP => {
                let src = if i.code & BPF_X != 0 { x } else { k };
                match i.code & 0xf0 {
                    0x00 => pc += k as usize, // JA
                    op => {
                        let t = match op {
                            0x10 => a == src,     // JEQ
                            0x20 => a > src,      // JGT
                            0x30 => a >= src,     // JGE
                            0x40 => a & src != 0, // JSET
                            _ => return 0,
                        };
                        pc += if t { i.jt as usize } else { i.jf as usize };
                    }
                }
            }
            BPF_ALU => {
                let src = if i.code & BPF_X != 0 { x } else { k };
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(src),
                    0x10 => a.wrapping_sub(src),
                    0x20 => a.wrapping_mul(src),
                    0x30 => {
                        if src == 0 {
                            return 0;
                        }
                        a / src
                    }
                    0x40 => a | src,
                    0x50 => a & src,
                    0x60 => {
                        if src >= 32 {
                            0
                        } else {
                            a << src
                        }
                    }
                    0x70 => {
                        if src >= 32 {
                            0
                        } else {
                            a >> src
                        }
                    }
                    0x80 => a.wrapping_neg(),
                    0x90 => {
                        if src == 0 {
                            return 0;
                        }
                        a % src
                    }
                    0xa0 => a ^ src,
                    _ => return 0,
                };
            }
            BPF_MISC => {
                if i.code & 0xf8 == 0 {
                    x = a; // TAX
                } else {
                    a = x; // TXA
                }
            }
            _ => return 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth_ip_tcp(sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 54];
        p[12] = 0x08;
        p[14] = 0x45;
        p[23] = 6;
        p[26..30].copy_from_slice(&[10, 0, 0, 1]);
        p[30..34].copy_from_slice(&[10, 0, 0, 2]);
        p[34..36].copy_from_slice(&sport.to_be_bytes());
        p[36..38].copy_from_slice(&dport.to_be_bytes());
        p
    }

    #[test]
    fn libpcap_port_filter() {
        let Ok(prog) = compile("port 12345", 1, 65535) else { return };
        assert_ne!(run(&prog, &eth_ip_tcp(12345, 80), 54), 0);
        assert_ne!(run(&prog, &eth_ip_tcp(80, 12345), 54), 0);
        assert_eq!(run(&prog, &eth_ip_tcp(80, 443), 54), 0);
        let prog = compile("host 10.0.0.2 and tcp", 1, 65535).unwrap();
        assert_ne!(run(&prog, &eth_ip_tcp(1, 2), 54), 0);
        assert!(compile("hots 1.2.3.4", 1, 65535).is_err());
    }

    #[test]
    fn truncated_packet_rejects() {
        let Ok(prog) = compile("port 12345", 1, 65535) else { return };
        assert_eq!(run(&prog, &eth_ip_tcp(12345, 80)[..20], 54), 0);
    }
}

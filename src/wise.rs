//! WISE client (capture/plugins/wise.c): `/fields?ver=1` bootstrap, `POST /get?ver=2` binary lookups,
//! built-in types (ip, domain, md5, email, url, tuple, ja3, sha256) + `[wise-types]`, value extraction
//! rules, request batching, the item cache (`wiseMaxCache`, `wiseCacheSecs`) and results applied as
//! field ops with match-position remap. Field definitions in replies create fields at runtime.
//!
//! Lossless semantics (PLAN §4.7) instead of Arkime's drop-on-error: a failing request is retried with
//! exponential backoff until `wiseMaxHold` seconds (default 600) have passed; only then are its items
//! failed, and every waiting session gets the tag `wise-failed` (nothing is ever dropped). Like Arkime,
//! lookups are issued at every (mid-)save; a final save waits for all of the session's outstanding
//! lookups, but the shard parks only the finished *document* (session detached from the table, parsers
//! and TCP buffers freed), not a live session. Mid-save results land in the next segment.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::field::{self, FieldId, FieldType, FieldVal};
use crate::fieldops::{FieldOps, IType, Internal, Target};
use crate::packet::SesType;
use crate::session::Session;

const TYPE_IP: usize = 0;
const TYPE_DOMAIN: usize = 1;
const TYPE_MD5: usize = 2;
const TYPE_EMAIL: usize = 3;
const TYPE_URL: usize = 4;
const TYPE_TUPLE: usize = 5;
const TYPE_JA3: usize = 6;
const TYPE_SHA256: usize = 7;
const TYPE_NUM_PRE: usize = 8;
const TYPE_SIZE: usize = 32;
const MAX_FIELDS_PER_TYPE: usize = 32;

const MAX_REQUEST_ITEMS: usize = 512;
const MAX_SESSION_OUTSTANDING: u32 = 1000;
const MAX_WAITERS: usize = 4096;
const FIELDS_MAP_MAX: usize = 21;
const REQ_BUF: usize = 0xffff;

const STAT_LOOKUP: usize = 0;
const STAT_CACHE: usize = 1;
const STAT_REQUEST: usize = 2;
const STAT_INPROGRESS: usize = 3;
const STAT_FAIL: usize = 4;

/// A result for one waiting lookup, routed to the shard that owns the session.
pub struct Delivery {
    pub token: u64,
    pub ops: Option<Arc<FieldOps>>,
    pub match_pos: Option<Target>,
    /// the lookup failed for good (after `wiseMaxHold`): tag `wise-failed`
    pub failed: bool,
}

#[derive(Clone)]
struct Waiter {
    shard: usize,
    token: u64,
    match_pos: Option<Target>,
}

struct Item {
    ops: Option<Arc<FieldOps>>,
    load_time: u64,
    /// Some(..) while a request for this item is in flight (wi->sessions)
    waiters: Option<Vec<Waiter>>,
    seq: u64,
}

struct WType {
    name: String,
    fields: Vec<Target>,
}

struct Request {
    buf: Vec<u8>,
    items: Vec<(usize, Vec<u8>)>,
    created: Instant,
}

impl Request {
    fn new() -> Request {
        Request { buf: Vec::with_capacity(4096), items: Vec::new(), created: Instant::now() }
    }
}

struct State {
    items: Vec<HashMap<Vec<u8>, Item>>,
    /// FIFO of completed items per type (wil_ list): (key, seq)
    lru: Vec<VecDeque<(Vec<u8>, u64)>>,
    lru_count: Vec<usize>,
    seq: u64,
    cur: Request,
    last_flush: Instant,
    /// per known fields hash: hash, field ids
    maps: Vec<([u8; 32], Vec<FieldId>)>,
    get_uri: String,
    shards: Vec<Sender<Delivery>>,
    stats: [[u64; 5]; TYPE_SIZE],
    inflight: usize,
}

pub struct Wise {
    types: Vec<WType>,
    exclude_domains: Vec<Vec<u8>>,
    tcp_tuple: bool,
    udp_tuple: bool,
    max_cache: usize,
    cache_secs: u64,
    max_hold: Duration,
    base_url: String,
    state: Mutex<State>,
    jobs: Mutex<VecDeque<Request>>,
    jobs_cv: Condvar,
    agent: ureq::Agent,
    /// sessions tagged wise-failed / requests retried (stats)
    pub failed_lookups: AtomicU64,
    pub retries: AtomicU64,
}

static TOKENS: AtomicU64 = AtomicU64::new(1);
static WISE: OnceLock<Option<Arc<Wise>>> = OnceLock::new();

/// The WISE client, if `plugins` includes `wise.so`.
pub fn client() -> Option<&'static Arc<Wise>> {
    WISE.get().and_then(|w| w.as_ref())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn valid_dns(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

fn ip_text(a: &[u8; 16]) -> String {
    crate::db::ip_str(a)
}

/// `wise_plugin_init` (+ `wise_load_wise_types`, `wise_load_fields`). Call after the registry is installed.
pub fn init(cfg: &Config) -> Result<(), String> {
    if WISE.get().is_some() {
        return Ok(());
    }
    let enabled = cfg.raw.str_list("plugins", None).unwrap_or_default().iter().any(|p| p.trim() == "wise.so" || p.trim() == "wise");
    if !enabled {
        let _ = WISE.set(None);
        return Ok(());
    }
    let r = &cfg.raw;
    let max_conns = r.int("wiseMaxConns", 10, 1, 60) as usize;
    let max_cache = r.int("wiseMaxCache", 100000, 1, 500000) as usize;
    let cache_secs = r.int("wiseCacheSecs", 600, 1, 5000) as u64;
    let tcp_tuple = r.boolean("wiseTcpTupleLookups", false);
    let udp_tuple = r.boolean("wiseUdpTupleLookups", false);
    let timeout = r.int("wiseRequestTimeout", 30, 1, 600) as u64;
    let max_hold = r.int("wiseMaxHold", 600, 1, 86400 * 7) as u64;
    let base_url = match r.str("wiseURL", None) {
        Some(u) => u.trim_end_matches('/').to_string(),
        None => format!("http://{}:{}", r.str("wiseHost", Some("127.0.0.1")).unwrap_or_default(), r.int("wisePort", 8081, 1, 0xffff)),
    };
    let types = load_types(cfg)?;
    let exclude_domains =
        r.str_list("wiseExcludeDomains", Some(".in-addr.arpa;.ip6.arpa")).unwrap_or_default().into_iter().map(|s| s.into_bytes()).collect();
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(timeout)).max_idle_connections_per_host(max_conns).build();
    let w = Arc::new(Wise {
        types,
        exclude_domains,
        tcp_tuple,
        udp_tuple,
        max_cache,
        cache_secs,
        max_hold: Duration::from_secs(max_hold),
        base_url,
        state: Mutex::new(State::new()),
        jobs: Mutex::new(VecDeque::new()),
        jobs_cv: Condvar::new(),
        agent,
        failed_lookups: AtomicU64::new(0),
        retries: AtomicU64::new(0),
    });
    w.load_fields();
    for _ in 0..max_conns {
        let w2 = w.clone();
        std::thread::Builder::new().name("wise".into()).spawn(move || w2.worker()).map_err(|e| e.to_string())?;
    }
    let _ = WISE.set(Some(w));
    Ok(())
}

fn load_types(cfg: &Config) -> Result<Vec<WType>, String> {
    let reg = field::registry();
    let names = ["ip", "domain", "md5", "email", "url", "tuple", "ja3", "sha256"];
    let mut types: Vec<WType> = names.iter().map(|n| WType { name: n.to_string(), fields: Vec::new() }).collect();
    let by_db = |db: &str| -> Option<Target> {
        let id = reg.by_db(db);
        if id == FieldId::NONE { None } else { Some(Target::Field(id)) }
    };
    let by_exp = |e: &str| crate::fieldops::resolve(e);
    types[TYPE_IP].fields.extend(by_db("http.xffIp"));
    types[TYPE_URL].fields.extend(by_db("http.uri"));
    types[TYPE_DOMAIN].fields.extend(by_db("http.host"));
    types[TYPE_DOMAIN].fields.extend(by_exp("dns.host"));
    types[TYPE_DOMAIN].fields.extend(by_exp("host.dns.mailserver"));
    types[TYPE_MD5].fields.extend(by_db("http.md5"));
    types[TYPE_MD5].fields.extend(by_db("email.md5"));
    if cfg.raw.boolean("supportSha256", false) {
        types[TYPE_SHA256].fields.extend(by_db("http.sha256"));
        types[TYPE_SHA256].fields.extend(by_db("email.sha256"));
    }
    types[TYPE_EMAIL].fields.extend(by_db("email.src"));
    types[TYPE_EMAIL].fields.extend(by_db("email.dst"));
    types[TYPE_JA3].fields.extend(by_db("tls.ja3"));
    for key in cfg.raw.section_keys("wise-types") {
        let values: Vec<String> =
            cfg.raw.section_str("wise-types", &key).unwrap_or_default().split(';').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let t = match key.as_str() {
            "ip" => TYPE_IP,
            "url" => TYPE_URL,
            "domain" => TYPE_DOMAIN,
            "md5" => TYPE_MD5,
            "sha256" => TYPE_SHA256,
            "email" => TYPE_EMAIL,
            "ja3" => TYPE_JA3,
            _ => {
                if types.len() == TYPE_SIZE {
                    return Err(format!("Too many wise-types, can only have {} custom types", TYPE_SIZE - TYPE_NUM_PRE));
                }
                if key.len() > 12 {
                    return Err(format!("wise-types '{key}' too long, max 12 chars"));
                }
                types.push(WType { name: key.to_ascii_lowercase(), fields: Vec::new() });
                types.len() - 1
            }
        };
        types[t].fields.clear();
        for v in values {
            if types[t].fields.len() == MAX_FIELDS_PER_TYPE {
                return Err(format!("wise-types '{key}' has too many fields, max {MAX_FIELDS_PER_TYPE}"));
            }
            let f = match v.strip_prefix("db:") {
                Some(db) => by_db(db),
                None => by_exp(&v),
            };
            match f {
                Some(f) => types[t].fields.push(f),
                None => println!("WARNING - wise-types '{key}': unknown field '{v}'"),
            }
        }
    }
    Ok(types)
}

impl State {
    fn new() -> State {
        State {
            items: (0..TYPE_SIZE).map(|_| HashMap::new()).collect(),
            lru: (0..TYPE_SIZE).map(|_| VecDeque::new()).collect(),
            lru_count: vec![0; TYPE_SIZE],
            seq: 0,
            cur: Request::new(),
            last_flush: Instant::now(),
            maps: Vec::new(),
            get_uri: "/get?ver=2".into(),
            shards: Vec::new(),
            stats: [[0; 5]; TYPE_SIZE],
            inflight: 0,
        }
    }
}

/// Decode a WISE reply of `n` items with a client that has no server, threads or types (fuzzing).
/// The field registry must be installed. Returns the number of decoded items.
#[doc(hidden)]
pub fn decode_reply_standalone(n: usize, data: &[u8]) -> Result<usize, String> {
    static BARE: OnceLock<Wise> = OnceLock::new();
    let w = BARE.get_or_init(|| Wise {
        types: Vec::new(),
        exclude_domains: Vec::new(),
        tcp_tuple: false,
        udp_tuple: false,
        max_cache: 1,
        cache_secs: 1,
        max_hold: Duration::from_secs(1),
        base_url: String::new(),
        state: Mutex::new(State::new()),
        jobs: Mutex::new(VecDeque::new()),
        jobs_cv: Condvar::new(),
        agent: ureq::AgentBuilder::new().build(),
        failed_lookups: AtomicU64::new(0),
        retries: AtomicU64::new(0),
    });
    w.decode_reply(n, data).map(|v| v.len())
}

impl Wise {
    /// Register a shard; deliveries for its sessions come out of the receiver.
    pub fn register_shard(&self) -> (usize, Receiver<Delivery>) {
        let (tx, rx) = channel();
        let mut st = self.state.lock().unwrap();
        st.shards.push(tx);
        (st.shards.len() - 1, rx)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// `wise_load_fields`: GET /fields?ver=1 (fieldsMap[0], used by ver 0 replies).
    fn load_fields(&self) {
        let data = match self.agent.get(&self.url("/fields?ver=1")).call() {
            Ok(r) => {
                let mut v = Vec::new();
                let _ = std::io::Read::read_to_end(&mut r.into_reader(), &mut v);
                v
            }
            Err(e) => {
                println!("ERROR - Verify wiseURL/wiseHost value of `{}` - Couldn't connect to WISE ({e}); lookups will be retried", self.base_url);
                return;
            }
        };
        let mut b = Bsb::new(&data);
        let _fts = b.u32();
        let ver = b.u32();
        if b.err || ver > 1 {
            println!("ERROR - Verify wiseURL value of `{}` version: {ver} - Unsupported version", self.base_url);
            return;
        }
        let cnt = if ver == 0 { b.u8() as usize } else { b.u16() as usize };
        let mut ids = Vec::with_capacity(cnt);
        for i in 0..cnt {
            let len = b.u16() as usize;
            let Some(s) = b.ptr(len) else { break };
            if len < 1 || s[len - 1] != 0 {
                println!("ERROR - WISE Response was corrupt");
                return;
            }
            let text = String::from_utf8_lossy(&s[..len - 1]).into_owned();
            let id = field::define_text_runtime(&text);
            if id == FieldId::NONE {
                println!("ERROR - WISE server returned field definition {i} that can't be used and will be ignored: '{text}'");
            }
            ids.push(id);
        }
        let mut st = self.state.lock().unwrap();
        if st.maps.is_empty() {
            st.maps.push(([0u8; 32], ids));
        } else {
            st.maps[0].1 = ids;
        }
    }

    // ---- lookups (packet thread) ---------------------------------------------------------

    fn lookup(
        &self,
        st: &mut State,
        run: &mut Vec<(Arc<FieldOps>, Option<Target>)>,
        shard: usize,
        s: &mut Session,
        value: &[u8],
        t: usize,
        mpos: Option<Target>,
    ) {
        if value.is_empty() {
            return;
        }
        let nlen = value.len().min(0xffff);
        let value = &value[..nlen];
        let tname = &self.types[t].name;
        let needed = 1 + if t < TYPE_NUM_PRE { 0 } else { tname.len() } + 2 + nlen;
        if st.cur.items.len() >= MAX_REQUEST_ITEMS || needed > REQ_BUF - st.cur.buf.len() {
            self.flush_locked(st);
            if needed > REQ_BUF {
                st.stats[t][STAT_FAIL] += 1;
                return;
            }
        }
        st.stats[t][STAT_LOOKUP] += 1;
        let now = now_secs();
        let waiter = Waiter { shard, token: s.wise_token, match_pos: mpos };
        if let Some(wi) = st.items[t].get_mut(value) {
            if let Some(ws) = wi.waiters.as_mut() {
                if ws.len() >= MAX_WAITERS || s.wise_outstanding >= MAX_SESSION_OUTSTANDING {
                    st.stats[t][STAT_FAIL] += 1;
                    return;
                }
                ws.push(waiter);
                s.wise_outstanding += 1;
                st.stats[t][STAT_INPROGRESS] += 1;
                return;
            }
            if wi.load_time + self.cache_secs > now {
                if let Some(o) = &wi.ops {
                    run.push((o.clone(), mpos));
                }
                st.stats[t][STAT_CACHE] += 1;
                return;
            }
        }
        if s.wise_outstanding >= MAX_SESSION_OUTSTANDING {
            st.stats[t][STAT_FAIL] += 1;
            return;
        }
        // new item, or a stale one taken off the cache list
        let existed = st.items[t].contains_key(value);
        let wi = st.items[t].entry(value.to_vec()).or_insert(Item { ops: None, load_time: 0, waiters: None, seq: 0 });
        if existed {
            wi.ops = None;
            wi.seq = 0;
            st.lru_count[t] = st.lru_count[t].saturating_sub(1);
        }
        let wi = st.items[t].get_mut(value).unwrap();
        wi.waiters = Some(vec![waiter]);
        s.wise_outstanding += 1;
        st.stats[t][STAT_REQUEST] += 1;
        if t < TYPE_NUM_PRE {
            st.cur.buf.push(t as u8);
        } else {
            st.cur.buf.push(tname.len() as u8 | 0x80);
            st.cur.buf.extend_from_slice(tname.as_bytes());
        }
        st.cur.buf.extend_from_slice(&(nlen as u16).to_be_bytes());
        st.cur.buf.extend_from_slice(value);
        st.cur.items.push((t, value.to_vec()));
    }

    fn lookup_ip(
        &self,
        st: &mut State,
        run: &mut Vec<(Arc<FieldOps>, Option<Target>)>,
        shard: usize,
        s: &mut Session,
        ip: &[u8; 16],
        mpos: Option<Target>,
    ) {
        let v = ip_text(ip);
        self.lookup(st, run, shard, s, v.as_bytes(), TYPE_IP, mpos);
    }

    /// Domain value rules of `wise_lookup_domain`: scheme stripped, port cut, dotted names only, IPv4
    /// literals become `ip` lookups, `wiseExcludeDomains` suffixes skipped. Returns (type, key).
    fn norm_domain<'v>(&self, domain: &'v [u8]) -> Option<(usize, &'v [u8])> {
        let mut d = domain;
        if d.first() == Some(&b'h') {
            if d.starts_with(b"http://") {
                d = &d[7..];
            } else if d.starts_with(b"https://") {
                d = &d[8..];
            }
        }
        let mut end = 0;
        let mut period = 0;
        while end < d.len() {
            let c = d[end];
            if !valid_dns(c) {
                if c == b'.' {
                    period += 1;
                    end += 1;
                    continue;
                }
                if c == b':' {
                    break;
                }
                return None;
            }
            end += 1;
        }
        let d = &d[..end];
        if period == 0 || d.is_empty() {
            return None;
        }
        if d[d.len() - 1].is_ascii_digit() {
            if let Ok(st4) = std::str::from_utf8(d)
                && st4.parse::<std::net::Ipv4Addr>().is_ok()
            {
                return Some((TYPE_IP, d));
            }
            return None;
        }
        for ex in &self.exclude_domains {
            if d.len() > ex.len() && d.ends_with(ex) {
                return None;
            }
        }
        Some((TYPE_DOMAIN, d))
    }

    fn lookup_domain(
        &self,
        st: &mut State,
        run: &mut Vec<(Arc<FieldOps>, Option<Target>)>,
        shard: usize,
        s: &mut Session,
        domain: &[u8],
        mpos: Option<Target>,
    ) {
        if let Some((t, d)) = self.norm_domain(domain) {
            self.lookup(st, run, shard, s, d, t, mpos);
        }
    }

    /// `wise_lookup_url`: scheme stripped, query cut.
    fn norm_url(url: &[u8]) -> &[u8] {
        let mut u = url;
        if u.first() == Some(&b'h') {
            if u.starts_with(b"http://") {
                u = &u[7..];
            } else if u.starts_with(b"https://") {
                u = &u[8..];
            }
        }
        if let Some(q) = memchr::memchr(b'?', u) {
            u = &u[..q];
        }
        u
    }

    fn lookup_url(
        &self,
        st: &mut State,
        run: &mut Vec<(Arc<FieldOps>, Option<Target>)>,
        shard: usize,
        s: &mut Session,
        url: &[u8],
        mpos: Option<Target>,
    ) {
        self.lookup(st, run, shard, s, Self::norm_url(url), TYPE_URL, mpos);
    }

    fn lookup_str(
        &self,
        st: &mut State,
        run: &mut Vec<(Arc<FieldOps>, Option<Target>)>,
        shard: usize,
        s: &mut Session,
        v: &[u8],
        t: usize,
        mpos: Option<Target>,
        hash: bool,
        uw: Option<&str>,
    ) {
        if t == TYPE_DOMAIN {
            self.lookup_domain(st, run, shard, s, v, mpos);
        } else if t == TYPE_URL && hash {
            self.lookup_url(st, run, shard, s, v, mpos);
        } else if let Some(uw) = uw {
            let mut x = Vec::with_capacity(v.len() + uw.len() + 1);
            x.extend_from_slice(v);
            x.push(b';');
            x.extend_from_slice(uw.as_bytes());
            x.truncate(999);
            self.lookup(st, run, shard, s, &x, t, mpos);
        } else {
            self.lookup(st, run, shard, s, v, t, mpos);
        }
    }

    /// `wise_plugin_pre_save`: queue lookups for the session's values. Cached answers are applied now.
    pub fn pre_save(&self, shard: usize, s: &mut Session, _final: bool) {
        if s.wise_token == 0 {
            s.wise_token = TOKENS.fetch_add(1, Ordering::Relaxed);
        }
        let mut run: Vec<(Arc<FieldOps>, Option<Target>)> = Vec::new();
        {
            let mut g = self.state.lock().unwrap();
            let st = &mut *g;
            let (a1, a2) = (s.addr1, s.addr2);
            self.lookup_ip(st, &mut run, shard, s, &a1, Some(Target::Internal(Internal::SrcIp)));
            self.lookup_ip(st, &mut run, shard, s, &a2, Some(Target::Internal(Internal::DstIp)));
            let reg = field::registry();
            for t in 0..self.types.len() {
                for fi in 0..self.types[t].fields.len() {
                    let target = self.types[t].fields[fi];
                    let mpos = Some(target);
                    match target {
                        Target::Internal(i) => {
                            if i.itype() == IType::Str
                                && let Some(vs) = i.strs(s)
                            {
                                for v in vs {
                                    self.lookup(st, &mut run, shard, s, &v, t, mpos);
                                }
                            }
                        }
                        Target::Field(id) => {
                            let Some(info) = reg.info(id) else { continue };
                            let ftype = info.ftype;
                            // Snapshot the values: lookups may mutate the session (cached results).
                            #[allow(clippy::needless_late_init)] // assigned per match arm below
                            let vals: Vec<(Vec<u8>, Option<String>)>;
                            let mut ips: Vec<[u8; 16]> = Vec::new();
                            match s.field(id).map(|f| &f.val) {
                                None => continue,
                                Some(FieldVal::Int(i)) => vals = vec![(i.to_string().into_bytes(), None)],
                                Some(FieldVal::IntArray(a)) => vals = a.iter().map(|x| ((*x as u32).to_string().into_bytes(), None)).collect(),
                                Some(FieldVal::IntHash(h)) => {
                                    vals = h
                                        .iter()
                                        .map(|x| {
                                            (if ftype == FieldType::IntGHash { x.to_string() } else { (*x as u32).to_string() }.into_bytes(), None)
                                        })
                                        .collect()
                                }
                                Some(FieldVal::Float(f)) => vals = vec![(format!("{:.6}", f).into_bytes(), None)],
                                Some(FieldVal::FloatArray(a)) => vals = a.iter().map(|f| (format!("{:.6}", f).into_bytes(), None)).collect(),
                                Some(FieldVal::FloatGHash(h)) => {
                                    vals = h.iter().map(|f| (format!("{:.6}", f32::from_bits(*f)).into_bytes(), None)).collect()
                                }
                                Some(FieldVal::Ip(a)) => {
                                    ips.push(*a);
                                    vals = Vec::new();
                                }
                                Some(FieldVal::IpGHash(h)) => {
                                    ips.extend(h.iter().copied());
                                    vals = Vec::new();
                                }
                                Some(FieldVal::Str(x)) => vals = vec![(x.clone(), None)],
                                Some(FieldVal::StrArray(a)) => vals = a.iter().map(|x| (x.clone(), None)).collect(),
                                Some(FieldVal::StrHash(h)) => {
                                    vals = h.keys().map(|k| (k.clone(), s.string_uw(id, k).map(|u| u.to_string()))).collect()
                                }
                                Some(FieldVal::StrGHash(h)) => vals = h.iter().map(|x| (x.clone(), None)).collect(),
                                Some(FieldVal::Object(_)) => continue,
                            }
                            for ip in ips {
                                self.lookup_ip(st, &mut run, shard, s, &ip, mpos);
                            }
                            let is_str = matches!(ftype, FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash);
                            let hash = matches!(ftype, FieldType::StrHash | FieldType::StrGHash);
                            for (v, uw) in vals {
                                if is_str {
                                    let uw = if ftype == FieldType::StrHash { uw } else { None };
                                    self.lookup_str(st, &mut run, shard, s, &v, t, mpos, hash, uw.as_deref());
                                } else {
                                    self.lookup(st, &mut run, shard, s, &v, t, mpos);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            if (self.tcp_tuple && s.ses == SesType::Tcp) || (self.udp_tuple && s.ses == SesType::Udp) {
                let pid = reg.protocol;
                if let Some(FieldVal::StrHash(h)) = s.field(pid).map(|f| &f.val) {
                    let protos: Vec<String> = h.keys().map(|k| String::from_utf8_lossy(k).into_owned()).collect();
                    let mut v =
                        format!("{};{};{};{};{};{}", s.first_packet.sec, protos.join(","), ip_text(&s.addr1), s.port1, ip_text(&s.addr2), s.port2);
                    v.truncate(999);
                    self.lookup(st, &mut run, shard, s, v.as_bytes(), TYPE_TUPLE, None);
                }
            }
            if st.cur.items.len() > MAX_REQUEST_ITEMS / 2 {
                self.flush_locked(st);
            }
        }
        for (ops, mpos) in run {
            ops.run_match(s, mpos);
        }
    }

    // ---- requests -----------------------------------------------------------------------

    fn flush_locked(&self, st: &mut State) {
        if st.cur.items.is_empty() {
            return;
        }
        let req = std::mem::replace(&mut st.cur, Request::new());
        st.inflight += req.items.len();
        st.last_flush = Instant::now();
        self.jobs.lock().unwrap().push_back(req);
        self.jobs_cv.notify_one();
    }

    /// Send the pending batch now.
    pub fn flush(&self) {
        let mut st = self.state.lock().unwrap();
        self.flush_locked(&mut st);
    }

    /// The 1 second flush timer (`g_timeout_add_seconds(1, wise_flush)`), driven by the packet loop.
    pub fn tick(&self) {
        let mut st = self.state.lock().unwrap();
        if !st.cur.items.is_empty() && st.last_flush.elapsed() >= Duration::from_secs(1) {
            self.flush_locked(&mut st);
        }
    }

    /// Lookups queued or in flight (`wise_plugin_outstanding`).
    pub fn outstanding(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.inflight + st.cur.items.len()
    }

    fn worker(self: Arc<Self>) {
        loop {
            let req = {
                let mut q = self.jobs.lock().unwrap();
                loop {
                    if let Some(r) = q.pop_front() {
                        break r;
                    }
                    q = self.jobs_cv.wait(q).unwrap();
                }
            };
            self.send(req);
        }
    }

    /// POST with retries until success or `wiseMaxHold` elapsed (lossless deviation from Arkime's single retry).
    fn send(&self, req: Request) {
        let mut backoff = Duration::from_millis(100);
        let mut warned = false;
        loop {
            let uri = self.state.lock().unwrap().get_uri.clone();
            let res = self
                .agent
                .post(&self.url(&uri))
                .set("Content-Type", "application/octet-stream")
                .send_bytes(&req.buf)
                .map_err(|e| e.to_string())
                .and_then(|r| {
                    let mut v = Vec::new();
                    std::io::Read::read_to_end(&mut r.into_reader(), &mut v).map_err(|e| e.to_string())?;
                    Ok(v)
                });
            let err = match res {
                Ok(body) => match self.on_response(&req, &body) {
                    Ok(()) => return,
                    Err(e) => e,
                },
                Err(e) => e,
            };
            if req.created.elapsed() >= self.max_hold {
                println!(
                    "ERROR - WISE request of {} items failed for {:?} (wiseMaxHold): {err}; sessions are saved with tag wise-failed",
                    req.items.len(),
                    self.max_hold
                );
                self.fail(&req);
                return;
            }
            if !warned {
                println!("WARNING - WISE request failed ({err}), retrying for up to {:?}", self.max_hold);
                warned = true;
            }
            self.retries.fetch_add(1, Ordering::Relaxed);
            let left = self.max_hold.saturating_sub(req.created.elapsed());
            std::thread::sleep(backoff.min(left).max(Duration::from_millis(10)));
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }

    fn deliver(st: &State, w: &Waiter, ops: Option<Arc<FieldOps>>, failed: bool) {
        if let Some(tx) = st.shards.get(w.shard) {
            let _ = tx.send(Delivery { token: w.token, ops, match_pos: w.match_pos, failed });
        }
    }

    fn fail(&self, req: &Request) {
        let mut st = self.state.lock().unwrap();
        st.inflight = st.inflight.saturating_sub(req.items.len());
        for (t, key) in &req.items {
            st.stats[*t][STAT_FAIL] += 1;
            if let Some(mut wi) = st.items[*t].remove(key) {
                for w in wi.waiters.take().unwrap_or_default() {
                    self.failed_lookups.fetch_add(1, Ordering::Relaxed);
                    Self::deliver(&st, &w, None, true);
                }
            }
        }
    }

    /// Parse a ver 2 (or 0) reply of `n` items: field definitions (runtime fields, hash maps) and one
    /// `FieldOps` per item. Nothing is applied on error, so a corrupt reply can be retried.
    fn decode_reply(&self, n: usize, data: &[u8]) -> Result<Vec<Arc<FieldOps>>, String> {
        let mut b = Bsb::new(data);
        let _fts = b.u32();
        let ver = b.u32();
        if b.err || (ver != 0 && ver != 2) {
            return Err(format!("bad WISE reply ({} bytes, version {ver})", data.len()));
        }
        // Parse everything first so a corrupt reply can be retried without side effects.
        let mut defs: Option<([u8; 32], Vec<String>)> = None;
        if ver == 2 {
            let Some(h) = b.ptr(32) else { return Err("Wise server response too short for ver 2 header".into()) };
            let mut hash = [0u8; 32];
            hash.copy_from_slice(h);
            let cnt = b.u16() as usize;
            if b.err {
                return Err("Wise server response too short for ver 2 header".into());
            }
            let mut texts = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                let len = b.u16() as usize;
                let s = b.ptr(len).ok_or("WISE Response was corrupt")?;
                if len < 1 || s[len - 1] != 0 {
                    return Err("WISE Response was corrupt".into());
                }
                texts.push(String::from_utf8_lossy(&s[..len - 1]).into_owned());
            }
            defs = Some((hash, texts));
        }
        let mut results: Vec<Vec<(usize, Vec<u8>)>> = Vec::with_capacity(n);
        for _ in 0..n {
            let num = b.u8() as usize;
            let mut ops = Vec::with_capacity(num);
            for _ in 0..num {
                let f = b.u8() as usize;
                let len = b.u8() as usize;
                let Some(s) = b.ptr(len) else { break };
                if len < 1 || s[len - 1] != 0 {
                    break;
                }
                ops.push((f, s[..len - 1].to_vec()));
            }
            results.push(ops);
        }
        // Field definitions (runtime field creation) outside the state lock.
        let mut new_ids: Option<([u8; 32], Vec<FieldId>, bool)> = None;
        if let Some((hash, texts)) = defs {
            let ids: Vec<FieldId> = texts
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let id = field::define_text_runtime(t);
                    if id == FieldId::NONE {
                        println!("ERROR - WISE server returned field definition {i} that can't be used and will be ignored: '{t}'");
                    }
                    id
                })
                .collect();
            new_ids = Some((hash, ids, !texts.is_empty()));
        }
        let mut st = self.state.lock().unwrap();
        let map_pos = match new_ids {
            None => 0,
            Some((hash, ids, has)) => {
                let pos = match st.maps.iter().position(|m| m.0 == hash) {
                    Some(p) => p,
                    None => {
                        if st.maps.len() >= FIELDS_MAP_MAX {
                            drop(st);
                            return Err("Too many unique wise hashes".into());
                        }
                        st.maps.push((hash, Vec::new()));
                        let hs: Vec<String> =
                            st.maps.iter().filter(|m| m.0 != [0u8; 32]).map(|m| String::from_utf8_lossy(&m.0).into_owned()).collect();
                        st.get_uri = format!("/get?ver=2&hashes={}", hs.join(","));
                        st.maps.len() - 1
                    }
                };
                if has || st.maps[pos].1.is_empty() {
                    st.maps[pos].1 = ids;
                }
                pos
            }
        };
        let map: Vec<FieldId> = st.maps.get(map_pos).map(|m| m.1.clone()).unwrap_or_default();
        drop(st);
        let mut out = Vec::with_capacity(n);
        for res in results {
            let mut ops = FieldOps::new(true);
            for (f, v) in res {
                match map.get(f) {
                    Some(&id) if id != FieldId::NONE => ops.add(Target::Field(id), &v),
                    _ => println!("Couldn't find pos {f}"),
                }
            }
            out.push(Arc::new(ops));
        }
        Ok(out)
    }

    /// `wise_cb`: parse a reply and apply it to the waiting sessions.
    fn on_response(&self, req: &Request, data: &[u8]) -> Result<(), String> {
        let all = self.decode_reply(req.items.len(), data)?;
        let mut st = self.state.lock().unwrap();
        let now = now_secs();
        st.inflight = st.inflight.saturating_sub(req.items.len());
        for ((t, key), ops) in req.items.iter().zip(all) {
            st.seq += 1;
            let seq = st.seq;
            let waiters = match st.items[*t].get_mut(key) {
                Some(wi) => {
                    wi.ops = Some(ops.clone());
                    wi.load_time = now;
                    wi.seq = seq;
                    wi.waiters.take().unwrap_or_default()
                }
                None => Vec::new(),
            };
            for w in &waiters {
                Self::deliver(&st, w, Some(ops.clone()), false);
            }
            st.lru[*t].push_back((key.clone(), seq));
            st.lru_count[*t] += 1;
            while st.lru_count[*t] > self.max_cache {
                let Some((k, sq)) = st.lru[*t].pop_front() else { break };
                if st.items[*t].get(&k).is_some_and(|wi| wi.seq == sq && wi.waiters.is_none()) {
                    st.items[*t].remove(&k);
                    st.lru_count[*t] -= 1;
                }
            }
        }
        Ok(())
    }

    // ---- re-enrich (wise_retry backfill, PLAN §4.7) ---------------------------------------

    /// Type index of a lookup type name (`ip`, `domain`, ..., `[wise-types]` custom names).
    pub fn type_index(&self, name: &str) -> Option<usize> {
        self.types.iter().position(|t| t.name == name)
    }

    /// The lookups `pre_save` issues for a session, recomputed from its saved document (the session
    /// itself is gone once the doc is written): `[{"t": type, "v": value, "m": match field}]`.
    /// Same value rules as the live path (domain/url normalisation, exclusions, tuples). Not
    /// recoverable from a document: `[wise-types]` on parser getters (`Internal::Ext`) and the
    /// `;contentType` suffix of md5 lookups of hash fields with a per-value annotation.
    pub fn doc_lookups(&self, doc: &serde_json::Value) -> Vec<serde_json::Value> {
        use serde_json::Value;
        let reg = field::registry();
        let mut out: Vec<(usize, Vec<u8>, String)> = Vec::new();
        let push = |t: usize, v: &[u8], m: &str, out: &mut Vec<(usize, Vec<u8>, String)>| {
            if v.is_empty() {
                return;
            }
            let v = v[..v.len().min(0xffff)].to_vec();
            if !out.iter().any(|x| x.0 == t && x.1 == v && x.2 == m) {
                out.push((t, v, m.to_string()));
            }
        };
        let path = |group: Option<&str>, key: &str| -> Option<&Value> {
            match group {
                Some(g) => doc.get(g)?.get(key),
                None => doc.get(key),
            }
        };
        let list = |v: Option<&Value>| -> Vec<Value> {
            match v {
                Some(Value::Array(a)) => a.clone(),
                Some(Value::Null) | None => Vec::new(),
                Some(x) => vec![x.clone()],
            }
        };
        let src_ip = doc.pointer("/source/ip").and_then(|v| v.as_str()).map(String::from);
        let dst_ip = doc.pointer("/destination/ip").and_then(|v| v.as_str()).map(String::from);
        if let Some(ip) = &src_ip {
            push(TYPE_IP, ip.as_bytes(), "ip.src", &mut out);
        }
        if let Some(ip) = &dst_ip {
            push(TYPE_IP, ip.as_bytes(), "ip.dst", &mut out);
        }
        for (t, ty) in self.types.iter().enumerate() {
            for target in &ty.fields {
                match *target {
                    Target::Internal(i) if i.itype() == IType::Str => {
                        let m = i.name();
                        let v = match i {
                            Internal::CommunityId => {
                                doc.pointer("/network/community_id").and_then(|v| v.as_str()).map(|c| c.trim_start_matches("1:").to_string())
                            }
                            Internal::DstIpPort => dst_ip.as_ref().map(|ip| {
                                let port = doc.pointer("/destination/port").and_then(|v| v.as_u64()).unwrap_or(0);
                                if ip.contains(':') { format!("{ip}.{port}") } else { format!("{ip}:{port}") }
                            }),
                            Internal::Ext(_) => {
                                // parser getters (dns.host, host.dns.mailserver, cert.alt, ...): the values
                                // of the field with that expression or db name, inside the object arrays
                                let mut vals: Vec<String> = Vec::new();
                                if let Some(db) = ext_db_path(reg, &m) {
                                    walk(doc, &db, &mut vals);
                                }
                                if m == "dns.host" {
                                    walk(doc, "dns.queryHost", &mut vals);
                                }
                                for v in vals {
                                    if t == TYPE_DOMAIN {
                                        if let Some((t2, d)) = self.norm_domain(v.as_bytes()) {
                                            push(t2, d, &m, &mut out);
                                        }
                                    } else {
                                        push(t, v.as_bytes(), &m, &mut out);
                                    }
                                }
                                None
                            }
                            _ => None,
                        };
                        if let Some(v) = v {
                            push(t, v.as_bytes(), &m, &mut out);
                        }
                    }
                    Target::Field(id) => {
                        let Some(info) = reg.info(id) else { continue };
                        let m = info.expression.clone();
                        let mut vals = list(path(info.db_group.as_deref(), &info.db_field));
                        if vals.is_empty() && info.db_group.is_some() {
                            // fields of object arrays (dns[].mailserverHost, ...)
                            walk_values(doc, &info.db_full, &mut vals);
                        }
                        for v in vals {
                            match info.ftype {
                                FieldType::Ip | FieldType::IpGHash => {
                                    if let Some(ip) = v.as_str() {
                                        push(TYPE_IP, ip.as_bytes(), &m, &mut out);
                                    }
                                }
                                FieldType::Int | FieldType::IntArray | FieldType::IntArrayUnique | FieldType::IntHash => {
                                    if let Some(n) = v.as_i64() {
                                        push(t, n.to_string().as_bytes(), &m, &mut out);
                                    }
                                }
                                FieldType::IntGHash => {
                                    if let Some(n) = v.as_i64() {
                                        push(t, (n as u32 as i32).to_string().as_bytes(), &m, &mut out);
                                    }
                                }
                                FieldType::Float | FieldType::FloatArray | FieldType::FloatGHash => {
                                    if let Some(f) = v.as_f64() {
                                        push(t, format!("{:.6}", f as f32).as_bytes(), &m, &mut out);
                                    }
                                }
                                FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash => {
                                    let Some(x) = v.as_str() else { continue };
                                    let hash = matches!(info.ftype, FieldType::StrHash | FieldType::StrGHash);
                                    if t == TYPE_DOMAIN {
                                        if let Some((t2, d)) = self.norm_domain(x.as_bytes()) {
                                            push(t2, d, &m, &mut out);
                                        }
                                    } else if t == TYPE_URL && hash {
                                        push(t, Self::norm_url(x.as_bytes()), &m, &mut out);
                                    } else {
                                        push(t, x.as_bytes(), &m, &mut out);
                                    }
                                }
                                FieldType::Object => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let proto = doc.get("ipProtocol").and_then(|v| v.as_u64()).unwrap_or(0);
        if (self.tcp_tuple && proto == 6) || (self.udp_tuple && proto == 17) {
            let protos: Vec<String> = list(doc.get("protocol")).iter().filter_map(|v| v.as_str().map(String::from)).collect();
            if !protos.is_empty()
                && let (Some(a1), Some(a2)) = (&src_ip, &dst_ip)
            {
                let sec = doc.get("firstPacket").and_then(|v| v.as_u64()).unwrap_or(0) / 1000;
                let p1 = doc.pointer("/source/port").and_then(|v| v.as_u64()).unwrap_or(0);
                let p2 = doc.pointer("/destination/port").and_then(|v| v.as_u64()).unwrap_or(0);
                let mut v = format!("{sec};{};{a1};{p1};{a2};{p2}", protos.join(","));
                v.truncate(999);
                push(TYPE_TUPLE, v.as_bytes(), "", &mut out);
            }
        }
        out.into_iter()
            .map(|(t, v, m)| serde_json::json!({"t": self.types[t].name, "v": String::from_utf8_lossy(&v), "m": if m.is_empty() { Value::Null } else { Value::String(m) }}))
            .collect()
    }

    /// One synchronous `/get` request for `items` (type index, key), no cache, no retries: the
    /// field ops of each item, or the transport/parse error. Used by the re-enrich job.
    pub fn lookup_now(&self, items: &[(usize, Vec<u8>)]) -> Result<Vec<Arc<FieldOps>>, String> {
        let mut out = Vec::with_capacity(items.len());
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut n = 0usize;
        for (i, (t, v)) in items.iter().enumerate() {
            let v = &v[..v.len().min(0xffff)];
            if *t < TYPE_NUM_PRE {
                buf.push(*t as u8);
            } else {
                let name = &self.types[*t].name;
                buf.push(name.len() as u8 | 0x80);
                buf.extend_from_slice(name.as_bytes());
            }
            buf.extend_from_slice(&(v.len() as u16).to_be_bytes());
            buf.extend_from_slice(v);
            n += 1;
            let next = items.get(i + 1).map_or(0, |x| x.1.len().min(0xffff) + 16);
            if n == MAX_REQUEST_ITEMS || buf.len() + next > REQ_BUF || i + 1 == items.len() {
                let uri = self.state.lock().unwrap().get_uri.clone();
                let r =
                    self.agent.post(&self.url(&uri)).set("Content-Type", "application/octet-stream").send_bytes(&buf).map_err(|e| e.to_string())?;
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut r.into_reader(), &mut data).map_err(|e| e.to_string())?;
                out.extend(self.decode_reply(n, &data)?);
                buf.clear();
                n = 0;
            }
        }
        Ok(out)
    }

    /// Per type: (name, lookups, cache, requests, inprogress, fail).
    pub fn stats(&self) -> Vec<(String, [u64; 5])> {
        let st = self.state.lock().unwrap();
        self.types.iter().enumerate().map(|(i, t)| (t.name.clone(), st.stats[i])).collect()
    }
}

/// Document path of a parser getter's values: a registered field with that expression or db name,
/// else Arkime's field table (getters usually serve FAKE fields that live inside objects).
fn ext_db_path(reg: &field::FieldRegistry, name: &str) -> Option<String> {
    if let Some(i) = reg.infos.iter().find(|i| i.expression == name || i.db_full == name) {
        return Some(i.db_full.clone());
    }
    for line in crate::esout::ARKIME_FIELDS.lines() {
        let Some((exp, js)) = line.split_once('\t') else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(js) else { continue };
        let db = v["dbField2"].as_str().unwrap_or_default();
        if exp == name || db == name {
            return Some(db.to_string());
        }
    }
    None
}

/// Values at a dotted document path, descending into arrays of objects (`dns.host` -> every
/// `dns[].host[]`), without duplicates.
fn walk_values(v: &serde_json::Value, path: &str, out: &mut Vec<serde_json::Value>) {
    use serde_json::Value;
    match v {
        Value::Array(a) => a.iter().for_each(|x| walk_values(x, path, out)),
        Value::Object(o) if !path.is_empty() => {
            let (head, rest) = path.split_once('.').unwrap_or((path, ""));
            if let Some(x) = o.get(head) {
                walk_values(x, rest, out);
            }
        }
        x if path.is_empty() && !x.is_null() && !x.is_object() => {
            if !out.contains(x) {
                out.push(x.clone());
            }
        }
        _ => {}
    }
}

fn walk(v: &serde_json::Value, path: &str, out: &mut Vec<String>) {
    let mut vals = Vec::new();
    walk_values(v, path, &mut vals);
    for x in vals {
        if let Some(s) = x.as_str()
            && !out.iter().any(|o| o == s)
        {
            out.push(s.to_string());
        }
    }
}

/// Minimal BSB reader (big endian, sticky error).
struct Bsb<'a> {
    d: &'a [u8],
    p: usize,
    err: bool,
}

impl<'a> Bsb<'a> {
    fn new(d: &'a [u8]) -> Bsb<'a> {
        Bsb { d, p: 0, err: false }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.err || self.p + n > self.d.len() {
            self.err = true;
            return None;
        }
        let s = &self.d[self.p..self.p + n];
        self.p += n;
        Some(s)
    }
    fn u8(&mut self) -> u8 {
        self.take(1).map(|s| s[0]).unwrap_or(0)
    }
    fn u16(&mut self) -> u16 {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0)
    }
    fn u32(&mut self) -> u32 {
        self.take(4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
    }
    fn ptr(&mut self, n: usize) -> Option<&'a [u8]> {
        self.take(n)
    }
}

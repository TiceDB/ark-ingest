//! Arkime ini configuration (GKeyFile semantics, `[default]` overridden by `[<node>]`).

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotate {
    Hourly(u32), // hourly / hourlyN (N hours per bucket)
    Daily,
    Weekly,
    Monthly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionIdTracking {
    None,
    Vlan,
    Vni,
}

/// Parsed key file: section -> key -> raw value.
#[derive(Default, Clone, Debug)]
pub struct KeyFile {
    pub sections: Vec<(String, Vec<(String, String)>)>,
}

impl KeyFile {
    pub fn parse(text: &str) -> KeyFile {
        let mut kf = KeyFile::default();
        let mut cur: Option<usize> = None;
        for raw in text.lines() {
            let line = raw.trim_start();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') {
                if let Some(end) = line.find(']') {
                    let name = line[1..end].to_string();
                    let idx = match kf.sections.iter().position(|(n, _)| *n == name) {
                        Some(i) => i,
                        None => {
                            kf.sections.push((name, Vec::new()));
                            kf.sections.len() - 1
                        }
                    };
                    cur = Some(idx);
                }
                continue;
            }
            let Some(eq) = line.find('=') else { continue };
            let key = line[..eq].trim().to_string();
            let value = line[eq + 1..].trim_start().trim_end_matches(['\r', '\n']).to_string();
            if let Some(i) = cur {
                let sec = &mut kf.sections[i].1;
                if let Some(e) = sec.iter_mut().find(|(k, _)| *k == key) {
                    e.1 = value;
                } else {
                    sec.push((key, value));
                }
            }
        }
        kf
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections.iter().find(|(n, _)| n == section).and_then(|(_, kv)| kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()))
    }

    pub fn section_keys(&self, section: &str) -> Vec<String> {
        self.sections.iter().find(|(n, _)| n == section).map(|(_, kv)| kv.iter().map(|(k, _)| k.clone()).collect()).unwrap_or_default()
    }
}

/// GKeyFile string unescaping (\s \n \t \r \\).
fn unescape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o)
                }
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// GKeyFile string list: split on unescaped ';'.
fn split_list(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some(';') => cur.push(';'),
                Some('s') => cur.push(' '),
                Some('n') => cur.push('\n'),
                Some('t') => cur.push('\t'),
                Some('\\') => cur.push('\\'),
                Some(o) => {
                    cur.push('\\');
                    cur.push(o)
                }
                None => {}
            }
        } else if c == ';' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Typed accessor over the key file with Arkime's lookup order.
#[derive(Clone, Debug)]
pub struct RawConfig {
    pub kf: KeyFile,
    pub node: String,
    pub node_class: Option<String>,
}

impl RawConfig {
    fn lookup(&self, key: &str) -> Option<&str> {
        if let Some(v) = self.kf.get(&self.node, key) {
            return Some(v);
        }
        if let Some(c) = &self.node_class
            && let Some(v) = self.kf.get(c, key)
        {
            return Some(v);
        }
        self.kf.get("default", key)
    }

    pub fn has(&self, key: &str) -> bool {
        self.lookup(key).is_some()
    }

    pub fn str(&self, key: &str, d: Option<&str>) -> Option<String> {
        match self.lookup(key) {
            Some(v) => Some(unescape(v).trim().to_string()),
            None => d.map(|s| s.to_string()),
        }
    }

    pub fn str_list(&self, key: &str, d: Option<&str>) -> Option<Vec<String>> {
        let list = match self.lookup(key) {
            Some(v) => split_list(v),
            None => d?.split(';').map(|s| s.to_string()).collect(),
        };
        Some(list.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
    }

    pub fn int(&self, key: &str, d: u32, min: u32, max: u32) -> u32 {
        let mut value = match self.lookup(key) {
            Some(v) => unescape(v).trim().parse::<i64>().map(|x| x as u32).unwrap_or(0),
            None => d,
        };
        if value < min {
            value = min;
        }
        if value > max {
            value = max;
        }
        value
    }

    pub fn boolean(&self, key: &str, d: bool) -> bool {
        match self.lookup(key) {
            Some(v) => {
                let v = v.trim();
                v == "true" || v == "1"
            }
            None => d,
        }
    }

    pub fn section_keys(&self, section: &str) -> Vec<String> {
        self.kf.section_keys(section)
    }

    pub fn section_str(&self, section: &str, key: &str) -> Option<String> {
        self.kf.get(section, key).map(|v| unescape(v).trim().to_string())
    }
}

/// Keys this implementation understands (everything else warns once at startup).
const KNOWN_KEYS: &[&str] = &[
    // ark-ingest worker (src/worker)
    "checkpointDir",
    "checkpointEvery",
    "checkpointEveryBytes",
    "fileBoundaryPolicy",
    "drafts",
    "draftAfter",
    "lateFilePolicy",
    "lateSlackSeconds",
    "dedupOverlap",
    "elasticsearch",
    "pcapDir",
    "geoLite2ASN",
    "geoLite2Country",
    "rirFile",
    "ouiFile",
    "parsersDir",
    "pluginsDir",
    "smtpIpHeaders",
    "parseQSValue",
    "parseCookieValue",
    "icmpTimeout",
    "supportSha256",
    "maxStreams",
    "sessionIdTracking",
    "trackESP",
    "parseSMTPHeaderAll",
    "parseHTTPHeaderRequestAll",
    "parseHTTPHeaderResponseAll",
    "dnsOutputAnswers",
    "autoGenerateId",
    "enablePacketLen",
    "ja3Strings",
    "maxReqBody",
    "enablePacketDedup",
    "ja4Raw",
    "ja4plus",
    "parseDNSRecordAll",
    "saveUnknownPackets",
    "rotateIndex",
    "packetThreads",
    "magicMode",
    "prefix",
    "gapPacketPos",
    "tcpTimeout",
    "udpTimeout",
    "sctpTimeout",
    "espTimeout",
    "dhcpTimeout",
    "tcpSaveTimeout",
    "maxPackets",
    "fragsTimeout",
    "maxFrags",
    "snapLen",
    "tcpClosingTimeout",
    "espSavePackets",
    "readTruncatedPackets",
    "disableIp4Defrag",
    "disableIp6Defrag",
    "trimEthernetPadding",
    "maxTcpOutOfOrderPackets",
    "maxSctpOutOfOrderPackets",
    "disableParsers",
    "nodeClass",
    "reqBodyOnlyUtf8",
    "dbBulkSize",
    "maxESConns",
    "maxESRequests",
    "logEveryXPackets",
    "maxPacketsInQueue",
    "pcapBufferSize",
    "pcapWriteSize",
    "plugins",
    "rootPlugins",
    "viewPort",
    "dropUser",
    "dropGroup",
    "spiDataMaxIndices",
    "passwordSecret",
    "httpRealm",
    "interface",
    "disablePython",
    "pythonMode",
    "pythonCallbackNameKeys",
    // ES output (src/esout.rs)
    "elasticsearchAPIKey",
    "elasticsearchBasicAuth",
    "compressES",
    "compressESLevel",
    "esBulkQuery",
    "noLockPcap",
    "hostname",
    "idMode",
    "idProvenance",
    "dstatsIntervals",
    "dstatsNode",
    "statsInterval",
    "esMaxInflightBulks",
    "esInflightBudgetMB",
    "esRetryForever",
    "esMaxAttempts",
    "deadLetterDir",
    "esRequestTimeout",
    "freeSpaceG",
    // pcap storage (src/writer.rs)
    "pcapWriteMethod",
    "pcapStorage",
    "rewriteNodeDir",
    "rewriteFsync",
    "simpleCompression",
    "simpleZstdLevel",
    "simpleGzipLevel",
    "simpleCompressionBlockSize",
    "simpleEncoding",
    "simpleKEKId",
    "simpleDEKEncoding",
    "maxFileSizeG",
    "maxFileTimeM",
    "simpleShortHeader",
    "simpleMaxQ",
    "localPcapIndex",
    "pcapDirAlgorithm",
    // packet dedup (src/dedup.rs)
    "dedupSeconds",
    "dedupPackets",
    "dedupVlanVni",
    // threading and memory model (src/engine.rs, src/spill.rs, src/mem.rs)
    "timeoutMode",
    "hashPartition",
    "memoryBudget",
    "memoryRssMargin",
    "spillDir",
    "spillForce",
    "spillCompressLevel",
    "stuckSeconds",
    // flow sources (src/flows)
    "flowCollectorPorts",
    "flowFormats",
    "flowCombine",
    "flowCombineTimeout",
    "flowDedup",
    "flowMaxPending",
    "flowScaleSampling",
    "sflowIdleTimeout",
    "sflowActiveTimeout",
    "flowMaxOrphanBytes",
    "flowTags",
    "flowExporterTag",
    // rules, field ops, WISE (src/rules.rs, src/ipconf.rs, src/wise.rs)
    "rulesFiles",
    "rulesReloadSeconds",
    "filenameOps",
    "dontSaveBPFs",
    "minPacketsSaveBPFs",
    "overrideIpsFiles",
    "packetDropIpsFiles",
    "wiseURL",
    "wiseHost",
    "wisePort",
    "wiseMaxConns",
    "wiseMaxRequests",
    "wiseMaxCache",
    "wiseCacheSecs",
    "wiseTcpTupleLookups",
    "wiseUdpTupleLookups",
    "wiseLogEvery",
    "wiseRequestTimeout",
    "wiseExcludeDomains",
    "wiseMaxHold",
    "wiseMaxParked",
    // session outputs (src/sink): Kafka plugin, Arkime 7 sessions db
    "sessionsDbUrl",
    "sessionsDbPrefix",
    "dbUrl",
    "dbPrefix",
    "arkimeVersion",
    "kafkaBootstrapServers",
    "kafkaTopic",
    "kafkaSSL",
    "kafkaSSLCALocation",
    "kafkaSSLCertificateLocation",
    "kafkaSSLKeyLocation",
    "kafkaSSLKeyPassword",
    "kafkaSASLMechanism",
    "kafkaSASLUsername",
    "kafkaSASLPassword",
    "kafkaMsgFormat",
    "kafkaMessageKey",
    "clickhouseUser",
    "clickhousePassword",
    "clickhouseDatabase",
    "clickhouseSessionsTable",
    "clickhouseMaxBatchDocs",
    "clickhouseMaxBatchBytes",
    "schemaVersion",
    // index layout (PLAN §4.11)
    "indexMode",
    "indexGroup",
];

/// Settings used by the core engine. Parsers read their own keys through `raw`.
#[derive(Clone, Debug)]
pub struct Config {
    pub raw: RawConfig,
    pub node_name: String,
    /// Cluster db prefix (`dbPrefix`, else `prefix`): files, stats, dstats, fields, sequence.
    pub prefix: String,
    /// Name of the sessions indices without the time suffix: `<prefix>sessions3-` (`indexMode=shared`)
    /// or `<prefix>g<NNN>_sessions3-` (`indexMode=grouped`, group from `indexGroup` / `--index-group`).
    pub sessions_index: String,
    pub rotate: Rotate,
    pub max_packets: u32,
    pub tcp_save_timeout: u32,
    pub max_streams: [u32; 6],
    /// `packetThreads`: number of session shards (one thread each when > 1).
    pub packet_threads: usize,
    /// `timeoutMode=auto` (default): `arkime` with one shard, `exact` with several.
    /// `timeoutMode=exact`: stream-wide clock (last packet second, broadcast to every shard on
    /// change), uncapped timeout sweeps, no maxStreams eviction -> output independent of the shard count.
    /// `timeoutMode=arkime`: per-shard last-packet clock, 10/50-per-packet sweep caps, maxStreams.
    /// `timeoutMode=arkime-strict`: Arkime's single packet thread reproduced with any shard count: the
    /// dispatcher owns global idle/closing/mid-save/timer queues and sends the sweep decisions to the
    /// shards (`src/engine/strict.rs`); maxStreams is not divided by `packetThreads`.
    pub timeout_exact: bool,
    /// `timeoutMode=arkime-strict` (only acts with more than one shard).
    pub timeout_strict: bool,
    /// `memoryBudget`: bytes, `NNN[kmg]` or `NN%` of the cgroup limit / host RAM (default 80%).
    pub memory_budget: String,
    /// `spillDir`: directory for per-shard spill files (default /var/tmp; must not be a tmpfs).
    pub spill_dir: String,
    /// `spillForce`: spill every session after every packet (test mode).
    pub spill_force: bool,
    pub frags_timeout: u32,
    pub max_frags: u32,
    pub snap_len: u32,
    pub tcp_timeout: u32,
    pub udp_timeout: u32,
    pub icmp_timeout: u32,
    pub sctp_timeout: u32,
    pub esp_timeout: u32,
    pub dhcp_timeout: u32,
    pub tcp_closing_timeout: u32,
    pub session_id_tracking: SessionIdTracking,
    pub collapse: HashMap<u32, u32>,
    pub track_esp: bool,
    pub esp_save_packets: bool,
    pub enable_packet_len: bool,
    pub gap_packet_pos: bool,
    pub auto_generate_id: u32,
    /// Arkime 7 sendIndexInDoc: `"index"` and `"_id"` inside the session document (ClickHouse
    /// sessions store, `kafkaMsgFormat=doc`). Set by `crate::sink::configure`.
    pub doc_index_in_doc: bool,
    /// Arkime 7 tokens emission: capture writes the `*Tokens` fields itself (ClickHouse).
    pub doc_tokens: bool,
    pub ether_save_pcap: Vec<u64>, // 1024 words, bit per ethertype
    pub ip_save_pcap: [u64; 4],
    pub corrupt_save_pcap: bool,
    pub read_truncated_packets: bool,
    pub disable_ip4_defrag: bool,
    /// `disableIp6Defrag` (Arkime 7 profile; Arkime 6 never reassembles IPv6)
    pub disable_ip6_defrag: bool,
    pub trim_ethernet_padding: bool,
    pub max_tcp_ooo: u32,
    pub max_sctp_ooo: u32,
    pub geo_country: Vec<String>,
    pub geo_asn: Vec<String>,
    pub rir_file: Option<String>,
    pub oui_file: Option<String>,
    pub disable_parsers: Vec<String>,
    pub extra_tags: Vec<String>,
    /// `--op FieldExpr=value` (config.extraOps), run on every new session
    pub extra_ops: Vec<String>,
    /// `arkimeVersion=7`: the Arkime 7 (dev7) compatibility profile, parsers produce the dev7 fields.
    pub arkime7: bool,
}

static ARKIME7: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The process runs the Arkime 7 profile (`arkimeVersion=7`, set by engine::init_globals).
pub fn arkime7() -> bool {
    ARKIME7.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_arkime7(on: bool) {
    ARKIME7.store(on, std::sync::atomic::Ordering::Relaxed);
}

fn normalize_prefix(mut p: String) -> String {
    if !p.is_empty() && !p.ends_with('_') {
        p.push('_');
    }
    p
}

/// Prefix of the cluster db (files, stats, dstats, fields, sequence; Arkime 7 config.c: `dbPrefix`,
/// else `prefix`, default `arkime_`), ending in `_` unless empty.
pub fn cluster_prefix(raw: &RawConfig) -> Result<String, String> {
    let (key, p) = match raw.str("dbPrefix", None) {
        Some(p) => ("dbPrefix", p),
        None => ("prefix", raw.str("prefix", Some("arkime_")).unwrap_or_default()),
    };
    if p.len() > 50 {
        return Err(format!("{key} can be at most 50 characters long"));
    }
    Ok(normalize_prefix(p))
}

/// Prefix of the sessions indices / ClickHouse sessions table (Arkime 7 config.c): `sessionsDbPrefix`,
/// else `prefix` when the sessions have their own `sessionsDbUrl`, else the cluster prefix (`dbPrefix`,
/// then `prefix`).
pub fn sessions_prefix(raw: &RawConfig) -> String {
    match raw.str("sessionsDbPrefix", None) {
        Some(p) => normalize_prefix(p),
        None if raw.str("sessionsDbUrl", None).is_some_and(|u| !u.trim().is_empty()) => {
            normalize_prefix(raw.str("prefix", Some("arkime_")).unwrap_or_default())
        }
        None => cluster_prefix(raw).unwrap_or_else(|_| normalize_prefix(raw.str("prefix", Some("arkime_")).unwrap_or_default())),
    }
}

/// The cluster db url (Arkime 7 db.c arkime_db_url): `dbUrl`, else `elasticsearch`, else localhost:9200.
pub fn db_url(raw: &RawConfig) -> String {
    raw.str("dbUrl", None)
        .filter(|u| !u.trim().is_empty())
        .or_else(|| raw.str("elasticsearch", None).filter(|u| !u.trim().is_empty()))
        .unwrap_or_else(|| "http://localhost:9200".into())
}

/// `elasticsearch://` / `opensearch://` (and the `s` variants) as http(s) urls (config.c arkime_config_es_url).
pub fn es_http_url(url: &str) -> String {
    url.split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| match u.split_once("://") {
            Some((s, rest)) if s.eq_ignore_ascii_case("elasticsearch") || s.eq_ignore_ascii_case("opensearch") => format!("http://{rest}"),
            Some((s, rest)) if s.eq_ignore_ascii_case("elasticsearchs") || s.eq_ignore_ascii_case("opensearchs") => format!("https://{rest}"),
            _ => u.to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// `indexMode`/`indexGroup` → sessions index name without suffix (PLAN §4.11). Grouped names keep the
/// viewer's `isSessionsIndex` match (`_sessions3-`) and end in the usual date suffix so
/// `queryExtraIndices=<prefix>g*_sessions3-*` time pruning works.
pub fn sessions_index_name(prefix: &str, mode: &str, group: Option<&str>) -> Result<String, String> {
    match mode {
        "shared" => Ok(format!("{prefix}sessions3-")),
        "grouped" => {
            let g = group.ok_or("indexMode=grouped requires indexGroup (or --index-group N)")?;
            let n: u32 = g.trim().parse().map_err(|_| format!("indexGroup must be 0..999, not '{g}'"))?;
            if n > 999 {
                return Err(format!("indexGroup must be 0..999, not {n}"));
            }
            Ok(format!("{prefix}g{n:03}_sessions3-"))
        }
        o => Err(format!("indexMode must be shared or grouped, not '{o}'")),
    }
}

fn ipprotocol_lookup(s: &str) -> Option<i64> {
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    let n = match s.to_ascii_lowercase().as_str() {
        "icmp" => 1,
        "igmp" => 2,
        "ipip" | "ipv4" => 4,
        "tcp" => 6,
        "udp" => 17,
        "ipv6" => 41,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "icmpv6" | "ipv6-icmp" => 58,
        "ospf" => 89,
        "pim" => 103,
        "sctp" => 132,
        _ => return None,
    };
    Some(n)
}

fn ethertype_lookup(s: &str) -> Option<i64> {
    if let Some(h) = s.strip_prefix("0x") {
        return i64::from_str_radix(h, 16).ok();
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(n);
    }
    let n = match s.to_ascii_lowercase().as_str() {
        "ip" | "ipv4" => 0x0800,
        "arp" => 0x0806,
        "ipv6" => 0x86dd,
        "vlan" => 0x8100,
        "mpls" => 0x8847,
        "pppoe" => 0x8864,
        "lldp" => 0x88cc,
        _ => return None,
    };
    Some(n)
}

impl Config {
    pub fn from_text(text: &str, node: &str) -> Result<Config, String> {
        let kf = KeyFile::parse(text);
        let mut raw = RawConfig { kf, node: node.to_string(), node_class: None };
        raw.node_class = raw.str("nodeClass", None);

        for (sec, kv) in &raw.kf.sections {
            if sec != "default" && sec != node {
                continue;
            }
            for (k, _) in kv {
                if !KNOWN_KEYS.contains(&k.as_str()) {
                    println!("WARNING - ark-ingest ignores unknown config key '{k}' in [{sec}]");
                }
            }
        }

        let rotate = match raw.str("rotateIndex", Some("daily")).unwrap_or_default().as_str() {
            "hourly" => Rotate::Hourly(1),
            "hourly2" => Rotate::Hourly(2),
            "hourly3" => Rotate::Hourly(3),
            "hourly4" => Rotate::Hourly(4),
            "hourly6" => Rotate::Hourly(6),
            "hourly8" => Rotate::Hourly(8),
            "hourly12" => Rotate::Hourly(12),
            "daily" => Rotate::Daily,
            "weekly" => Rotate::Weekly,
            "monthly" => Rotate::Monthly,
            o => return Err(format!("Unknown rotateIndex '{o}'")),
        };

        let prefix = cluster_prefix(&raw)?;
        if let Some(p) = raw.str("sessionsDbPrefix", None)
            && p.len() > 50
        {
            return Err("sessionsDbPrefix can be at most 50 characters long".into());
        }

        let sessions_index = sessions_index_name(
            &sessions_prefix(&raw),
            &raw.str("indexMode", Some("shared")).unwrap_or_default(),
            raw.str("indexGroup", None).as_deref(),
        )?;

        let packet_threads = raw.int("packetThreads", 1, 1, 64).max(1);
        let timeout_mode = raw.str("timeoutMode", Some("auto")).unwrap_or_default();
        let timeout_strict = timeout_mode == "arkime-strict";
        let max_streams_cfg = raw.int("maxStreams", 1_500_000, 1, 16_777_215);
        // arkime-strict: one global set of queues (like upstream with packetThreads=1)
        let per = max_streams_cfg / if timeout_strict { 1 } else { packet_threads };
        let max_streams = [
            64u32.max((per as f64 * 1.25) as u32),
            64u32.max(per / 20),
            64u32.max(per / 200),
            64u32.max(per / 20),
            64u32.max(per / 200),
            64u32.max(per / 20),
        ];

        let session_id_tracking = match raw.str("sessionIdTracking", Some("none")).unwrap_or_default().as_str() {
            "none" => SessionIdTracking::None,
            "vlan" => SessionIdTracking::Vlan,
            "vni" => SessionIdTracking::Vni,
            o => return Err(format!("sessionIdTracking must be none, vlan or vni not '{o}'")),
        };

        let mut collapse = HashMap::new();
        for k in raw.section_keys("vlan-vni-collapse") {
            let key: u32 = k.trim().parse::<i64>().unwrap_or(0) as u32 + 1;
            if let Some(v) = raw.section_str("vlan-vni-collapse", &k) {
                for x in v.split(',') {
                    collapse.insert(x.trim().parse::<i64>().unwrap_or(0) as u32, key);
                }
            }
        }

        let auto_generate_id = match raw.str("autoGenerateId", Some("false")).unwrap_or_default().as_str() {
            "consistent" => 2,
            "sequential" => 3,
            "true" | "1" => 1,
            _ => 0,
        };

        let mut ether_save_pcap = vec![0u64; 1024];
        let mut ip_save_pcap = [0u64; 4];
        let mut corrupt_save_pcap = false;
        if let Some(list) = raw.str_list("saveUnknownPackets", None) {
            for s in list {
                let s = s.as_str();
                if s == "all" {
                    ether_save_pcap.iter_mut().for_each(|w| *w = u64::MAX);
                    ip_save_pcap = [u64::MAX; 4];
                } else if s == "ip:all" {
                    ip_save_pcap = [u64::MAX; 4];
                } else if s == "ether:all" {
                    ether_save_pcap.iter_mut().for_each(|w| *w = u64::MAX);
                } else if let Some(v) = s.strip_prefix("ip:") {
                    let n = ipprotocol_lookup(v).filter(|n| (0..=255).contains(n)).ok_or(format!("Bad saveUnknownPackets ip value: {s}"))?;
                    ip_save_pcap[(n / 64) as usize] |= 1 << (n % 64);
                } else if let Some(v) = s.strip_prefix("-ip:") {
                    let n = ipprotocol_lookup(v).filter(|n| (0..=255).contains(n)).ok_or(format!("Bad saveUnknownPackets -ip value: {s}"))?;
                    ip_save_pcap[(n / 64) as usize] &= !(1 << (n % 64));
                } else if let Some(v) = s.strip_prefix("ether:") {
                    let n = ethertype_lookup(v).filter(|n| (0..=0xffff).contains(n)).ok_or(format!("Bad saveUnknownPackets ether value: {s}"))?;
                    ether_save_pcap[(n / 64) as usize] |= 1 << (n % 64);
                } else if let Some(v) = s.strip_prefix("-ether:") {
                    let n = ethertype_lookup(v).filter(|n| (0..=0xffff).contains(n)).ok_or(format!("Bad saveUnknownPackets -ether value: {s}"))?;
                    ether_save_pcap[(n / 64) as usize] &= !(1 << (n % 64));
                } else if s == "corrupt" {
                    corrupt_save_pcap = true;
                } else if s == "-corrupt" {
                    corrupt_save_pcap = false;
                } else {
                    return Err(format!("Not sure what saveUnknownPackets {s} is"));
                }
            }
        }

        let cfg = Config {
            node_name: node.to_string(),
            prefix,
            sessions_index,
            rotate,
            max_packets: raw.int("maxPackets", 10000, 1, 0xffff),
            tcp_save_timeout: raw.int("tcpSaveTimeout", 60 * 8, 10, 60 * 120),
            max_streams,
            packet_threads: packet_threads as usize,
            timeout_exact: match timeout_mode.as_str() {
                "arkime" | "parity" | "arkime-strict" => false,
                "exact" => true,
                "auto" => packet_threads > 1,
                o => return Err(format!("timeoutMode must be exact, arkime or arkime-strict, not '{o}'")),
            },
            timeout_strict,
            memory_budget: raw.str("memoryBudget", Some("80%")).unwrap_or_default(),
            // /tmp is often a tmpfs (RAM): default to /var/tmp, which is disk-backed on common systems
            spill_dir: raw.str("spillDir", None).unwrap_or_else(|| {
                if std::path::Path::new("/var/tmp").is_dir() { "/var/tmp".to_string() } else { std::env::temp_dir().to_string_lossy().into_owned() }
            }),
            spill_force: raw.boolean("spillForce", false),
            frags_timeout: raw.int("fragsTimeout", 60 * 8, 60, 0xffff),
            max_frags: raw.int("maxFrags", 10000, 100, 0xffffff),
            snap_len: raw.int("snapLen", 16384, 1, 0xffff),
            tcp_timeout: raw.int("tcpTimeout", 60 * 8, 10, 0xffff),
            udp_timeout: raw.int("udpTimeout", 60, 10, 0xffff),
            icmp_timeout: raw.int("icmpTimeout", 10, 1, 0xffff),
            sctp_timeout: raw.int("sctpTimeout", 60, 10, 0xffff),
            esp_timeout: raw.int("espTimeout", 600, 10, 0xffff),
            dhcp_timeout: raw.int("dhcpTimeout", 60, 10, 0xffff),
            tcp_closing_timeout: raw.int("tcpClosingTimeout", 5, 1, 255),
            session_id_tracking,
            collapse,
            track_esp: raw.boolean("trackESP", false),
            esp_save_packets: raw.boolean("espSavePackets", false),
            enable_packet_len: raw.boolean("enablePacketLen", false),
            gap_packet_pos: raw.boolean("gapPacketPos", true),
            auto_generate_id,
            doc_index_in_doc: crate::sink::doc_layout(&raw).0,
            doc_tokens: crate::sink::doc_layout(&raw).1,
            ether_save_pcap,
            ip_save_pcap,
            corrupt_save_pcap,
            read_truncated_packets: raw.boolean("readTruncatedPackets", false),
            disable_ip4_defrag: raw.boolean("disableIp4Defrag", false),
            disable_ip6_defrag: raw.boolean("disableIp6Defrag", false),
            trim_ethernet_padding: raw.boolean("trimEthernetPadding", false),
            max_tcp_ooo: raw.int("maxTcpOutOfOrderPackets", 256, 64, 10000),
            max_sctp_ooo: raw.int("maxSctpOutOfOrderPackets", 256, 64, 10000),
            geo_country: raw.str_list("geoLite2Country", None).unwrap_or_default(),
            geo_asn: raw.str_list("geoLite2ASN", None).unwrap_or_default(),
            rir_file: raw.str("rirFile", None),
            oui_file: raw.str("ouiFile", None),
            // dev7 loads every parser (arp.so too) by default
            disable_parsers: raw
                .str_list("disableParsers", Some(if raw.str("arkimeVersion", None).is_some_and(|v| v.trim() == "7") { "" } else { "arp.so" }))
                .unwrap_or_default(),
            extra_tags: Vec::new(),
            extra_ops: Vec::new(),
            arkime7: match raw.str("arkimeVersion", Some("6")).unwrap_or_default().trim() {
                "6" => false,
                "7" => true,
                o => return Err(format!("arkimeVersion must be 6 or 7, not '{o}'")),
            },
            raw,
        };
        Ok(cfg)
    }

    /// True when the given parser (by Arkime .so name, e.g. "arp") is enabled.
    pub fn parser_enabled(&self, name: &str) -> bool {
        let so = format!("{name}.so");
        !self.disable_parsers.contains(&so)
    }

    pub fn ether_save(&self, t: u16) -> bool {
        self.ether_save_pcap[(t / 64) as usize] & (1 << (t % 64)) != 0
    }

    pub fn ip_save(&self, t: u16) -> bool {
        t < 256 && self.ip_save_pcap[(t / 64) as usize] & (1 << (t % 64)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_modes() {
        let c = Config::from_text("[default]\nprefix=pp\n", "n").unwrap();
        assert_eq!(c.sessions_index, "pp_sessions3-");
        let c = Config::from_text("[default]\nindexMode=grouped\nindexGroup=7\n", "n").unwrap();
        assert_eq!(c.sessions_index, "arkime_g007_sessions3-");
        assert!(Config::from_text("[default]\nindexMode=grouped\n", "n").is_err());
        assert!(Config::from_text("[default]\nindexMode=grouped\nindexGroup=1000\n", "n").is_err());
        assert!(Config::from_text("[default]\nindexMode=rollover\n", "n").is_err());
    }
}

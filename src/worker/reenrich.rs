//! `ark-ingest reenrich`: the WISE backfill job (PLAN §4.7 WISE row, §8.2 `wise_retry`).
//!
//! Documents saved with tag `wise-failed` (WISE unreachable for `wiseMaxHold`) are recorded by the
//! worker in the coordinator's `wise_retry` table with their lookup values (`Wise::doc_lookups`). This
//! command creates (or continues) a `reenrich` job, claims batches of rows, repeats the WISE lookups
//! and applies the results to the stored documents (re-index of the merged `_source` with optimistic
//! concurrency on `_seq_no`/`_primary_term`): the result field ops are run on an empty session exactly like the live
//! path (`[custom-fields-remap]` match positions included), serialised with the normal document
//! writer, and merged into the stored `_source` (arrays as sets, `*Cnt` recomputed, parallel
//! GEO/ASN/RIR arrays of IP fields kept aligned); `wise-failed` is removed from `tags`. Fields WISE
//! defines in its replies are registered in `<prefix>fields`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::coord::Coordinator;
use crate::config::Config;
use crate::db::{DocCtx, IdMode};
use crate::esout::{EsClient, EsOptions};
use crate::field::{self, FieldType};
use crate::fieldops::FieldOps;
use crate::packet::MProto;
use crate::session::{SESSIONID_LEN, Session, SessionId};

fn usage() -> ! {
    eprintln!(
        "usage: ark-ingest reenrich -c <config.ini> --coordinator <url> [--job ID] [--interface ID]\n\
         \x20   [--max-attempts N] [--batch N] [--sweep] [--worker-id ID] [-o key=value ...]\n\
         \n  Retries the WISE lookups of documents tagged wise-failed (coordinator wise_retry table)\n\
         \x20 and applies the results with ES _update. --sweep first records wise-failed documents\n\
         \x20 found in ES that are not in the table yet (e.g. written before a crash).\n\
         \x20 --print-lookups <doc.json>: print the lookups recorded for a session document and exit."
    );
    std::process::exit(2);
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

pub fn main(args: &[String]) -> i32 {
    let mut cfg_path = env("ARK_CONFIG");
    let mut coord_url = env("ARK_COORDINATOR_URL");
    let mut worker_id = env("ARK_WORKER_ID").or_else(|| env("HOSTNAME")).unwrap_or_else(|| format!("reenrich-{}", std::process::id()));
    let mut job: Option<i64> = None;
    let mut iface: Option<String> = None;
    let mut max_attempts: i64 = 10;
    let mut batch: i64 = 200;
    let mut sweep = false;
    let mut show: Option<String> = None;
    let mut overrides: Vec<String> = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match a {
            "-c" | "--config" => cfg_path = Some(val()),
            "--coordinator" => coord_url = Some(val()),
            "--job" => job = Some(val().parse().unwrap_or_else(|_| usage())),
            "--interface" => iface = Some(val()),
            "--max-attempts" => max_attempts = val().parse().unwrap_or_else(|_| usage()),
            "--batch" => batch = val().parse().unwrap_or_else(|_| usage()),
            "--sweep" => sweep = true,
            "--print-lookups" => show = Some(val()),
            "--worker-id" => worker_id = val(),
            "-o" | "--option" => overrides.push(val()),
            _ => usage(),
        }
        i += 1;
    }
    if let (Some(doc), Some(c)) = (&show, &cfg_path) {
        return print_lookups(c, doc);
    }
    let (Some(cfg_path), Some(coord_url)) = (cfg_path, coord_url) else { usage() };
    match run(&cfg_path, &coord_url, &worker_id, job, iface, max_attempts, batch.clamp(1, 5000), sweep, &overrides) {
        Ok(v) => {
            println!("{v}");
            if v["failed"].as_i64().unwrap_or(0) > 0 || v["pending"].as_i64().unwrap_or(0) > 0 { 3 } else { 0 }
        }
        Err(e) => {
            eprintln!("ERROR - reenrich: {e}");
            1
        }
    }
}

fn print_lookups(cfg_path: &str, doc: &str) -> i32 {
    let r = (|| -> Result<Value, String> {
        let cfg = Config::from_text(&std::fs::read_to_string(cfg_path).map_err(|e| e.to_string())?, "ark-reenrich")?;
        crate::engine::init_globals(&cfg)?;
        let w = crate::wise::client().ok_or("WISE is not enabled in this config")?;
        let d: Value = serde_json::from_str(&std::fs::read_to_string(doc).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        Ok(Value::Array(w.doc_lookups(&d)))
    })();
    match r {
        Ok(v) => {
            println!("{v}");
            0
        }
        Err(e) => {
            eprintln!("ERROR - {e}");
            1
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    cfg_path: &str,
    coord_url: &str,
    worker_id: &str,
    job: Option<i64>,
    iface: Option<String>,
    max_attempts: i64,
    batch: i64,
    sweep: bool,
    overrides: &[String],
) -> Result<Value, String> {
    let mut text = std::fs::read_to_string(cfg_path).map_err(|e| format!("{cfg_path}: {e}"))?;
    if !overrides.is_empty() {
        text.push_str("\n[default]\n");
        for o in overrides {
            text.push_str(o);
            text.push('\n');
        }
    }
    let cfg = Config::from_text(&text, "ark-reenrich")?;
    crate::engine::init_globals(&cfg)?;
    let wise = crate::wise::client().ok_or("WISE is not enabled in this config (plugins=wise.so)")?.clone();
    let es = Arc::new(EsClient::new(&cfg, EsOptions::from_config(&cfg))?);
    if es.docs.is_some() {
        return Err("re-enrich updates Elasticsearch session documents: sessionsDbUrl must be Elasticsearch".into());
    }
    es.check_db()?;
    let existing = es.load_fields()?;
    es.register_fields(&existing)?;
    {
        let es2 = es.clone();
        field::on_new_field(Box::new(move |i| es2.register_runtime_field(i)));
    }
    let coord = Coordinator::new(coord_url, worker_id);
    let long = Duration::from_secs(120);
    let ce = |e: super::coord::CoordError| e.to_string();

    if sweep {
        let n = sweep_es(&es, &coord, &wise, iface.as_deref())?;
        eprintln!("INFO - sweep: {n} wise-failed documents recorded");
    }
    let job = match job {
        Some(j) => j,
        None => {
            let v = coord.post_json("/v1/reenrich", &json!({"interface": iface, "max_attempts": max_attempts}), long).map_err(ce)?;
            v["id"].as_i64().ok_or_else(|| format!("no job id in {v}"))?
        }
    };
    eprintln!("INFO - reenrich job {job}");
    let mut totals = json!({"job": job, "done": 0, "skipped": 0, "retry": 0, "failed": 0, "fields_added": 0});
    loop {
        let v = coord.post_json(&format!("/v1/reenrich/{job}/claim"), &json!({"worker_id": worker_id, "limit": batch}), long).map_err(ce)?;
        let rows = v["rows"].as_array().cloned().unwrap_or_default();
        if rows.is_empty() {
            break;
        }
        let results = process_batch(&cfg, &es, &wise, &rows);
        for r in &results {
            let k = r["outcome"].as_str().unwrap_or("retry");
            totals[k] = json!(totals[k].as_i64().unwrap_or(0) + 1);
            totals["fields_added"] = json!(totals["fields_added"].as_i64().unwrap_or(0) + r["fields_added"].as_i64().unwrap_or(0));
        }
        coord.post_json(&format!("/v1/reenrich/{job}/results"), &json!({"worker_id": worker_id, "results": results}), long).map_err(ce)?;
        // WISE down: stop this run, the rows stay pending for the next one
        if results.iter().all(|r| r["outcome"] == "retry") {
            eprintln!("WARNING - every lookup of the batch failed: {}", results.first().map(|r| r["error"].to_string()).unwrap_or_default());
            break;
        }
    }
    let fin = coord.post_json(&format!("/v1/reenrich/{job}/finish"), &json!({"worker_id": worker_id}), long).map_err(ce)?;
    totals["pending"] = fin["progress"]["pending"].clone();
    totals["job_state"] = fin["state"].clone();
    Ok(totals)
}

/// Record wise-failed documents of `<prefix>sessions3-*` / `<prefix>g*_sessions3-*` (optionally one
/// interface's node) that are not in the table yet. Rows already present are untouched by the upsert
/// unless their document changed.
fn sweep_es(es: &EsClient, coord: &Coordinator, wise: &crate::wise::Wise, iface: Option<&str>) -> Result<usize, String> {
    let p = &es.opt.prefix;
    let ifs = coord.get_json("/v1/interfaces").map_err(|e| e.to_string())?;
    let node_to_if: HashMap<String, String> = ifs["interfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| Some((i["node"].as_str()?.to_string(), i["id"].as_str()?.to_string())))
        .collect();
    let mut filter = vec![json!({"term": {"tags": "wise-failed"}})];
    if let Some(i) = iface {
        let node = node_to_if.iter().find(|(_, v)| v.as_str() == i).map(|(k, _)| k.clone()).ok_or_else(|| format!("unknown interface {i}"))?;
        filter.push(json!({"term": {"node": node}}));
    }
    let idx = format!("{p}sessions3-*,{p}g*_sessions3-*");
    let mut q = json!({"size": 1000, "query": {"bool": {"filter": filter}}, "sort": [{"_shard_doc": "asc"}]});
    let pit = es.sink.request_json("POST", &format!("/{idx}/_pit?keep_alive=2m&ignore_unavailable=true"), None).map_err(|e| e.to_string())?;
    let Some(pit_id) = pit.body["id"].as_str().map(String::from) else { return Err(format!("open pit: {}", pit.body)) };
    q["pit"] = json!({"id": pit_id, "keep_alive": "2m"});
    let mut n = 0;
    loop {
        let r = es.sink.request_json("POST", "/_search", Some(&q)).map_err(|e| e.to_string())?;
        let hits = r.body["hits"]["hits"].as_array().cloned().unwrap_or_default();
        if hits.is_empty() {
            break;
        }
        let mut by_if: HashMap<String, Vec<Value>> = HashMap::new();
        for h in &hits {
            let src = &h["_source"];
            let node = src["node"].as_str().unwrap_or_default();
            let Some(ifid) = node_to_if.get(node) else { continue };
            by_if.entry(ifid.clone()).or_default().push(json!({"index": h["_index"], "id": h["_id"], "values": wise.doc_lookups(src)}));
        }
        for (ifid, items) in by_if {
            n += items.len();
            coord
                .post_json("/v1/wise_retry", &json!({"interface": ifid, "items": items, "keep_done": true}), Duration::from_secs(120))
                .map_err(|e| e.to_string())?;
        }
        q["search_after"] = hits.last().unwrap()["sort"].clone();
    }
    let _ = es.sink.request_json("DELETE", "/_pit", Some(&json!({"id": pit_id})));
    Ok(n)
}

fn result(id: &Value, outcome: &str, error: Option<String>, added: usize) -> Value {
    json!({"id": id, "outcome": outcome, "error": error, "fields_added": added})
}

/// One claimed batch: `_mget` the documents, one WISE request for every distinct lookup, `_update` each.
fn process_batch(cfg: &Config, es: &EsClient, wise: &crate::wise::Wise, rows: &[Value]) -> Vec<Value> {
    let docs_req: Vec<Value> = rows.iter().map(|r| json!({"_index": r["doc_index"], "_id": r["doc_id"]})).collect();
    let mget = match es.sink.request_json("POST", "/_mget", Some(&json!({"docs": docs_req}))) {
        Ok(r) if r.status == 200 => r.body,
        Ok(r) => return rows.iter().map(|x| result(&x["id"], "retry", Some(format!("_mget HTTP {}", r.status)), 0)).collect(),
        Err(e) => return rows.iter().map(|x| result(&x["id"], "retry", Some(format!("_mget: {e}")), 0)).collect(),
    };
    let got = mget["docs"].as_array().cloned().unwrap_or_default();
    // distinct lookups of the documents that still need them
    let mut keys: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut key_pos: HashMap<(usize, Vec<u8>), usize> = HashMap::new();
    let mut per_row: Vec<Option<Vec<(usize, Option<String>)>>> = Vec::with_capacity(rows.len());
    let mut out: Vec<Option<Value>> = vec![None; rows.len()];
    for (i, row) in rows.iter().enumerate() {
        let d = got.get(i).cloned().unwrap_or(Value::Null);
        if d["found"] != true {
            // not written yet (worker still replaying) or deleted: try again later
            out[i] = Some(result(&row["id"], "retry", Some("document not found".into()), 0));
            per_row.push(None);
            continue;
        }
        if !d["_source"]["tags"].as_array().is_some_and(|t| t.iter().any(|x| x == "wise-failed")) {
            out[i] = Some(result(&row["id"], "skipped", None, 0));
            per_row.push(None);
            continue;
        }
        let mut items = vec![];
        for l in row["vals"].as_array().into_iter().flatten() {
            let (Some(t), Some(v)) = (l["t"].as_str().and_then(|t| wise.type_index(t)), l["v"].as_str()) else { continue };
            let k = (t, v.as_bytes().to_vec());
            let pos = *key_pos.entry(k.clone()).or_insert_with(|| {
                keys.push(k);
                keys.len() - 1
            });
            items.push((pos, l["m"].as_str().map(String::from)));
        }
        per_row.push(Some(items));
    }
    let ops: Vec<Arc<FieldOps>> = if keys.is_empty() {
        vec![]
    } else {
        match wise.lookup_now(&keys) {
            Ok(o) => o,
            Err(e) => {
                return rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| out[i].clone().unwrap_or_else(|| result(&r["id"], "retry", Some(format!("WISE: {e}")), 0)))
                    .collect();
            }
        }
    };
    for (i, row) in rows.iter().enumerate() {
        if out[i].is_some() {
            continue;
        }
        let items = per_row[i].take().unwrap_or_default();
        out[i] = Some(match apply_one(cfg, es, row, &got[i], &items, &ops) {
            Ok(n) => result(&row["id"], "done", None, n),
            Err(e) => result(&row["id"], "retry", Some(e), 0),
        });
    }
    out.into_iter().map(|x| x.unwrap()).collect()
}

/// Run the ops on an empty session and serialise it with the normal document writer.
fn enrichment_doc(cfg: &Config, items: &[(usize, Option<String>)], ops: &[Arc<FieldOps>]) -> (Value, Vec<usize>) {
    let mut s = Session::new(SessionId([0; SESSIONID_LEN]), MProto::None, 0, 0);
    for (pos, m) in items {
        let mpos = m.as_deref().and_then(crate::fieldops::resolve);
        ops[*pos].run_match(&mut s, mpos);
    }
    let fields: Vec<usize> = s.fields.iter().map(|f| f.pos()).collect();
    let mut ctx = DocCtx::new(IdMode::Deterministic, "reenrich", false);
    let doc = crate::db::save_session(cfg, &mut ctx, &mut s, true).and_then(|d| serde_json::from_slice(&d.body).ok()).unwrap_or(Value::Null);
    (doc, fields)
}

fn obj<'a>(v: &'a Value, g: Option<&str>) -> Option<&'a Map<String, Value>> {
    match g {
        Some(g) => v.get(g)?.as_object(),
        None => v.as_object(),
    }
}

fn as_list(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Null) | None => vec![],
        Some(x) => vec![x.clone()],
    }
}

/// Merge the enrichment of the session's fields into `src`; returns the changed top-level keys.
fn merge(src: &Value, add: &Value, fields: &[usize]) -> (Map<String, Value>, usize) {
    let reg = field::registry();
    let mut partial: Map<String, Value> = Map::new();
    let mut changed = 0;
    for &pos in fields {
        let info = &reg.infos[pos];
        let g = info.db_group.as_deref();
        let k = info.db_field.as_str();
        let Some(a) = obj(add, g) else { continue };
        let Some(newv) = a.get(k) else { continue };
        // current values: partial (earlier field of the same group) wins over the stored source
        let cur_obj: Map<String, Value> = match g {
            Some(g) => partial.get(g).and_then(|v| v.as_object()).cloned().or_else(|| obj(src, Some(g)).cloned()).unwrap_or_default(),
            None => src.as_object().cloned().unwrap_or_default(),
        };
        let mut upd: Map<String, Value> = Map::new();
        let get = |key: &str, upd: &Map<String, Value>| {
            upd.get(key).cloned().or_else(|| if g.is_none() { partial.get(key).cloned() } else { None }).or_else(|| cur_obj.get(key).cloned())
        };
        let base = &k[..k.len().saturating_sub(2)];
        match info.ftype {
            FieldType::IpGHash => {
                let sibs: Vec<String> = ["GEO", "ASN", "RIR"].iter().map(|x| format!("{base}{x}")).collect();
                let mut ips = as_list(get(k, &upd).as_ref());
                let mut sv: Vec<Vec<Value>> = sibs.iter().map(|s| as_list(get(s, &upd).as_ref())).collect();
                let addsv: Vec<Vec<Value>> = sibs.iter().map(|s| as_list(a.get(s))).collect();
                let mut n = 0;
                for (j, ip) in as_list(Some(newv)).into_iter().enumerate() {
                    if ips.contains(&ip) {
                        continue;
                    }
                    ips.push(ip);
                    for (si, list) in sv.iter_mut().enumerate() {
                        if let Some(x) = addsv[si].get(j) {
                            list.push(x.clone());
                        }
                    }
                    n += 1;
                }
                if n > 0 {
                    upd.insert(k.into(), Value::Array(ips.clone()));
                    for (si, s) in sibs.iter().enumerate() {
                        if !sv[si].is_empty() {
                            upd.insert(s.clone(), Value::Array(sv[si].clone()));
                        }
                    }
                    if a.contains_key(&format!("{k}Cnt")) {
                        upd.insert(format!("{k}Cnt"), json!(ips.len()));
                    }
                }
            }
            FieldType::Ip | FieldType::Str => {
                // single value: set when absent (a second value is ignored, like the live path)
                if get(k, &upd).is_none() {
                    upd.insert(k.into(), newv.clone());
                    for x in ["GEO", "ASN", "RIR"] {
                        let s = format!("{base}{x}");
                        if info.ftype == FieldType::Ip
                            && let Some(v) = a.get(&s)
                        {
                            upd.insert(s, v.clone());
                        }
                    }
                }
            }
            FieldType::Int | FieldType::Float => {
                if get(k, &upd).as_ref() != Some(newv) {
                    upd.insert(k.into(), newv.clone());
                }
            }
            FieldType::Object => {}
            _ => {
                let mut list = as_list(get(k, &upd).as_ref());
                let before = list.len();
                for v in as_list(Some(newv)) {
                    if !list.contains(&v) {
                        list.push(v);
                    }
                }
                if list.len() != before || get(k, &upd).is_none() {
                    for c in [format!("{k}Cnt"), format!("{k}-cnt")] {
                        if a.contains_key(&c) {
                            upd.insert(c, json!(list.len()));
                        }
                    }
                    upd.insert(k.into(), Value::Array(list));
                }
            }
        }
        if upd.is_empty() {
            continue;
        }
        changed += 1;
        match g {
            Some(g) => {
                let e = partial.entry(g.to_string()).or_insert_with(|| json!({}));
                for (kk, vv) in upd {
                    e[kk] = vv;
                }
            }
            None => partial.extend(upd),
        }
    }
    (partial, changed)
}

fn apply_one(
    cfg: &Config,
    es: &EsClient,
    row: &Value,
    got: &Value,
    items: &[(usize, Option<String>)],
    ops: &[Arc<FieldOps>],
) -> Result<usize, String> {
    let (add, fields) = enrichment_doc(cfg, items, ops);
    let mut cur = got.clone();
    for _attempt in 0..5 {
        let src = &cur["_source"];
        let (partial, n) = merge(src, &add, &fields);
        // full replacement (a partial `_update` cannot remove `tags` when wise-failed was the only one)
        let mut doc = src.as_object().cloned().unwrap_or_default();
        for (k, v) in partial {
            match (doc.get_mut(&k), v) {
                (Some(Value::Object(cur)), Value::Object(add)) => cur.extend(add),
                (_, v) => {
                    doc.insert(k, v);
                }
            }
        }
        let tags: Vec<Value> = as_list(doc.get("tags")).into_iter().filter(|t| t != "wise-failed").collect();
        if tags.is_empty() {
            doc.remove("tags");
            doc.remove("tagsCnt");
        } else {
            doc.insert("tagsCnt".into(), json!(tags.len()));
            doc.insert("tags".into(), Value::Array(tags));
        }
        let path = format!(
            "/{}/_doc/{}?if_seq_no={}&if_primary_term={}",
            row["doc_index"].as_str().unwrap_or_default(),
            enc(row["doc_id"].as_str().unwrap_or_default()),
            cur["_seq_no"],
            cur["_primary_term"]
        );
        let r = es.sink.request_json("PUT", &path, Some(&Value::Object(doc))).map_err(|e| e.to_string())?;
        match r.status {
            200 | 201 => return Ok(n),
            409 => {
                let g = es
                    .sink
                    .request_json(
                        "GET",
                        &format!("/{}/_doc/{}", row["doc_index"].as_str().unwrap_or_default(), enc(row["doc_id"].as_str().unwrap_or_default())),
                        None,
                    )
                    .map_err(|e| e.to_string())?;
                if g.status != 200 {
                    return Err(format!("re-read after conflict: HTTP {}", g.status));
                }
                cur = g.body;
            }
            s => return Err(format!("re-index HTTP {s}: {}", r.body)),
        }
    }
    Err("too many update conflicts".into())
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

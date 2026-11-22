//! Parsing of `_bulk` responses and per-item outcome classification.

use crate::Action;
use serde::Deserialize;
use std::collections::HashMap;

/// Query string appended to every `_bulk` request to keep responses small.
pub const BULK_FILTER_PATH: &str = "filter_path=errors,items.*.status,items.*.error";

#[derive(Debug, Deserialize)]
struct BulkResponse {
    #[serde(default)]
    errors: bool,
    #[serde(default)]
    items: Vec<HashMap<String, BulkItem>>,
}

#[derive(Debug, Deserialize)]
struct BulkItem {
    #[serde(default)]
    status: u16,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

/// Per-item outcome as reported by ES.
#[derive(Debug, Clone, PartialEq)]
pub struct ItemResult {
    pub status: u16,
    pub error: Option<serde_json::Value>,
}

/// Parsed bulk response; `items` is in request order.
#[derive(Debug)]
pub struct ParsedBulk {
    pub errors: bool,
    pub items: Vec<ItemResult>,
}

pub fn parse_bulk_response(body: &[u8]) -> Result<ParsedBulk, String> {
    let r: BulkResponse = serde_json::from_slice(body).map_err(|e| format!("bad bulk response json: {e}"))?;
    let items = r
        .items
        .into_iter()
        .map(|m| {
            // Each item is a single-key object: {"create": {...}}.
            match m.into_iter().next() {
                Some((_, it)) => ItemResult { status: it.status, error: it.error },
                None => ItemResult { status: 0, error: None },
            }
        })
        .collect();
    Ok(ParsedBulk { errors: r.errors, items })
}

/// What to do with one item after a bulk reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    /// 409 on `create`: the document already exists. Counted as success.
    Dup,
    /// Transient: resend this item after a backoff.
    Retry,
    /// Permanent: write to the dead-letter file.
    Dead,
}

pub fn classify_item(action: Action, status: u16) -> Outcome {
    match status {
        200..=299 => Outcome::Ok,
        409 => match action {
            Action::Create => Outcome::Dup,
            // version conflict on update: transient, try again
            Action::Update => Outcome::Retry,
            Action::Index => Outcome::Dead,
        },
        429 => Outcome::Retry,
        500..=599 => Outcome::Retry,
        // status missing from the response: never assume success
        0 => Outcome::Retry,
        _ => Outcome::Dead,
    }
}

/// `classify_item` with the item's error: an index/cluster block is transient whatever its status. ES 8 answers
/// the disk flood-stage block (`index.blocks.read_only_allow_delete`) with 429, but ES 7 and OpenSearch answer it,
/// like `index.blocks.write` / `read_only` and `cluster.blocks.read_only`, with 403 FORBIDDEN: the documents are
/// fine and land once the block is lifted, so they are retried, never dead-lettered.
pub fn classify_item_error(action: Action, status: u16, error: Option<&serde_json::Value>) -> Outcome {
    if status == 403 && error.and_then(|e| e.get("type")).and_then(|t| t.as_str()) == Some("cluster_block_exception") {
        return Outcome::Retry;
    }
    classify_item(action, status)
}

/// What to do with a whole `_bulk` request given its HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WholeOutcome {
    /// Parse the body and look at items.
    Items,
    /// Retry the entire request after a backoff.
    Retry,
    /// Split the request in half (413 too large, 400 unparseable bulk body)
    /// so that a single bad op can be isolated and dead-lettered.
    Split,
}

pub fn classify_whole(status: u16) -> WholeOutcome {
    match status {
        200..=299 => WholeOutcome::Items,
        400 | 413 => WholeOutcome::Split,
        // 401/403/404/408/429/5xx etc.: auth or cluster not ready / overloaded;
        // nothing about the data is known to be wrong, so keep trying.
        _ => WholeOutcome::Retry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mixed() {
        let body = br#"{"errors":true,"items":[{"create":{"status":201}},{"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}},{"create":{"status":429,"error":{"type":"es_rejected_execution_exception"}}},{"create":{"status":400,"error":{"type":"mapper_parsing_exception"}}}]}"#;
        let p = parse_bulk_response(body).unwrap();
        assert!(p.errors);
        let st: Vec<u16> = p.items.iter().map(|i| i.status).collect();
        assert_eq!(st, vec![201, 409, 429, 400]);
        let oc: Vec<Outcome> = p.items.iter().map(|i| classify_item(Action::Create, i.status)).collect();
        assert_eq!(oc, vec![Outcome::Ok, Outcome::Dup, Outcome::Retry, Outcome::Dead]);
        assert!(p.items[3].error.is_some());
    }

    #[test]
    fn parse_no_errors() {
        let p = parse_bulk_response(br#"{"errors":false,"items":[{"index":{"status":200}}]}"#).unwrap();
        assert!(!p.errors);
        assert_eq!(p.items.len(), 1);
        assert!(parse_bulk_response(b"<html>").is_err());
    }

    #[test]
    fn classify() {
        assert_eq!(classify_item(Action::Update, 409), Outcome::Retry);
        assert_eq!(classify_item(Action::Index, 409), Outcome::Dead);
        assert_eq!(classify_item(Action::Update, 404), Outcome::Dead);
        for s in [500, 502, 503, 504] {
            assert_eq!(classify_item(Action::Index, s), Outcome::Retry);
        }
        assert_eq!(classify_whole(200), WholeOutcome::Items);
        assert_eq!(classify_whole(413), WholeOutcome::Split);
        assert_eq!(classify_whole(400), WholeOutcome::Split);
        assert_eq!(classify_whole(503), WholeOutcome::Retry);
        assert_eq!(classify_whole(401), WholeOutcome::Retry);
    }

    #[test]
    fn read_only_blocks_are_transient() {
        // ES 7 / OpenSearch flood stage and index write blocks: 403 cluster_block_exception
        let p = parse_bulk_response(br#"{"errors":true,"items":[{"create":{"status":403,"error":{"type":"cluster_block_exception","reason":"index [x] blocked by: [FORBIDDEN/12/index read-only / allow delete (api)];"}}},{"create":{"status":429,"error":{"type":"cluster_block_exception","reason":"blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage watermark, index has read-only-allow-delete block];"}}},{"create":{"status":403,"error":{"type":"security_exception","reason":"action [indices:data/write/bulk[s]] is unauthorized"}}}]}"#).unwrap();
        let oc: Vec<Outcome> = p.items.iter().map(|i| classify_item_error(Action::Create, i.status, i.error.as_ref())).collect();
        assert_eq!(oc, vec![Outcome::Retry, Outcome::Retry, Outcome::Dead]);
        assert_eq!(classify_item_error(Action::Index, 400, Some(&serde_json::json!({"type": "document_parsing_exception"}))), Outcome::Dead);
    }
}

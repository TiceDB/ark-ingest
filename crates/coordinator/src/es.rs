//! Minimal Elasticsearch client for coordinator jobs (deletion).

use crate::config::EsConfig;
use anyhow::{Context, bail};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone)]
pub struct EsClient {
    http: reqwest::Client,
    base: String,
    auth: Option<(String, Option<String>)>,
    pub rps: f64,
}

impl EsClient {
    pub fn new(cfg: &EsConfig) -> anyhow::Result<EsClient> {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(cfg.timeout_seconds)).build()?;
        Ok(EsClient {
            http,
            base: cfg.url.trim_end_matches('/').to_string(),
            auth: cfg.username.clone().map(|u| (u, cfg.password.clone())),
            rps: cfg.delete_requests_per_second,
        })
    }

    /// Send a request; returns (status, body). 404 is returned to the caller, other >= 400 errors.
    pub async fn req(&self, method: Method, path: &str, body: Option<&Value>) -> anyhow::Result<(StatusCode, Value)> {
        let url = format!("{}/{}", self.base, path.trim_start_matches('/'));
        let mut rb = self.http.request(method.clone(), &url);
        if let Some((u, p)) = &self.auth {
            rb = rb.basic_auth(u, p.as_ref());
        }
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let resp = rb.send().await.with_context(|| format!("{method} {url}"))?;
        let status = resp.status();
        let text = resp.text().await?;
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if status.is_client_error() && status != StatusCode::NOT_FOUND || status.is_server_error() {
            bail!("{method} {url}: {status}: {v}");
        }
        Ok((status, v))
    }

    fn dbq_path(&self, indices: &str, wait: bool, refresh: bool) -> String {
        let mut p = format!(
            "{indices}/_delete_by_query?conflicts=proceed&slices=auto&ignore_unavailable=true&allow_no_indices=true&wait_for_completion={wait}&refresh={refresh}"
        );
        if self.rps > 0.0 {
            p.push_str(&format!("&requests_per_second={}", self.rps));
        }
        p
    }

    /// Start an async `_delete_by_query`; returns the task id.
    pub async fn delete_by_query_async(&self, indices: &str, query: &Value) -> anyhow::Result<String> {
        let (_, v) = self
            .req(Method::POST, &self.dbq_path(indices, false, true), Some(&json!({"query": query})))
            .await?;
        v["task"].as_str().map(String::from).with_context(|| format!("no task in response: {v}"))
    }

    /// Synchronous `_delete_by_query` (small indices); returns the deleted count.
    pub async fn delete_by_query(&self, indices: &str, query: &Value) -> anyhow::Result<i64> {
        let (_, v) = self
            .req(Method::POST, &self.dbq_path(indices, true, true), Some(&json!({"query": query})))
            .await?;
        Ok(v["deleted"].as_i64().unwrap_or(0))
    }

    /// Returns `Some(task_response)` when completed, `None` while running.
    pub async fn task(&self, task: &str) -> anyhow::Result<Option<Value>> {
        let (st, v) = self.req(Method::GET, &format!("_tasks/{task}"), None).await?;
        if st == StatusCode::NOT_FOUND {
            bail!("task {task} not found");
        }
        Ok(if v["completed"].as_bool() == Some(true) { Some(v) } else { None })
    }

    pub async fn count(&self, indices: &str, query: &Value) -> anyhow::Result<i64> {
        let (st, v) = self
            .req(
                Method::POST,
                &format!("{indices}/_count?ignore_unavailable=true&allow_no_indices=true"),
                Some(&json!({"query": query})),
            )
            .await?;
        if st == StatusCode::NOT_FOUND {
            return Ok(0);
        }
        Ok(v["count"].as_i64().unwrap_or(0))
    }

    pub async fn refresh(&self, indices: &str) -> anyhow::Result<()> {
        self.req(Method::POST, &format!("{indices}/_refresh?ignore_unavailable=true&allow_no_indices=true"), None)
            .await?;
        Ok(())
    }

    /// Concrete index names matching `pattern` (open and closed).
    pub async fn indices(&self, pattern: &str) -> anyhow::Result<Vec<String>> {
        let (st, v) = self
            .req(Method::GET, &format!("_cat/indices/{pattern}?format=json&h=index&expand_wildcards=open,closed"), None)
            .await?;
        if st == StatusCode::NOT_FOUND {
            return Ok(vec![]);
        }
        let mut out: Vec<String> =
            v.as_array().into_iter().flatten().filter_map(|r| r["index"].as_str().map(String::from)).collect();
        out.sort();
        Ok(out)
    }

    /// Delete indices by exact name (works with `action.destructive_requires_name`).
    pub async fn delete_indices(&self, names: &[String]) -> anyhow::Result<()> {
        for chunk in names.chunks(50) {
            self.req(Method::DELETE, &format!("{}?ignore_unavailable=true", chunk.join(",")), None).await?;
        }
        Ok(())
    }

    /// Start `_forcemerge?only_expunge_deletes=true` in the background; returns the task id.
    pub async fn expunge_deletes_async(&self, indices: &str) -> anyhow::Result<Option<String>> {
        let (_, v) = self
            .req(
                Method::POST,
                &format!(
                    "{indices}/_forcemerge?only_expunge_deletes=true&wait_for_completion=false&ignore_unavailable=true&allow_no_indices=true"
                ),
                None,
            )
            .await?;
        Ok(v["task"].as_str().map(String::from))
    }

    /// Delete one document; true if it existed.
    pub async fn delete_doc(&self, index: &str, id: &str) -> anyhow::Result<bool> {
        let (st, _) = self.req(Method::DELETE, &format!("{index}/_doc/{}?refresh=true", enc(id)), None).await?;
        Ok(st != StatusCode::NOT_FOUND)
    }
}

/// Percent-encode a document id for a URL path.
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

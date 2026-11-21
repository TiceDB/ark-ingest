//! Interface ids, Arkime node names and order keys.

use crate::error::{Error, Result};

/// Interface ids: 1–128 chars of `[A-Za-z0-9._:@-]`, not starting with a dot or dash.
pub fn validate_interface_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && !id.starts_with(['.', '-'])
        && id.chars().all(|c| c.is_ascii_alphanumeric() || "._:@-".contains(c));
    if ok { Ok(()) } else { Err(Error::BadRequest(format!("invalid interface id {id:?}"))) }
}

/// Apply the node template and sanitise to `[A-Za-z0-9._-]` (Arkime uses the node name inside ES
/// document ids such as `fn-<node>` and `<node>-<num>`).
pub fn node_name(template: &str, interface: &str) -> String {
    template
        .replace("{interface}", interface)
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .collect()
}

/// Node name with a short hash suffix, used when the sanitised name collides with another interface.
pub fn node_name_disambiguated(template: &str, interface: &str) -> String {
    let h = blake3::hash(interface.as_bytes()).to_hex();
    format!("{}-{}", node_name(template, interface), &h[..8])
}

/// Fixed-width sortable key: first_ts, then sequence, then path (NULLs sort last).
pub fn order_key(first_ts: Option<i64>, sequence: Option<i64>, path: &str) -> String {
    let enc = |v: Option<i64>| match v {
        Some(x) => format!("{:020}", (x as i128 - i64::MIN as i128) as u64),
        None => "~".repeat(20),
    };
    format!("{}|{}|{}", enc(first_ts), enc(sequence), path)
}

/// `<prefix>` for the sessions indices of a group in grouped mode, e.g. `arkime_g007_`.
pub fn group_index_prefix(prefix: &str, group_no: i32) -> String {
    format!("{prefix}g{group_no:03}_")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(node_name("if-{interface}", "eth0:1/x"), "if-eth0_1_x");
        assert!(validate_interface_id("eth0").is_ok());
        assert!(validate_interface_id("a/b").is_err());
        assert!(order_key(Some(-5), None, "a") < order_key(Some(3), None, "a"));
        assert!(order_key(Some(3), Some(1), "z") < order_key(Some(3), Some(2), "a"));
        assert!(order_key(Some(3), None, "a") > order_key(Some(3), Some(99), "a"));
        assert!(order_key(None, None, "a") > order_key(Some(i64::MAX), None, "a"));
        assert_eq!(group_index_prefix("arkime_", 7), "arkime_g007_");
    }
}

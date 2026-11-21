//! Interfaces (streams), node naming and interface→index-group assignment (PLAN §4.11, §4.14).

use crate::config::{Config, IndexMode};
use crate::error::Result;
use crate::naming;
use crate::state::AppState;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

const IFACE_CREATE_LOCK: i64 = 0x41524b49; // "ARKI"
pub(crate) const GROUP_LOCK: i64 = 0x41524b47; // "ARKG"
/// Load reported for a group with a member that is being deleted: nothing new is placed there, so a
/// dedicated group can be dropped without racing a new member's writes.
const BLOCKED_LOAD: i64 = 1 << 60;

#[derive(Debug, Clone)]
pub struct Interface {
    pub id: String,
    pub node_name: String,
    pub class: String,
    pub group_no: Option<i32>,
    pub deleting: bool,
}

fn row_to_iface(r: &tokio_postgres::Row) -> Interface {
    Interface {
        id: r.get("id"),
        node_name: r.get("node_name"),
        class: r.get("class"),
        group_no: r.get("group_no"),
        deleting: r.get("deleting"),
    }
}

/// Return the interface, creating it (plus its stream row and group assignment) if needed.
pub async fn ensure(tx: &Transaction<'_>, cfg: &Config, id: &str) -> Result<Interface> {
    const SEL: &str = "SELECT id, node_name, class, group_no, deleting FROM interfaces WHERE id = $1";
    if let Some(r) = tx.query_opt(SEL, &[&id]).await? {
        return Ok(row_to_iface(&r));
    }
    naming::validate_interface_id(id)?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&IFACE_CREATE_LOCK]).await?;
    if let Some(r) = tx.query_opt(SEL, &[&id]).await? {
        return Ok(row_to_iface(&r));
    }
    let ov = cfg.interfaces.get(id).cloned().unwrap_or_default();
    let mut node = naming::node_name(&cfg.nodes.template, id);
    let taken = tx.query_opt("SELECT 1 FROM interfaces WHERE node_name = $1", &[&node]).await?;
    if taken.is_some() {
        node = naming::node_name_disambiguated(&cfg.nodes.template, id);
    }
    let class = ov.class.clone().unwrap_or_else(|| cfg.default_class.clone());
    let bpd = ov.bytes_per_day.unwrap_or(cfg.groups.default_interface_bytes_per_day) as i64;
    let max_wait = ov.max_wait_seconds.map(|v| v as i64);
    let prio = ov.priority.unwrap_or(1.0);
    let policies = ov.policies.clone().unwrap_or_else(|| json!({}));
    tx.execute(
        "INSERT INTO interfaces (id, node_name, class, max_wait_secs, priority, bytes_per_day, policies)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[&id, &node, &class, &max_wait, &prio, &bpd, &policies],
    )
    .await?;
    tx.execute("INSERT INTO streams (interface_id) VALUES ($1)", &[&id]).await?;
    let group_no = if cfg.index_mode == IndexMode::Grouped {
        Some(assign_group(tx, cfg, id, bpd, "initial").await?)
    } else {
        None
    };
    tracing::info!(interface = id, node = %node, class = %class, ?group_no, "new interface");
    Ok(Interface { id: id.to_string(), node_name: node, class, group_no, deleting: false })
}

/// Current load (bytes/day) per group.
async fn group_loads(tx: &Transaction<'_>, exclude: Option<&str>) -> Result<BTreeMap<i32, i64>> {
    let rows = tx
        .query(
            "SELECT group_no, CASE WHEN bool_or(deleting) THEN $2 ELSE COALESCE(sum(bytes_per_day), 0)::bigint END
             FROM interfaces WHERE group_no IS NOT NULL AND ($1::text IS NULL OR id <> $1) GROUP BY group_no",
            &[&exclude, &BLOCKED_LOAD],
        )
        .await?;
    Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
}

/// Best-fit bin packing: the fullest group that still has room; else a new group; else the least
/// loaded group when `maxGroups` is reached.
pub fn pick_group(loads: &BTreeMap<i32, i64>, need: i64, target: i64, max_groups: u32) -> i32 {
    let fit = loads
        .iter()
        .filter(|(_, l)| **l + need <= target)
        .max_by_key(|(g, l)| (**l, -**g))
        .map(|(g, _)| *g);
    if let Some(g) = fit {
        return g;
    }
    if (loads.len() as u32) < max_groups {
        let mut g = 1;
        while loads.contains_key(&g) {
            g += 1;
        }
        return g;
    }
    loads.iter().min_by_key(|(g, l)| (**l, **g)).map(|(g, _)| *g).unwrap_or(1)
}

async fn set_group(tx: &Transaction<'_>, id: &str, group: i32, reason: &str) -> Result<()> {
    tx.execute(
        "UPDATE interface_groups SET valid_to = now() WHERE interface_id = $1 AND valid_to IS NULL",
        &[&id],
    )
    .await?;
    tx.execute(
        "INSERT INTO interface_groups (interface_id, group_no, reason) VALUES ($1, $2, $3)",
        &[&id, &group, &reason],
    )
    .await?;
    tx.execute("UPDATE interfaces SET group_no = $2, updated_at = now() WHERE id = $1", &[&id, &group])
        .await?;
    Ok(())
}

async fn assign_group(tx: &Transaction<'_>, cfg: &Config, id: &str, bpd: i64, reason: &str) -> Result<i32> {
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&GROUP_LOCK]).await?;
    let loads = group_loads(tx, Some(id)).await?;
    let g = pick_group(&loads, bpd, cfg.groups.target_bytes_per_day as i64, cfg.groups.max_groups);
    set_group(tx, id, g, reason).await?;
    Ok(g)
}

/// Apply the static `interfaces:` section of the config (create or update).
pub async fn sync_config(st: &AppState) -> Result<()> {
    let mut c = st.pool.get().await?;
    for (id, ov) in &st.cfg.interfaces {
        let tx = c.transaction().await?;
        ensure(&tx, &st.cfg, id).await?;
        if let Some(cl) = &ov.class {
            tx.execute("UPDATE interfaces SET class = $2 WHERE id = $1", &[id, cl]).await?;
        }
        if let Some(v) = ov.max_wait_seconds {
            tx.execute("UPDATE interfaces SET max_wait_secs = $2 WHERE id = $1", &[id, &(v as i64)]).await?;
        }
        if let Some(v) = ov.priority {
            tx.execute("UPDATE interfaces SET priority = $2 WHERE id = $1", &[id, &v]).await?;
        }
        if let Some(v) = ov.bytes_per_day {
            tx.execute("UPDATE interfaces SET bytes_per_day = $2 WHERE id = $1", &[id, &(v as i64)]).await?;
        }
        if let Some(v) = &ov.policies {
            tx.execute("UPDATE interfaces SET policies = $2 WHERE id = $1", &[id, v]).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

/// Re-estimate bytes/day from the ledger (interfaces with history only).
pub async fn estimate_bytes_per_day(st: &AppState) -> Result<u64> {
    let c = st.pool.get().await?;
    let days = st.cfg.groups.estimate_window_days.max(1) as i32;
    let n = c
        .execute(
            "UPDATE interfaces i SET bytes_per_day = s.b / $1, updated_at = now()
             FROM (SELECT interface_id, sum(size)::bigint AS b FROM files_ledger
                   WHERE registered_at > now() - make_interval(days => $1)
                     AND status <> 'skipped_duplicate' GROUP BY interface_id) s
             WHERE s.interface_id = i.id AND i.bytes_per_day IS DISTINCT FROM s.b / $1",
            &[&days],
        )
        .await?;
    Ok(n)
}

/// Move interfaces out of groups that exceed the target (smallest first, so the fewest bytes move),
/// best-fit into other groups. History rows record every move. Returns the moves.
pub async fn rebalance(st: &AppState) -> Result<Vec<Value>> {
    let cfg = &st.cfg;
    if cfg.index_mode != IndexMode::Grouped {
        return Ok(vec![]);
    }
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&GROUP_LOCK]).await?;
    let target = cfg.groups.target_bytes_per_day as i64;
    let rows = tx
        .query(
            "SELECT id, group_no, bytes_per_day FROM interfaces WHERE NOT deleting
             ORDER BY bytes_per_day ASC, id",
            &[],
        )
        .await?;
    let mut members: BTreeMap<i32, Vec<(String, i64)>> = BTreeMap::new();
    let mut unassigned = vec![];
    for r in &rows {
        let (id, g, b): (String, Option<i32>, i64) = (r.get(0), r.get(1), r.get(2));
        match g {
            Some(g) => members.entry(g).or_default().push((id, b)),
            None => unassigned.push((id, b)),
        }
    }
    let mut loads: BTreeMap<i32, i64> =
        members.iter().map(|(g, m)| (*g, m.iter().map(|x| x.1).sum())).collect();
    let blocked: Vec<i32> = tx
        .query("SELECT DISTINCT group_no FROM interfaces WHERE deleting AND group_no IS NOT NULL", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut to_move = unassigned;
    for (g, m) in &members {
        if blocked.contains(g) {
            continue; // being deleted: leave its members alone, place nothing there
        }
        let mut i = 0;
        while loads[g] > target && m.len() - i > 1 {
            let (id, b) = &m[i];
            *loads.get_mut(g).unwrap() -= b;
            to_move.push((id.clone(), *b));
            i += 1;
        }
    }
    for g in blocked {
        loads.insert(g, BLOCKED_LOAD);
    }
    to_move.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut moves = vec![];
    for (id, b) in to_move {
        let g = pick_group(&loads, b, target, cfg.groups.max_groups);
        *loads.entry(g).or_insert(0) += b;
        set_group(&tx, &id, g, "rebalance").await?;
        moves.push(json!({"interface": id, "group": g, "bytes_per_day": b}));
    }
    tx.commit().await?;
    Ok(moves)
}

/// Group history for an interface (for deletion and the API).
pub async fn group_history(tx: &impl tokio_postgres::GenericClient, id: &str) -> Result<Vec<Value>> {
    let rows = tx
        .query(
            "SELECT group_no, extract(epoch from valid_from)::float8, extract(epoch from valid_to)::float8,
                    reason
             FROM interface_groups WHERE interface_id = $1 ORDER BY valid_from, id",
            &[&id],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            json!({"group": r.get::<_, i32>(0), "valid_from": r.get::<_, f64>(1),
                   "valid_to": r.get::<_, Option<f64>>(2), "reason": r.get::<_, Option<String>>(3)})
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn best_fit() {
        let mut l = BTreeMap::new();
        assert_eq!(pick_group(&l, 10, 100, 5), 1);
        l.insert(1, 80);
        l.insert(2, 50);
        assert_eq!(pick_group(&l, 15, 100, 5), 1); // fullest that fits
        assert_eq!(pick_group(&l, 30, 100, 5), 2);
        assert_eq!(pick_group(&l, 60, 100, 5), 3); // new group
        assert_eq!(pick_group(&l, 60, 100, 2), 2); // full: least loaded
    }
}

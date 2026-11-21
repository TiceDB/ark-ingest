#!/usr/bin/env python3
"""Generate ark-ingest.json (Grafana dashboard). Edit this file, then run it; commit both."""
import json, os

DS = {"type": "prometheus", "uid": "${datasource}"}
NS = 'namespace=~"$namespace"'
panels, y, pid = [], 0, 0


def nid():
    global pid
    pid += 1
    return pid


def row(title, collapsed=False):
    global y
    panels.append({"type": "row", "title": title, "id": nid(), "collapsed": collapsed,
                   "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}, "panels": []})
    y += 1


def ts(title, targets, unit="short", w=12, h=8, x=0, desc="", stack=False):
    p = {"type": "timeseries", "title": title, "id": nid(), "datasource": DS, "description": desc,
         "gridPos": {"h": h, "w": w, "x": x, "y": y},
         "fieldConfig": {"defaults": {"unit": unit, "custom": {"fillOpacity": 10, "lineWidth": 1,
                                                                "stacking": {"mode": "normal" if stack else "none"}}},
                         "overrides": []},
         "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull", "max"]},
                     "tooltip": {"mode": "multi", "sort": "desc"}},
         "targets": [{"datasource": DS, "expr": e, "legendFormat": l, "refId": chr(65 + i)}
                     for i, (e, l) in enumerate(targets)]}
    panels.append(p)
    return p


def stat(title, expr, unit="short", w=4, x=0, legend="", thresholds=None, desc=""):
    steps = thresholds or [{"color": "green", "value": None}]
    panels.append({"type": "stat", "title": title, "id": nid(), "datasource": DS, "description": desc,
                   "gridPos": {"h": 4, "w": w, "x": x, "y": y},
                   "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": steps}},
                                   "overrides": []},
                   "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "value",
                               "graphMode": "area", "textMode": "auto"},
                   "targets": [{"datasource": DS, "expr": expr, "legendFormat": legend, "refId": "A"}]})


def down(h):
    global y
    y += h


# Coordinator gauges are computed from Postgres and identical on every replica: aggregate with max.
C = f'job=~"$job",{NS}'
row("Overview")
stat("Backlog bytes", f"sum(max by (class) (arkcoord_backlog_bytes{{{C}}}))", "bytes", x=0)
stat("Backlog files", f"sum(max by (class) (arkcoord_backlog_files{{{C}}}))", x=4)
stat("Oldest backlog age", f"max(arkcoord_oldest_backlog_age_seconds{{{C}}})", "s", x=8,
     thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 3600},
                 {"color": "red", "value": 4 * 3600}])
stat("Active leases", f"max(arkcoord_active_leases{{{C}}})", x=12)
stat("Failed / error files", f'sum(max by (status) (arkcoord_files{{{C},status=~"failed|done_with_errors"}})) or vector(0)', x=16,
     thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}])
stat("Leader replicas", f"sum(arkcoord_is_leader{{{C}}})", x=20,
     thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}, {"color": "red", "value": 2}],
     desc="Must be exactly 1 (Postgres advisory lock).")
down(4)

row("Backlog by worker class")
ts("Backlog bytes by class", [(f"max by (class) (arkcoord_backlog_bytes{{{C}}})", "{{class}}")], "bytes", x=0,
   stack=True, desc="Bytes of queued+processing files per worker class; KEDA scales on the same query.")
ts("Oldest backlog age by class", [(f"max by (class) (arkcoord_oldest_backlog_age_seconds{{{C}}})", "{{class}}")],
   "s", x=12)
down(8)
ts("Backlog files by class", [(f"max by (class) (arkcoord_backlog_files{{{C}}})", "{{class}}")], x=0, stack=True)
ts("Backlog streams (interfaces) by class", [(f"max by (class) (arkcoord_backlog_streams{{{C}}})", "{{class}}")],
   x=12, stack=True)
down(8)

row("Ledger")
ts("Files by status", [(f"max by (status) (arkcoord_files{{{C}}})", "{{status}}")], x=0)
ts("File bytes by status", [(f"max by (status) (arkcoord_file_bytes{{{C}}})", "{{status}}")], "bytes", x=12)
down(8)
ts("Registration rate", [
    (f"sum(rate(arkcoord_files_registered_total{{{C}}}[5m]))", "registered"),
    (f"sum(rate(arkcoord_files_duplicate_total{{{C}}}[5m]))", "duplicate"),
    (f"sum(rate(arkcoord_files_failed_registration_total{{{C}}}[5m]))", "failed inspection"),
], "ops", x=0)
ts("Scanner", [(f"sum(rate(arkcoord_scans_total{{{C}}}[5m]))", "scans/s"),
               (f"sum(rate(arkcoord_scan_errors_total{{{C}}}[5m]))", "errors/s")], "ops", x=12)
down(8)

row("Leases and streams")
ts("Active leases / streams by state", [(f"max(arkcoord_active_leases{{{C}}})", "active leases"),
                                        (f"max by (state) (arkcoord_streams{{{C}}})", "streams {{state}}")], x=0)
ts("Lease events", [
    (f"sum(rate(arkcoord_leases_granted_total{{{C}}}[5m]))", "granted"),
    (f"sum(rate(arkcoord_lease_completes_total{{{C}}}[5m]))", "completed"),
    (f"sum(rate(arkcoord_lease_releases_total{{{C}}}[5m]))", "released"),
    (f"sum(rate(arkcoord_lease_stale_rejections_total{{{C}}}[5m]))", "stale (fenced)"),
    (f"sum(rate(arkcoord_class_promotions_total{{{C}}}[5m]))", "class promotions"),
], "ops", x=12)
down(8)
ts("Jobs by kind/state", [(f"max by (kind, state) (arkcoord_jobs{{{C}}})", "{{kind}} {{state}}")], x=0)
ts("Finalize jobs created", [(f"sum(rate(arkcoord_finalize_jobs_created_total{{{C}}}[15m]))", "finalize/s")],
   "ops", x=12)
down(8)

row("Workers (Kubernetes)")
W = f'{NS},pod=~".*-worker-.*",container="worker"'
ts("Worker pods by class", [(f'count by (label_ark_ingest_class) (kube_pod_labels{{{NS},label_ark_ingest_class!=""}})',
                             "{{label_ark_ingest_class}}")], x=0,
   desc="Needs kube-state-metrics with --metric-labels-allowlist=pods=[ark-ingest/class].")
ts("Worker memory: working set vs limit", [
    (f"max by (pod) (container_memory_working_set_bytes{{{W}}})", "{{pod}}"),
    (f'max by (pod) (kube_pod_container_resource_limits{{{W},resource="memory"}})', "limit {{pod}}"),
], "bytes", x=12, desc="Must stay below the limit (memoryBudget = 80 % of it). OOM kills should never happen.")
down(8)
ts("Worker CPU", [(f"sum by (pod) (rate(container_cpu_usage_seconds_total{{{W}}}[5m]))", "{{pod}}")], "cores", x=0)
ts("Worker restarts / OOM kills", [
    (f"sum by (pod) (increase(kube_pod_container_status_restarts_total{{{W}}}[1h]))", "restarts {{pod}}"),
    (f'sum by (pod) (kube_pod_container_status_last_terminated_reason{{{W},reason="OOMKilled"}})', "OOM {{pod}}"),
], x=12)
down(8)

row("Workers (engine metrics, ark-ingest worker /metrics)", collapsed=False)
P = 'job=~"$worker_job",' + NS
note = "Exported by `ark-ingest worker` on --metrics-listen (default :9300, /metrics)."
ts("Memory by subsystem vs budget", [
    (f"sum by (subsystem) (arkworker_memory_bytes{{{P}}})", "{{subsystem}}"),
    (f"sum(arkworker_memory_budget_bytes{{{P}}})", "budget"),
], "bytes", x=0, stack=True, desc=note)
ts("Pressure level / blocked time", [
    (f"max by (pod) (arkworker_memory_pressure_level{{{P}}})", "level {{pod}}"),
    (f"sum by (pod) (rate(arkworker_input_blocked_seconds_total{{{P}}}[5m]))", "blocked {{pod}}"),
], x=12, desc=note)
down(8)
ts("Throughput", [
    (f"sum(rate(arkworker_bytes_read_total{{{P}}}[5m]))", "input bytes/s"),
    (f"sum(rate(arkworker_packets_read_total{{{P}}}[5m]))", "packets/s"),
], "Bps", x=0, desc=note)
ts("Documents", [
    (f"sum by (result) (rate(arkworker_docs_total{{{P}}}[5m]))", "{{result}}"),
], "ops", x=12, desc=note + " result = emitted|acked|dup_409|dead_lettered|draft.")
down(8)
ts("Spill", [
    (f"sum(rate(arkworker_spill_writes_total{{{P}}}[5m]))", "sessions spilled/s"),
    (f"sum(rate(arkworker_spill_restores_total{{{P}}}[5m]))", "sessions restored/s"),
    (f"sum(arkworker_spill_bytes{{{P}}})", "spill file bytes"),
    (f"sum(arkworker_unspillable_bytes{{{P}}})", "unspillable bytes"),
], x=0, desc=note)
ts("Checkpoints / ES", [
    (f"histogram_quantile(0.95, sum by (le) (rate(arkworker_checkpoint_seconds_bucket{{{P}}}[15m])))", "checkpoint p95 (s)"),
    (f"sum(arkworker_es_pending_ops{{{P}}})", "ES pending ops"),
    (f"sum(rate(arkworker_es_retries_total{{{P}}}[5m]))", "ES retries/s"),
], x=12, desc=note)
down(8)
ts("Leases / open sessions", [
    (f"sum by (state) (arkworker_lease_state{{{P}}})", "lease {{state}}"),
    (f"sum by (event) (rate(arkworker_lease_events_total{{{P}}}[15m]))", "{{event}}"),
    (f"sum(arkworker_open_sessions{{{P}}})", "open sessions"),
], x=0, desc=note)
ts("Files by result", [
    (f"sum by (status) (rate(arkworker_files_total{{{P}}}[15m]))", "{{status}}"),
], "ops", x=12, desc=note)
down(8)

dash = {
    "title": "ark-ingest", "uid": "ark-ingest", "tags": ["arkime", "ark-ingest"], "editable": True,
    "schemaVersion": 39, "version": 1, "refresh": "30s", "time": {"from": "now-6h", "to": "now"},
    "timezone": "", "graphTooltip": 1, "panels": panels, "annotations": {"list": []},
    "templating": {"list": [
        {"name": "datasource", "type": "datasource", "query": "prometheus", "label": "Data source",
         "current": {}, "hide": 0},
        {"name": "namespace", "type": "query", "datasource": DS, "label": "Namespace",
         "query": {"query": "label_values(arkcoord_is_leader, namespace)", "refId": "ns"},
         "definition": "label_values(arkcoord_is_leader, namespace)", "includeAll": True, "multi": True,
         "allValue": ".*", "refresh": 2, "current": {}},
        {"name": "job", "type": "query", "datasource": DS, "label": "Coordinator job",
         "query": {"query": "label_values(arkcoord_is_leader, job)", "refId": "job"},
         "definition": "label_values(arkcoord_is_leader, job)", "includeAll": True, "allValue": ".*",
         "refresh": 2, "current": {}},
        {"name": "worker_job", "type": "custom", "label": "Worker job regex", "query": ".*worker.*",
         "current": {"text": ".*worker.*", "value": ".*worker.*"}, "hide": 0},
    ]},
}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ark-ingest.json")
with open(out, "w") as f:
    json.dump(dash, f, indent=2)
    f.write("\n")
print(out, len(panels), "panels")

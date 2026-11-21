#!/usr/bin/env python3
"""Helpers for ark-ingest `indexMode=grouped` (PLAN §4.11): sessions indices named
`<prefix>g<NNN>_sessions3-<suffix>` that the stock viewer reads through `queryExtraIndices`.

Subcommands (all talk to ES over HTTP, stdlib only):

  templates      clone `<prefix>sessions3_template` and `<prefix>sessions3_ecs_template` (the two
                 legacy templates db.pl creates for sessions3) to `<prefix>g_sessions3_template` /
                 `<prefix>g_sessions3_ecs_template` with index_patterns `<prefix>g*_sessions3-*`.
                 Everything else (order, settings, mappings incl. `_meta.molochDbVersion`) is copied
                 verbatim, so re-running after every `db.pl upgrade` keeps them in sync.
                 `--update-existing` also PUTs the sessions3 mapping onto existing grouped indices
                 (what `db.pl upgrade --upgradeallsessions` does for the standard ones).
  viewer-config  print the viewer config line (`queryExtraIndices=<prefix>g*_sessions3-*`).
  list           grouped indices with group, suffix, period end, docs and size.
  retention      delete grouped indices whose time period ended more than --days days ago
                 (`db.pl expire` ignores these names). Deletes by exact name; --dry-run to preview.

Prefix handling matches Arkime: `--prefix arkime` and `--prefix arkime_` both mean `arkime_`.
"""

import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.request

SUFFIX_RE = re.compile(r"-(\d{2})(\d{2})(\d{2})(?:h(\d{2}))?$|-(\d{2})w(\d{2})$|-(\d{2})m(\d{2})$")


def es(args, method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(args.es.rstrip("/") + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as r:
            txt = r.read()
            return r.status, (json.loads(txt) if txt else None)
    except urllib.error.HTTPError as e:
        txt = e.read()
        try:
            return e.code, json.loads(txt)
        except ValueError:
            return e.code, txt.decode(errors="replace")


def prefix(p):
    return p if (not p or p.endswith("_")) else p + "_"


def pattern(p):
    return f"{prefix(p)}g*_sessions3-*"


def cmd_templates(args):
    p = prefix(args.prefix)
    rc = 0
    for src, dst in ((f"{p}sessions3_template", f"{p}g_sessions3_template"),
                     (f"{p}sessions3_ecs_template", f"{p}g_sessions3_ecs_template")):
        st, v = es(args, "GET", f"/_template/{src}?flat_settings=false")
        if st != 200 or src not in v:
            print(f"ERROR: {src} not found (HTTP {st}); run db.pl init/upgrade for prefix {p} first", file=sys.stderr)
            rc = 1
            continue
        t = v[src]
        t["index_patterns"] = [pattern(p)]
        meta = t.get("mappings", {}).get("_meta", {})
        st, r = es(args, "PUT", f"/_template/{dst}", t)
        ok = st == 200 and isinstance(r, dict) and r.get("acknowledged")
        print(f"{'cloned' if ok else 'FAILED'} {src} -> {dst} patterns={t['index_patterns']} order={t.get('order')} _meta={json.dumps(meta)}"
              + ("" if ok else f" HTTP {st} {r}"))
        rc |= 0 if ok else 1
        if ok and args.update_existing and src.endswith("sessions3_template"):
            st, r = es(args, "PUT", f"/{pattern(p)}/_mapping?allow_no_indices=true&ignore_unavailable=true", t["mappings"])
            print(f"update mapping on existing {pattern(p)}: HTTP {st} {r}")
            rc |= 0 if st == 200 else 1
    return rc


def cmd_viewer_config(args):
    print(f"# stock viewer config ([default] or the viewer's node section) for ark-ingest indexMode=grouped")
    print(f"queryExtraIndices={pattern(args.prefix)}")
    return 0


def period_end(name):
    """End (exclusive, UTC) of the period an index suffix covers, or None if the suffix is unknown."""
    m = SUFFIX_RE.search(name)
    if not m:
        return None
    if m.group(1):
        y, mo, d = 2000 + int(m.group(1)), int(m.group(2)), int(m.group(3))
        if m.group(4) is not None:  # hourly / hourlyN: hour is the start of the period; assume <= 12h
            start = dt.datetime(y, mo, d, int(m.group(4)), tzinfo=dt.timezone.utc)
            return start + dt.timedelta(hours=12)
        return dt.datetime(y, mo, d, tzinfo=dt.timezone.utc) + dt.timedelta(days=1)
    if m.group(5):  # weekly: Arkime week = floor((day-of-year)/7) of the year
        y, w = 2000 + int(m.group(5)), int(m.group(6))
        return dt.datetime(y, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(days=7 * (w + 1))
    y, mo = 2000 + int(m.group(7)), int(m.group(8))
    return dt.datetime(y + mo // 12, mo % 12 + 1, 1, tzinfo=dt.timezone.utc)


def grouped_indices(args):
    st, v = es(args, "GET", f"/_cat/indices/{pattern(args.prefix)}?format=json&h=index,docs.count,store.size&bytes=b&expand_wildcards=open,closed")
    if st != 200:
        raise SystemExit(f"cat indices: HTTP {st} {v}")
    p = prefix(args.prefix)
    rx = re.compile(re.escape(p) + r"g(\d{3,})_sessions3-")
    out = []
    for r in v:
        m = rx.match(r["index"])
        if m:  # the wildcard can match other prefixes that start with <prefix>g
            out.append((r["index"], int(m.group(1)), period_end(r["index"]), r.get("docs.count"), r.get("store.size")))
    return sorted(out)


def cmd_list(args):
    for name, g, end, docs, size in grouped_indices(args):
        print(f"{name}\tgroup={g}\tend={end.isoformat() if end else '?'}\tdocs={docs}\tbytes={size}")
    return 0


def cmd_retention(args):
    now = dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=args.days)
    doomed = [n for n, _, end, _, _ in grouped_indices(args) if end is not None and end <= cutoff]
    print(f"retention: {len(doomed)} grouped indices ended before {cutoff.isoformat()}")
    rc = 0
    for i in range(0, len(doomed), 50):
        chunk = doomed[i:i + 50]
        for n in chunk:
            print(("would delete " if args.dry_run else "delete ") + n)
        if not args.dry_run:
            st, r = es(args, "DELETE", "/" + ",".join(chunk) + "?ignore_unavailable=true")
            if st != 200:
                print(f"ERROR deleting: HTTP {st} {r}", file=sys.stderr)
                rc = 1
    return rc


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--es", default="http://localhost:9200")
    ap.add_argument("--prefix", default="arkime_")
    ap.add_argument("--timeout", type=float, default=120)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("templates")
    t.add_argument("--update-existing", action="store_true")
    sub.add_parser("viewer-config")
    sub.add_parser("list")
    r = sub.add_parser("retention")
    r.add_argument("--days", type=float, required=True)
    r.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    return {"templates": cmd_templates, "viewer-config": cmd_viewer_config, "list": cmd_list,
            "retention": cmd_retention}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())

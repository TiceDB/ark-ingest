#!/usr/bin/env python3
"""Row-level comparison of two Arkime 7 sessions stores written by upstream dev7 capture and ark-ingest.

  scripts/arkime7-compare.py --ch http://localhost:18123 --es http://localhost:19200 A B [--db arkime] [--ignore REGEX]
  scripts/arkime7-compare.py --ch URL --pg-a postgres://... --pg-b postgres://... [--pg-prefix arkime_] A B

With --pg-a/--pg-b the files docs come from the Postgres cluster dbs (dbUrl=postgres://, `<pg-prefix>files`).

A and B are prefixes (without `_`): ClickHouse table `<db>.<P>_sessions3` and ES `<P>_files`.
Sessions are matched by (ipProtocol, firstPacket, source ip:port, destination ip:port, segmentCnt).
Volatile values are ignored (_id, rootId, @timestamp, index date suffix is compared); fileId lists are
compared through the files docs' names. Files docs are compared by name (num/start/finish timestamps
ignored). Prints per-field difference counts; exit 0 when the stores are identical.
"""
import argparse
import json
import re
import sys
import urllib.parse
import urllib.request
from collections import Counter

VOLATILE = {"_id", "rootId", "@timestamp", "index"}


def ch_rows(ch, db, prefix):
    q = f"SELECT fields FROM {db}.{prefix}_sessions3 FORMAT JSONEachRow SETTINGS output_format_json_quote_64bit_integers=0"
    with urllib.request.urlopen(ch + "/?" + urllib.parse.urlencode({"query": q})) as r:
        return [json.loads(l)["fields"] for l in r.read().decode().splitlines() if l.strip()]


def es_files(es, prefix):
    with urllib.request.urlopen(f"{es}/{prefix}_files/_search?size=10000") as r:
        return {h["_source"]["num"]: h["_source"] for h in json.load(r)["hits"]["hits"]}


def pg_files(url, prefix):
    import subprocess
    out = subprocess.run(["psql", url, "-At", "-c", f"SELECT doc::text FROM {prefix}files"],
                         check=True, capture_output=True, text=True).stdout
    docs = [json.loads(l) for l in out.splitlines() if l.strip()]
    return {d["num"]: d for d in docs}


def file_labels(files):
    # several files docs of one name (dev7: one per pcapng section) are told apart by num order
    by_name = {}
    for n in sorted(files):
        by_name.setdefault(files[n]["name"], []).append(n)
    lab = {}
    for name, nums in by_name.items():
        for i, n in enumerate(nums):
            lab[n] = name if len(nums) == 1 else f"{name}#{i}"
    return lab


def flat(d, p=""):
    out = {}
    for k, v in d.items():
        key = f"{p}{k}"
        if isinstance(v, dict):
            out.update(flat(v, key + "."))
        else:
            out[key] = v
    return out


def norm(v):
    # lists are compared as multisets at every level (hash iteration order differs between capture
    # versions: dev7 dns ip/nameserverHost lists); ClickHouse JSON: absent typed paths read back as null / []
    if isinstance(v, list):
        return sorted(json.dumps(norm(x), sort_keys=True) for x in v)
    if isinstance(v, dict):
        return {k: norm(x) for k, x in v.items() if x not in (None, [])}
    return v


def doc_key(f):
    return (f.get("ipProtocol"), f.get("firstPacket"), f.get("source.ip"), f.get("source.port"),
            f.get("destination.ip"), f.get("destination.port"), f.get("segmentCnt"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--ch", default="http://localhost:18123")
    ap.add_argument("--es", default="http://localhost:19200")
    ap.add_argument("--db", default="arkime")
    ap.add_argument("--pg-a")
    ap.add_argument("--pg-b")
    ap.add_argument("--pg-prefix", default="arkime_")
    ap.add_argument("--show", type=int, default=3, help="examples per differing field")
    ap.add_argument("--ignore", help="regex of fields not compared (e.g. fields only newer parsers set)")
    args = ap.parse_args()
    ignore = re.compile(args.ignore) if args.ignore else None
    ignored = Counter()

    if args.pg_a:
        fa, fb = pg_files(args.pg_a, args.pg_prefix), pg_files(args.pg_b, args.pg_prefix)
    else:
        fa, fb = es_files(args.es, args.a), es_files(args.es, args.b)
    names_a, names_b = file_labels(fa), file_labels(fb)
    fdiff = Counter()
    by_name_b = {names_b[n]: f for n, f in fb.items()}
    if len(fa) != len(fb):
        fdiff["file_count"] += 1
    for n, f in fa.items():
        g = by_name_b.get(names_a[n])
        if g is None:
            fdiff["missing_file"] += 1
            print(f"files only in a: {names_a[n]}")
            continue
        for k in set(f) | set(g):
            if k in ("num", "startTimestamp", "finishTimestamp"):
                continue
            if f.get(k) != g.get(k):
                fdiff[k] += 1
                print(f"files diff {names_a[n]} {k}: {f.get(k)!r} vs {g.get(k)!r}")
    print(f"files_a {len(fa)} files_b {len(fb)} files_with_interfaceOffsets_a "
          f"{sum('interfaceOffsets' in f for f in fa.values())} b {sum('interfaceOffsets' in f for f in fb.values())}")

    ra = [flat(r) for r in ch_rows(args.ch, args.db, args.a)]
    rb = [flat(r) for r in ch_rows(args.ch, args.db, args.b)]
    print(f"rows_a {len(ra)} rows_b {len(rb)}")
    ma, mb = {}, {}
    for r, m in ((ra, ma), (rb, mb)):
        for f in r:
            m.setdefault(doc_key(f), []).append(f)
    only_a = [k for k in ma if k not in mb]
    only_b = [k for k in mb if k not in ma]
    diffs, examples, identical, compared = Counter(), {}, 0, 0
    for k, la in ma.items():
        lb = mb.get(k)
        if not lb:
            continue
        for x, y in zip(la, lb):
            compared += 1
            same = True
            for fld in set(x) | set(y):
                if fld in VOLATILE:
                    continue
                vx, vy = x.get(fld), y.get(fld)
                if fld == "fileId":
                    vx = [names_a.get(n, n) for n in vx or []]
                    vy = [names_b.get(n, n) for n in vy or []]
                elif fld == "packetPos":
                    # -<file num> entries name the file the following positions are in
                    vx = [f"file:{names_a.get(-p, p)}" if p < 0 else p for p in vx or []]
                    vy = [f"file:{names_b.get(-p, p)}" if p < 0 else p for p in vy or []]
                if ignore and ignore.match(fld):
                    ignored[fld] += 1
                    continue
                if vx in (None, []) and vy in (None, []):
                    continue
                if (vx != vy) if fld == "packetPos" else (norm(vx) != norm(vy)):
                    same = False
                    diffs[fld] += 1
                    examples.setdefault(fld, []).append((vx, vy))
            ia, ib = x.get("index", ""), y.get("index", "")
            if ia.split("sessions3-")[-1] != ib.split("sessions3-")[-1]:
                same = False
                diffs["index(suffix)"] += 1
            for side in (x, y):
                if not side.get("_id") or not str(side.get("_id")).startswith(str(side.get("index", "")).split("sessions3-")[-1]):
                    diffs["_id(format)"] += 1
                    same = False
            identical += same
    print(f"matched {compared} identical {identical} only_a {len(only_a)} only_b {len(only_b)}")
    if ignored:
        print(f"ignored fields ({len(ignored)}): {' '.join(sorted(ignored))}")
    for fld, n in diffs.most_common():
        print(f"field {fld}: {n}")
        for vx, vy in examples.get(fld, [])[: args.show]:
            print(f"    {json.dumps(vx)[:200]}  vs  {json.dumps(vy)[:200]}")
    for k in only_a[: args.show]:
        print("only_a", k)
    for k in only_b[: args.show]:
        print("only_b", k)
    ok = not only_a and not only_b and identical == compared and not fdiff and len(ra) == len(rb)
    print("IDENTICAL" if ok else "DIFFERENT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

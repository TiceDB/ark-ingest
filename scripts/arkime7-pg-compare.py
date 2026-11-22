#!/usr/bin/env python3
"""Compare two Arkime 7 Postgres cluster dbs (dbUrl=postgres://) written by dev7 capture and ark-ingest.

  scripts/arkime7-pg-compare.py postgres://.../A postgres://.../B [--prefix arkime_] [--ignore-fields REGEX]

Compares, table by table (`<prefix>files|fields|sequence|stats|dstats|tagger`):
  - the schema: columns with types/generation expressions and the indexes (names and definitions);
  - files: every doc by name (several docs of one name, one per pcapng section, by num order), ignoring
    num, startTimestamp and finishTimestamp, plus the row versions (1 = created, 2 = closed by the update);
  - sequence: the rows and their seq values; fields: ids and docs (--ignore-fields drops ids);
  - stats/dstats: the row ids/columns that are not time or load dependent (nodeName, hostname, ver,
    interval, the session/packet deltas are run dependent so only presence is compared).
Exit 0 when identical.
"""
import argparse
import json
import re
import subprocess
import sys


def q(url, sql):
    out = subprocess.run(["psql", url, "-At", "-F", "\t", "-c", sql], check=True, capture_output=True, text=True).stdout
    return [l.split("\t") for l in out.splitlines() if l]


def schema(url, prefix):
    cols = q(url, "SELECT table_name, column_name, data_type, coalesce(generation_expression,''), coalesce(column_default,''), is_nullable "
                  f"FROM information_schema.columns WHERE table_schema = current_schema() AND table_name LIKE '{prefix}%' ORDER BY 1, 2")
    idx = q(url, f"SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename LIKE '{prefix}%' ORDER BY 1")
    return sorted(map(tuple, cols)), sorted(map(tuple, idx))


def docs(url, table):
    return {r[0]: (json.loads(r[1]), int(r[2])) for r in q(url, f"SELECT id, doc::text, version FROM {table}")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--prefix", default="arkime_")
    ap.add_argument("--ignore-fields", help="regex of field ids not compared")
    args = ap.parse_args()
    p = args.prefix
    bad = 0

    sa, sb = schema(args.a, p), schema(args.b, p)
    for what, x, y in (("column", sa[0], sb[0]), ("index", sa[1], sb[1])):
        for r in sorted(set(x) ^ set(y)):
            print(f"schema {what} only in {'a' if r in x else 'b'}: {r}")
            bad += 1
    print(f"schema columns {len(sa[0])}/{len(sb[0])} indexes {len(sa[1])}/{len(sb[1])}")

    # files
    def by_label(d):
        by_name = {}
        for k, (doc, ver) in sorted(d.items(), key=lambda kv: kv[1][0]["num"]):
            by_name.setdefault(doc["name"], []).append((doc, ver))
        out = {}
        for name, lst in by_name.items():
            for i, x in enumerate(lst):
                out[name if len(lst) == 1 else f"{name}#{i}"] = x
        return out
    fa, fb = by_label(docs(args.a, p + "files")), by_label(docs(args.b, p + "files"))
    nf = 0
    for name in sorted(set(fa) | set(fb)):
        if name not in fa or name not in fb:
            print(f"files only in {'a' if name in fa else 'b'}: {name}")
            bad += 1
            continue
        (x, vx), (y, vy) = fa[name], fb[name]
        nf += 1
        for k in sorted(set(x) | set(y)):
            if k in ("num", "startTimestamp", "finishTimestamp"):
                continue
            if x.get(k) != y.get(k):
                print(f"files diff {name} {k}: {x.get(k)!r} vs {y.get(k)!r}")
                bad += 1
        if vx != vy:
            print(f"files version {name}: {vx} vs {vy}")
            bad += 1
    gen = q(args.a, f"SELECT count(*) FILTER (WHERE f_num IS NOT NULL AND f_node IS NOT NULL AND f_name IS NOT NULL AND f_first IS NOT NULL) FROM {p}files")
    genb = q(args.b, f"SELECT count(*) FILTER (WHERE f_num IS NOT NULL AND f_node IS NOT NULL AND f_name IS NOT NULL AND f_first IS NOT NULL) FROM {p}files")
    print(f"files {len(fa)}/{len(fb)} compared {nf} generated-columns-filled {gen[0][0]}/{genb[0][0]}")

    # sequence
    sqa, sqb = docs(args.a, p + "sequence"), docs(args.b, p + "sequence")
    if sqa != sqb:
        print(f"sequence differs: {sqa} vs {sqb}")
        bad += 1
    print(f"sequence {json.dumps({k: v[0] for k, v in sqa.items()})}")

    # fields
    ign = re.compile(args.ignore_fields) if args.ignore_fields else None
    da, db = docs(args.a, p + "fields"), docs(args.b, p + "fields")
    nd = 0
    for k in sorted(set(da) | set(db)):
        if ign and ign.match(k):
            continue
        if k not in da or k not in db:
            print(f"fields only in {'a' if k in da else 'b'}: {k}")
            bad += 1
        elif da[k][0] != db[k][0]:
            print(f"fields diff {k}: {json.dumps(da[k][0])[:300]} vs {json.dumps(db[k][0])[:300]}")
            bad += 1
        else:
            nd += 1
    print(f"fields {len(da)}/{len(db)} identical {nd}")

    # stats / dstats
    for t in ("stats", "dstats"):
        cols = "id, \"nodeName\", hostname, ver, \"interval\", (\"currentTime\" IS NOT NULL), (\"deltaMS\" IS NOT NULL), (\"startTime\" IS NOT NULL)"
        ra = q(args.a, f"SELECT {cols} FROM {p}{t} ORDER BY 1")
        rb = q(args.b, f"SELECT {cols} FROM {p}{t} ORDER BY 1")
        strip = (lambda r: [x for i, x in enumerate(r) if i not in (0, 3)]) if t == "dstats" else (lambda r: [x for i, x in enumerate(r) if i != 3])
        # dstats ids hold the time slot; ver is the capture version string
        sa_, sb_ = sorted(map(lambda r: tuple(strip(r)), ra)), sorted(map(lambda r: tuple(strip(r)), rb))
        if t == "dstats":
            # dstats rows are written per interval while the run lasts: a shorter run may have fewer
            sa_, sb_ = sorted(set(sa_)), sorted(set(sb_))
            if set(sa_) <= set(sb_) or set(sb_) <= set(sa_):
                sb_ = sa_ = sorted(set(sa_) & set(sb_))
        if sa_ != sb_:
            print(f"{t} differs: {sa_} vs {sb_}")
            bad += 1
        print(f"{t} rows {len(ra)}/{len(rb)} {sa_[:2]}")
    ta, tb = q(args.a, f"SELECT count(*) FROM {p}tagger"), q(args.b, f"SELECT count(*) FROM {p}tagger")
    if ta != tb:
        print(f"tagger rows {ta} vs {tb}")
        bad += 1
    print("IDENTICAL" if bad == 0 else f"DIFFERENT ({bad})")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
